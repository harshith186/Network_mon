from collections import Counter, deque
import csv
from datetime import datetime
import os
import threading

from flask import Flask, jsonify, render_template, request, send_file
import pandas as pd
from scapy.all import (
    ARP,
    AsyncSniffer,
    DNS,
    DNSQR,
    Ether,
    ICMP,
    IFACES,
    IP,
    IPv6,
    TCP,
    UDP,
    conf,
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, 'engine', 'templates'),
    static_folder=os.path.join(BASE_DIR, 'engine', 'static'),
)

CSV_FILE = os.path.join(BASE_DIR, 'traffic_data.csv')
CSV_COLUMNS = [
    'Time',
    'Interface',
    'IP_Version',
    'Source_IP',
    'Destination_IP',
    'Protocol',
    'Packet_Size',
    'Source_Port',
    'Destination_Port',
    'Service',
    'Info',
]

MAX_MEMORY_RECORDS = 15000
CSV_FLUSH_THRESHOLD = 25

data_lock = threading.Lock()
monitoring_active = False
active_sniffers = []
active_interface_names = []
packet_records = deque(maxlen=MAX_MEMORY_RECORDS)
csv_buffer = []
iface_name_map = {}

PORT_SERVICES = {
    20: 'FTP-DATA',
    21: 'FTP',
    22: 'SSH',
    23: 'Telnet',
    25: 'SMTP',
    53: 'DNS',
    67: 'DHCP',
    68: 'DHCP',
    80: 'HTTP',
    110: 'POP3',
    123: 'NTP',
    137: 'NetBIOS',
    138: 'NetBIOS',
    139: 'NetBIOS',
    143: 'IMAP',
    161: 'SNMP',
    162: 'SNMP',
    443: 'HTTPS',
    445: 'SMB',
    465: 'SMTPS',
    546: 'DHCPv6',
    547: 'DHCPv6',
    587: 'SMTP',
    993: 'IMAPS',
    995: 'POP3S',
    1883: 'MQTT',
    1900: 'SSDP',
    3306: 'MySQL',
    3389: 'RDP',
    5000: 'Flask/UPnP',
    5228: 'Google-FCM',
    5353: 'mDNS',
    5355: 'LLMNR',
    5432: 'PostgreSQL',
    6379: 'Redis',
    8000: 'HTTP-ALT',
    8080: 'HTTP-ALT',
    8443: 'HTTPS-ALT',
    27017: 'MongoDB',
}

IP_PROTO_NAMES = {
    1: 'ICMP',
    2: 'IGMP',
    6: 'TCP',
    17: 'UDP',
    41: 'IPv6-Encap',
    47: 'GRE',
    50: 'ESP',
    51: 'AH',
    58: 'ICMPv6',
    89: 'OSPF',
}


def refresh_iface_map():
    """Build a mapping from Scapy interface identifiers to friendly NIC names."""
    mapping = {}
    for iface in IFACES.values():
        friendly = iface.name or iface.description or iface.network_name
        if iface.network_name:
            mapping[iface.network_name] = friendly
        if iface.name:
            mapping[iface.name] = friendly
        if iface.description:
            mapping[iface.description] = friendly
    return mapping


def list_network_interfaces():
    """Return all available NICs discovered by Scapy/Npcap."""
    default_net = getattr(conf.iface, 'network_name', '') if conf.iface else ''
    interfaces = []
    for iface in IFACES.values():
        ips = []
        raw_ips = getattr(iface, 'ips', None) or {}
        for family in (4, 6):
            for addr in raw_ips.get(family, []):
                if addr not in ips:
                    ips.append(addr)
        if iface.ip and iface.ip not in ips:
            ips.insert(0, iface.ip)

        interfaces.append({
            'id': iface.network_name or iface.name,
            'name': iface.name or iface.description or 'NIC',
            'description': iface.description or iface.name or 'Network Adapter',
            'ip': iface.ip or (ips[0] if ips else 'No IP'),
            'ips': ips,
            'is_default': (iface.network_name == default_net) if default_net else False,
        })

    interfaces.sort(key=lambda item: (not item['is_default'], item['ip'] in ('No IP', '127.0.0.1'), item['name']))
    return interfaces


def init_csv():
    """Initialize a fresh traffic_data.csv file with headers."""
    with open(CSV_FILE, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(CSV_COLUMNS)


def flush_csv_locked():
    """Write buffered packet rows to traffic_data.csv. Must be called under data_lock."""
    if not csv_buffer:
        return
    file_exists = os.path.exists(CSV_FILE) and os.path.getsize(CSV_FILE) > 0
    with open(CSV_FILE, 'a', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        if not file_exists:
            writer.writerow(CSV_COLUMNS)
        writer.writerows(csv_buffer)
    csv_buffer.clear()


def get_service(src_port, dst_port, proto, packet):
    """Identify the application/protocol service from ports and packet layers."""
    if proto == 'UDP' and (src_port == 443 or dst_port == 443):
        return 'QUIC'
    if DNS in packet or src_port == 53 or dst_port == 53:
        return 'DNS'
    if dst_port in PORT_SERVICES:
        return PORT_SERVICES[dst_port]
    if src_port in PORT_SERVICES:
        return PORT_SERVICES[src_port]
    if proto in ('ARP', 'ICMP', 'ICMPv6', 'IGMP'):
        return proto
    if dst_port > 0:
        return f'Port-{dst_port}'
    if src_port > 0:
        return f'Port-{src_port}'
    return proto


def format_tcp_flags(flags_obj):
    """Format Scapy TCP flags into a compact readable string."""
    flag_map = [
        ('S', 'SYN'),
        ('A', 'ACK'),
        ('P', 'PSH'),
        ('F', 'FIN'),
        ('R', 'RST'),
        ('U', 'URG'),
    ]
    raw = str(flags_obj)
    names = [label for code, label in flag_map if code in raw]
    return ', '.join(names) if names else raw


def extract_packet_info(packet, proto, src_ip, dst_ip, src_port, dst_port, service, size):
    """Build a concise human-readable summary for the captured packet."""
    if DNS in packet:
        qr = 'Response' if packet[DNS].qr == 1 else 'Query'
        if packet.haslayer(DNSQR) and packet[DNSQR].qname:
            qname = packet[DNSQR].qname.decode('utf-8', errors='ignore').rstrip('.')
            return f'DNS {qr}: {qname}'
        return f'DNS {qr}'

    if proto == 'TCP':
        flags = format_tcp_flags(packet[TCP].flags)
        return f'[{flags}] {src_port} -> {dst_port} ({service})'

    if proto == 'UDP':
        return f'{service} Datagram {src_port} -> {dst_port} ({size} B)'

    if proto == 'ARP':
        op = 'Who has' if packet[ARP].op == 1 else 'Reply'
        if packet[ARP].op == 1:
            return f'ARP Request: Who has {dst_ip}? Tell {src_ip}'
        return f'ARP Reply: {src_ip} is at {packet[ARP].hwsrc}'

    if proto in ('ICMP', 'ICMPv6'):
        summary = packet.summary()
        parts = summary.split('/')
        tail = parts[-1].strip() if parts else proto
        return tail[:100]

    summary = packet.summary()
    return summary[:110]


def resolve_interface_name(packet):
    """Resolve the friendly NIC name on which a packet was captured."""
    raw_iface = getattr(packet, 'sniffed_on', None)
    if raw_iface is None:
        return 'NIC'
    key = getattr(raw_iface, 'network_name', None) or str(raw_iface)
    return iface_name_map.get(key, key)


def packet_handler(packet):
    """Parse every captured packet from the NIC(s) without dropping IPv6 or L2 traffic."""
    if not monitoring_active:
        return

    now = datetime.now().strftime('%H:%M:%S')
    size = len(packet)
    iface_name = resolve_interface_name(packet)

    if IP in packet:
        ip_ver = 'IPv4'
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
    elif IPv6 in packet:
        ip_ver = 'IPv6'
        src_ip = packet[IPv6].src
        dst_ip = packet[IPv6].dst
    elif ARP in packet:
        ip_ver = 'L2'
        src_ip = packet[ARP].psrc or (packet[Ether].src if Ether in packet else 'ARP')
        dst_ip = packet[ARP].pdst or (packet[Ether].dst if Ether in packet else 'Broadcast')
    elif Ether in packet:
        ip_ver = 'L2'
        src_ip = packet[Ether].src
        dst_ip = packet[Ether].dst
    else:
        ip_ver = 'RAW'
        src_ip = 'Local'
        dst_ip = 'Local'

    src_port = 0
    dst_port = 0

    if TCP in packet:
        proto = 'TCP'
        src_port = int(packet[TCP].sport)
        dst_port = int(packet[TCP].dport)
    elif UDP in packet:
        proto = 'UDP'
        src_port = int(packet[UDP].sport)
        dst_port = int(packet[UDP].dport)
    elif ICMP in packet:
        proto = 'ICMP'
    elif ARP in packet:
        proto = 'ARP'
    elif IPv6 in packet and (
        any('ICMPv6' in layer.__name__ for layer in packet.layers())
        or packet[IPv6].nh == 58
    ):
        proto = 'ICMPv6'
    elif IP in packet:
        proto_num = int(packet[IP].proto)
        proto = IP_PROTO_NAMES.get(proto_num, 'OTHER')
    else:
        proto = 'OTHER'

    service = get_service(src_port, dst_port, proto, packet)
    if proto == 'OTHER' and Ether in packet and IP not in packet and IPv6 not in packet:
        etype = packet[Ether].type
        ether_names = {0x88CC: 'LLDP', 0x888E: 'EAPOL', 0x8864: 'PPPoE', 0x86DD: 'IPv6'}
        service = ether_names.get(etype, f'Ether-0x{etype:04x}')

    info = extract_packet_info(packet, proto, src_ip, dst_ip, src_port, dst_port, service, size)

    record = {
        'Time': now,
        'Interface': iface_name,
        'IP_Version': ip_ver,
        'Source_IP': str(src_ip),
        'Destination_IP': str(dst_ip),
        'Protocol': proto,
        'Packet_Size': int(size),
        'Source_Port': src_port,
        'Destination_Port': dst_port,
        'Service': service,
        'Info': info,
    }

    row = [
        record['Time'],
        record['Interface'],
        record['IP_Version'],
        record['Source_IP'],
        record['Destination_IP'],
        record['Protocol'],
        record['Packet_Size'],
        record['Source_Port'],
        record['Destination_Port'],
        record['Service'],
        record['Info'],
    ]

    with data_lock:
        if not monitoring_active:
            return
        packet_records.append(record)
        csv_buffer.append(row)
        if len(csv_buffer) >= CSV_FLUSH_THRESHOLD:
            flush_csv_locked()


def stop_active_sniffers():
    """Stop all running AsyncSniffer instances and flush buffered records."""
    global monitoring_active, active_sniffers, active_interface_names
    monitoring_active = False
    sniffers_to_stop = list(active_sniffers)
    active_sniffers = []
    active_interface_names = []

    for sniffer in sniffers_to_stop:
        try:
            if getattr(sniffer, 'running', False):
                sniffer.stop()
        except Exception:
            pass

    with data_lock:
        flush_csv_locked()


def start_sniffers(selected_iface):
    """Start AsyncSniffer across all NICs or a single selected NIC."""
    global iface_name_map, active_sniffers, active_interface_names
    iface_name_map = refresh_iface_map()
    all_ifaces = list_network_interfaces()

    if not all_ifaces:
        raise RuntimeError('No network interfaces detected by Scapy/Npcap.')

    if selected_iface and selected_iface != 'ALL':
        matched = [
            item for item in all_ifaces
            if item['id'] == selected_iface or item['name'] == selected_iface
        ]
        if not matched:
            raise ValueError(f'Requested interface "{selected_iface}" was not found.')
        targets = matched
    else:
        targets = all_ifaces

    target_ids = [item['id'] for item in targets]
    target_names = [item['name'] for item in targets]
    warnings = []

    try:
        sniffer = AsyncSniffer(
            iface=target_ids if len(target_ids) > 1 else target_ids[0],
            prn=packet_handler,
            store=False,
            promisc=True,
        )
        sniffer.start()
        active_sniffers = [sniffer]
        active_interface_names = target_names
        return active_interface_names, warnings
    except Exception as batch_exc:
        if len(targets) == 1:
            raise RuntimeError(f'Failed to open {target_names[0]}: {batch_exc}') from batch_exc

        # Fallback: start per-NIC sniffers so one virtual adapter failure doesn't block active NICs.
        started_sniffers = []
        started_names = []
        for item in targets:
            try:
                s = AsyncSniffer(
                    iface=item['id'],
                    prn=packet_handler,
                    store=False,
                    promisc=True,
                )
                s.start()
                started_sniffers.append(s)
                started_names.append(item['name'])
            except Exception as item_exc:
                warnings.append(f"{item['name']}: {item_exc}")

        if not started_sniffers:
            raise RuntimeError(f'Failed to capture on any NIC: {batch_exc}') from batch_exc

        active_sniffers = started_sniffers
        active_interface_names = started_names
        return active_interface_names, warnings


def load_records_from_csv():
    """Load packet records from traffic_data.csv, supporting both legacy and enriched schemas."""
    if not os.path.exists(CSV_FILE) or os.path.getsize(CSV_FILE) == 0:
        return []
    try:
        df = pd.read_csv(CSV_FILE, dtype=str).fillna('')
    except Exception:
        return []

    if df.empty:
        return []

    for col in CSV_COLUMNS:
        if col not in df.columns:
            if col == 'Interface':
                df[col] = 'NIC'
            elif col == 'IP_Version':
                df[col] = 'IPv4'
            elif col == 'Info':
                df[col] = ''
            else:
                df[col] = ''

    for num_col in ('Packet_Size', 'Source_Port', 'Destination_Port'):
        df[num_col] = pd.to_numeric(df[num_col], errors='coerce').fillna(0).astype(int)

    return df[CSV_COLUMNS].to_dict(orient='records')


def filter_records(records, protocol='ALL', ip_version='ALL', interface='ALL', src_ip='', dst_ip='', search=''):
    """Apply protocol, IP version, NIC, IP, and text filters to packet records."""
    src_ip_q = src_ip.strip().lower()
    dst_ip_q = dst_ip.strip().lower()
    search_q = search.strip().lower()

    filtered = []
    for row in records:
        if protocol and protocol != 'ALL':
            if protocol == 'DNS':
                if row.get('Service') != 'DNS' and row.get('Protocol') != 'DNS':
                    continue
            elif protocol == 'ICMP_ALL':
                if row.get('Protocol') not in ('ICMP', 'ICMPv6'):
                    continue
            elif row.get('Protocol') != protocol:
                continue

        if ip_version and ip_version != 'ALL':
            if row.get('IP_Version') != ip_version:
                continue

        if interface and interface != 'ALL':
            if row.get('Interface') != interface:
                continue

        if src_ip_q and src_ip_q not in str(row.get('Source_IP', '')).lower():
            continue

        if dst_ip_q and dst_ip_q not in str(row.get('Destination_IP', '')).lower():
            continue

        if search_q:
            haystack = ' '.join([
                str(row.get('Source_IP', '')),
                str(row.get('Destination_IP', '')),
                str(row.get('Protocol', '')),
                str(row.get('Service', '')),
                str(row.get('Info', '')),
                str(row.get('Interface', '')),
                str(row.get('Source_Port', '')),
                str(row.get('Destination_Port', '')),
            ]).lower()
            if search_q not in haystack:
                continue

        filtered.append(row)

    return filtered


def compute_stats(records):
    """Compute protocol counts, IP version breakdown, top services, talkers, and timeline."""
    total = len(records)
    if total == 0:
        return {
            'total_packets': 0,
            'tcp_count': 0,
            'udp_count': 0,
            'icmp_count': 0,
            'icmpv4_count': 0,
            'icmpv6_count': 0,
            'arp_count': 0,
            'other_count': 0,
            'ipv4_count': 0,
            'ipv6_count': 0,
            'l2_count': 0,
            'total_bytes': 0,
            'avg_packet_size': 0,
            'packets_per_sec': 0,
            'top_services': [],
            'top_talkers': [],
            'interfaces_seen': [],
            'timeline': [],
        }

    proto_counts = Counter()
    ip_ver_counts = Counter()
    service_counts = Counter()
    talker_counts = Counter()
    talker_bytes = Counter()
    timeline_counts = Counter()
    timeline_bytes = Counter()
    interfaces_seen = []
    seen_iface_set = set()
    total_bytes = 0

    for row in records:
        proto = row.get('Protocol', 'OTHER')
        ip_ver = row.get('IP_Version', 'IPv4')
        size = int(row.get('Packet_Size', 0) or 0)
        service = row.get('Service', '') or proto
        src_ip = row.get('Source_IP', '')
        ts = row.get('Time', '')
        iface = row.get('Interface', '')

        proto_counts[proto] += 1
        ip_ver_counts[ip_ver] += 1
        service_counts[service] += 1
        if src_ip:
            talker_counts[src_ip] += 1
            talker_bytes[src_ip] += size
        if ts:
            timeline_counts[ts] += 1
            timeline_bytes[ts] += size
        if iface and iface not in seen_iface_set:
            seen_iface_set.add(iface)
            interfaces_seen.append(iface)
        total_bytes += size

    tcp_count = proto_counts['TCP']
    udp_count = proto_counts['UDP']
    icmpv4_count = proto_counts['ICMP']
    icmpv6_count = proto_counts['ICMPv6']
    icmp_count = icmpv4_count + icmpv6_count
    arp_count = proto_counts['ARP']
    other_count = total - (tcp_count + udp_count + icmp_count + arp_count)

    recent_times = list(timeline_counts.keys())[-24:]
    timeline = [
        {'time': t, 'count': timeline_counts[t], 'bytes': timeline_bytes[t]}
        for t in recent_times
    ]

    latest_rate = timeline[-1]['count'] if timeline else 0

    return {
        'total_packets': total,
        'tcp_count': tcp_count,
        'udp_count': udp_count,
        'icmp_count': icmp_count,
        'icmpv4_count': icmpv4_count,
        'icmpv6_count': icmpv6_count,
        'arp_count': arp_count,
        'other_count': other_count,
        'ipv4_count': ip_ver_counts['IPv4'],
        'ipv6_count': ip_ver_counts['IPv6'],
        'l2_count': ip_ver_counts['L2'] + ip_ver_counts['RAW'],
        'total_bytes': total_bytes,
        'avg_packet_size': round(total_bytes / total, 1),
        'packets_per_sec': latest_rate,
        'top_services': [
            {'name': name, 'count': count}
            for name, count in service_counts.most_common(6)
        ],
        'top_talkers': [
            {'ip': ip, 'count': count, 'bytes': talker_bytes[ip]}
            for ip, count in talker_counts.most_common(5)
        ],
        'interfaces_seen': interfaces_seen,
        'timeline': timeline,
    }


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/interfaces', methods=['GET'])
def interfaces():
    return jsonify({
        'interfaces': list_network_interfaces(),
        'active_interfaces': active_interface_names,
        'monitoring': monitoring_active,
    })


@app.route('/start', methods=['POST'])
def start():
    global monitoring_active
    payload = request.get_json(silent=True) or {}
    selected_iface = payload.get('iface') or request.args.get('iface') or 'ALL'

    stop_active_sniffers()

    with data_lock:
        packet_records.clear()
        csv_buffer.clear()
        init_csv()
        monitoring_active = True

    try:
        started_names, warnings = start_sniffers(selected_iface)
    except Exception as exc:
        monitoring_active = False
        return jsonify({
            'status': 'Failed to start monitoring',
            'error': str(exc),
        }), 500

    return jsonify({
        'status': 'Monitoring Started',
        'interfaces': started_names,
        'warnings': warnings,
    })


@app.route('/stop', methods=['POST'])
def stop():
    stop_active_sniffers()
    return jsonify({'status': 'Monitoring Stopped'})


@app.route('/data', methods=['GET'])
def data():
    protocol = request.args.get('protocol', 'ALL')
    ip_version = request.args.get('ip_version', 'ALL')
    interface = request.args.get('interface', 'ALL')
    src_ip = request.args.get('src_ip', '')
    dst_ip = request.args.get('dst_ip', '')
    search = request.args.get('search', '')
    source = request.args.get('source', 'live')
    limit = min(max(int(request.args.get('limit', 150) or 150), 10), 1000)

    if source == 'csv':
        with data_lock:
            flush_csv_locked()
        records = load_records_from_csv()
    else:
        with data_lock:
            flush_csv_locked()
            records = list(packet_records)
        if not records and not monitoring_active and os.path.exists(CSV_FILE):
            # Allow inspecting existing traffic_data.csv if requested before starting a new live session.
            if request.args.get('fallback_csv') == '1':
                records = load_records_from_csv()

    filtered = filter_records(
        records,
        protocol=protocol,
        ip_version=ip_version,
        interface=interface,
        src_ip=src_ip,
        dst_ip=dst_ip,
        search=search,
    )
    stats = compute_stats(filtered)
    recent_records = filtered[-limit:]

    return jsonify({
        'monitoring': monitoring_active,
        'active_interfaces': active_interface_names,
        'data': recent_records,
        'stats': stats,
    })


@app.route('/export', methods=['GET'])
def export_csv():
    with data_lock:
        flush_csv_locked()
    if not os.path.exists(CSV_FILE):
        init_csv()
    return send_file(
        CSV_FILE,
        mimetype='text/csv',
        as_attachment=True,
        download_name='traffic_data.csv',
    )


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=True, use_reloader=False)

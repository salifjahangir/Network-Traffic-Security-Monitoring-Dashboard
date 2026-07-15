from collections import defaultdict, Counter

SECURITY_RELEVANT_PORTS = {
    21: "FTP",
    23: "Telnet",
    445: "SMB",
    3389: "RDP"
}

# Class for checking port scans
# Takes parset packet data
def detect_port_scan(packet_data, threshold=20):
    # Initializing a defaultdict to hold a set for each key
    scan_activity = defaultdict(set)
    alerts = []

    for packet in packet_data:
        if(
            packet["protocol"] == 'TCP'
            and packet["tcp_flags"] == 'S'
            and packet["destination_port"] is not None
        ):
            key = (
                packet["source_ip"],
                packet["destination_ip"]
            )

            scan_activity[key].add(
                packet["destination_port"]
            )

    for (source_ip, destination_ip), ports in scan_activity.items():
        if len(ports) >= threshold:
            alerts.append({
                "alert_type": "Potential Port Scan",
                "severity": "High",
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "unique_ports": len(ports),
                "sample_ports": sorted(ports)[:15]
            })

    return alerts


def detect_security_relevant_services(packet_data):
    alerts = []
    seen_connections = set()

    for packet in packet_data:
        destination_port = packet["destination_port"]

        if destination_port in SECURITY_RELEVANT_PORTS:
            connection = (
                packet["source_ip"],
                packet["destination_ip"],
                destination_port
            )

            if connection not in seen_connections:
                seen_connections.add(connection)

                alerts.append({
                    "alert_type": "Security-Relevant Service Activity",
                    "severity": "Medium",
                    "source_ip": packet["source_ip"],
                    "destination_ip": packet["destination_ip"],
                    "destination_port": destination_port,
                    "service": SECURITY_RELEVANT_PORTS[destination_port]
                })

    return alerts

def detect_abnormal_icmp(packet_data, threshold=100):
    icmp_activity = Counter()
    alerts = []

    for packet in packet_data:
        if packet["protocol"] == "ICMP":
            key = (
                packet["source_ip"],
                packet["destination_ip"]
            )

            icmp_activity[key] += 1

        for (source_ip, destination_ip), icmp_packets in icmp_activity.items():
            if icmp_packets > threshold:
                alerts.append({
                    "alert_type": "Potential ICMP Flood/Abnormality",
                    "severity": "Medium",
                    "source_ip": source_ip,
                    "destination_ip": destination_ip,
                    "packet_count": icmp_packets
            })

    return alerts




if __name__ == "__main__":
    from analyser import analyse_pcap

    packet_data = analyse_pcap("pcaps/icmp.pcap")

    port_scan_alerts = detect_port_scan(packet_data)
    service_scan_alerts = detect_security_relevant_services(packet_data)
    icmp_alerts = detect_abnormal_icmp(packet_data)

    print("PORT SCAN ALERTS")
    for alert in port_scan_alerts:
        print(alert)

    print("\nSECURITY RELEVANT SERVICE ALERTS")
    for alert in service_scan_alerts:
        print(alert)

    print("\nPOTENTIAL ICMP FLOOD ALERTS")
    for alert in icmp_alerts:
        print(alert)

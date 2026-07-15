from scapy.all import rdpcap, IP, TCP, UDP, ICMP

def analyse_pcap(file_path):
    packets = rdpcap(file_path)
    packet_data = []

    for packet in packets:
        # Analysing IPv4 traffic only
        if IP not in packet:
            continue

        record = {
            "timestamp": float(packet.time),
            "source_ip": packet[IP].src,
            "destination_ip": packet[IP].dst,
            "protocol": "other",
            "source_port": None,
            "destination_port": None,
            "tcp_flags": None,
            "packet_size": len(packet)
        }

        if TCP in packet:
            record["protocol"] = "TCP"
            record["source_port"] = packet[TCP].sport
            record["destination_port"] = packet[TCP].dport
            record["tcp_flags"] = str(packet[TCP].flags)

        elif UDP in packet:
            record["protocol"] = "UDP"
            record["source_port"] = packet[UDP].sport
            record["destination_port"] = packet[UDP].dport

        elif ICMP in packet:
            record["protocol"] = "ICMP"

        packet_data.append(record)

    return packet_data

if __name__ == "__main__":
    data = analyse_pcap("pcaps/icmp.pcap")
    print(f"IPv4 packets analysed: {len(data)}")

    for record in data[0:10]:
        print(record)
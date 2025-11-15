from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw

def packet_callback(packet):

    print("\n=== Packet Captured ===")

    # Check if the packet contains an IP layer
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol = packet[IP].proto

        print(f"Source IP      : {src_ip}")
        print(f"Destination IP : {dst_ip}")

        # Protocol detection
        if packet.haslayer(TCP):
            print("Protocol       : TCP")
            print(f"Source Port    : {packet[TCP].sport}")
            print(f"Destination Port: {packet[TCP].dport}")

        elif packet.haslayer(UDP):
            print("Protocol       : UDP")
            print(f"Source Port    : {packet[UDP].sport}")
            print(f"Destination Port: {packet[UDP].dport}")

        elif packet.haslayer(ICMP):
            print("Protocol       : ICMP")

        else:
            print(f"Protocol       : Other ({protocol})")

        # Extract payload if any
        if packet.haslayer(Raw):
            payload = packet[Raw].load
            print(f"Payload        : {payload}")
        else:
            print("Payload        : None")

    print("=" * 40)


# Start sniffing
print("Starting Network Sniffer... Press CTRL+C to stop.\n")

sniff(prn=packet_callback, store=False)

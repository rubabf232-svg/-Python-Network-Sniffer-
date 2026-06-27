from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw

def process_packet(packet):
    # Sirf un packets ko check karein jin mein IP layer maujood ho
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        proto = packet[IP].proto
        
        # Protocol ka naam identify karein
        protocol_name = "Other"
        if packet.haslayer(TCP):
            protocol_name = "TCP"
        elif packet.haslayer(UDP):
            protocol_name = "UDP"
        elif packet.haslayer(ICMP):
            protocol_name = "ICMP"
            
        print(f"\n[+] New Packet Captured:")
        print(f"    Source IP:      {src_ip}")
        print(f"    Destination IP: {dst_ip}")
        print(f"    Protocol:       {protocol_name}")
        
        # Agar packet ke andar raw data/payload maujood ho to usay dikhayein
        if packet.haslayer(Raw):
            payload = packet[Raw].load
            print(f"    Payload Data:   {payload}")
        else:
            print("    Payload Data:   No Raw Data")

print("=== Starting Basic Network Sniffer ===")
print("Press Ctrl+C to stop sniffing...\n")

# Sniffer ko start karein (yeh unlimited packets capture karega jab tak stop na kiya jaye)
sniff(prn=process_packet, store=False)

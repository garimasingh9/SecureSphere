import logging
from scapy.all import sniff, IP, TCP, UDP

# Set up logging to capture our traffic data
logging.basicConfig(
    filename='network_traffic.log',
    level=logging.INFO,
    format='%(asctime)s - %(message)s'
)

def process_packet(packet):
    """
    Callback function executed for every captured packet.
    Extracts the Source/Dest IP, Ports, and Protocol.
    """
    # We only care about IP packets for now
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol = packet[IP].proto
        
        # Default placeholders
        proto_name = "Other"
        src_port = "N/A"
        dst_port = "N/A"
        
        # Check Layer 4 protocols
        if TCP in packet:
            proto_name = "TCP"
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
        elif UDP in packet:
            proto_name = "UDP"
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
        elif protocol == 1:
            proto_name = "ICMP"
            
        # Format our output
        log_msg = f"[{proto_name}] {src_ip}:{src_port} -> {dst_ip}:{dst_port} | Size: {len(packet)} bytes"
        
        # Print to console (for real-time view) and log to file (for later ML processing)
        print(log_msg)
        logging.info(log_msg)

def start_sniffer(interface=None, packet_filter=None):
    """
    Starts the packet sniffer.
    - interface: Network interface to listen on (e.g., 'Ethernet', 'Wi-Fi')
    - packet_filter: BPF (Berkeley Packet Filter) syntax to filter traffic (e.g., 'tcp port 80')
    """
    print(f"[*] Starting SecureSphere Packet Capture Engine...")
    print(f"[*] Interface: {interface if interface else 'Default'}")
    if packet_filter:
        print(f"[*] Filter: {packet_filter}")
        
    try:
        # sniff() is Scapy's main function for capturing.
        # prn = function to apply to each packet.
        # store = 0 ensures we don't keep packets in memory, which would crash the system quickly.
        sniff(iface=interface, filter=packet_filter, prn=process_packet, store=0)
    except KeyboardInterrupt:
        print("\n[*] Stopping Packet Capture Engine.")
    except Exception as e:
        print(f"[!] Error starting sniffer: {e}")

if __name__ == "__main__":
    # To run this, you must run it as Administrator!
    # Example: filter="tcp port 80 or tcp port 443" to only capture HTTP/HTTPS
    start_sniffer()

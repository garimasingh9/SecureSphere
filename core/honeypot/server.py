import socket
import logging

logging.basicConfig(
    filename='honeypot.log',
    level=logging.INFO,
    format='%(asctime)s - HONEYPOT - %(message)s'
)

def start_honeypot(port=2222):
    """
    Starts a fake service port to attract and log attackers.
    """
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(('0.0.0.0', port))
    server.listen(5)
    print(f"[*] Honeypot listening on port {port} (simulating SSH)...")

    while True:
        client, addr = server.accept()
        ip = addr[0]
        print(f"[\033[91m!\033[0m] Intrusion attempt from {ip} on honeypot port {port}")
        logging.warning(f"Intrusion attempt from {ip}:{addr[1]}")
        
        try:
            # Send fake SSH banner
            client.send(b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.1\r\n")
            data = client.recv(1024)
            if data:
                logging.info(f"Payload from {ip}: {data}")
        except Exception as e:
            pass
        finally:
            client.close()

if __name__ == "__main__":
    start_honeypot()

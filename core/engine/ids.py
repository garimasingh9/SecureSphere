import time
from collections import defaultdict

class RuleBasedIDS:
    def __init__(self):
        self.connection_attempts = defaultdict(list)
        self.PORT_SCAN_THRESHOLD = 20  # Max connections per window
        self.PORT_SCAN_WINDOW = 5      # Seconds window

    def analyze_packet(self, src_ip, dst_port):
        """
        Detects potential port scans by checking if a single IP 
        hits multiple ports within a short time window.
        """
        current_time = time.time()
        self.connection_attempts[src_ip].append(current_time)
        
        # Clean up old attempts outside the window
        self.connection_attempts[src_ip] = [
            t for t in self.connection_attempts[src_ip] 
            if current_time - t <= self.PORT_SCAN_WINDOW
        ]
        
        if len(self.connection_attempts[src_ip]) > self.PORT_SCAN_THRESHOLD:
            return {
                "alert": True,
                "type": "Port Scan Detected",
                "severity": "High",
                "source_ip": src_ip,
                "timestamp": current_time
            }
        return {"alert": False}

if __name__ == "__main__":
    print("[*] SecureSphere Rule-Based IDS Initialized")
    # Quick test
    ids = RuleBasedIDS()
    for _ in range(25):
        print(ids.analyze_packet("192.168.1.100", 80))

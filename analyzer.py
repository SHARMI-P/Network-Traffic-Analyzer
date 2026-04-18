from scapy.all import sniff, IP, TCP, UDP, ICMP, Ether
from collections import defaultdict
from datetime import datetime
import threading
import time

class NetworkAnalyzer:
    def __init__(self):
        self.packets_captured = 0
        self.protocol_counts = defaultdict(int)
        self.ip_traffic = defaultdict(int)
        self.retransmissions = 0
        self.alerts = []
        self.start_time = datetime.now()
        self.packet_log = []
        self.seen_seq = set()
        self.lock = threading.Lock()

    def process_packet(self, pkt):
        with self.lock:
            self.packets_captured += 1

            # Ethernet layer
            if Ether in pkt:
                self.protocol_counts["Ethernet"] += 1

            # IP layer
            if IP in pkt:
                src = pkt[IP].src
                dst = pkt[IP].dst
                self.ip_traffic[src] += 1

                # TCP analysis
                if TCP in pkt:
                    self.protocol_counts["TCP"] += 1
                    flags = pkt[TCP].flags
                    seq = pkt[TCP].seq

                    # Detect retransmissions
                    if seq in self.seen_seq:
                        self.retransmissions += 1
                        if self.retransmissions in [10, 50, 100, 200, 500]:
                               self.alerts.append(
                                   f"[!] High retransmissions detected: {self.retransmissions} so far"
                                )
                    self.seen_seq.add(seq)

                    # Log entry
                    self.packet_log.append({
                        "time": datetime.now().strftime("%H:%M:%S"),
                        "src": src,
                        "dst": dst,
                        "protocol": "TCP",
                        "flags": str(flags),
                        "size": len(pkt)
                    })

                elif UDP in pkt:
                    self.protocol_counts["UDP"] += 1
                    self.packet_log.append({
                        "time": datetime.now().strftime("%H:%M:%S"),
                        "src": src,
                        "dst": dst,
                        "protocol": "UDP",
                        "flags": "-",
                        "size": len(pkt)
                    })

                elif ICMP in pkt:
                    self.protocol_counts["ICMP"] += 1

            # Alert if one IP is sending too much traffic
            for ip, count in self.ip_traffic.items():
                if count > 500 and f"Traffic spike from {ip}" not in str(self.alerts):
                    self.alerts.append(f"[!] Traffic spike from {ip}: {count} packets")

    def start_capture(self, duration=60, interface=None):
        print(f"\n[*] Starting capture for {duration} seconds...")
        print("[*] Capturing packets — generate some traffic (open a browser, ping, etc.)\n")
        sniff(
            prn=self.process_packet,
            timeout=duration,
            iface=interface,
            store=False
        )
        print("\n[*] Capture complete.")

    def get_summary(self):
        elapsed = (datetime.now() - self.start_time).seconds
        top_ips = sorted(self.ip_traffic.items(), key=lambda x: x[1], reverse=True)[:5]
        return {
            "total_packets": self.packets_captured,
            "duration_seconds": elapsed,
            "protocol_breakdown": dict(self.protocol_counts),
            "retransmissions": self.retransmissions,
            "top_ips": top_ips,
            "alerts": self.alerts,
            "packet_log": self.packet_log[:50]  # first 50 entries
        }

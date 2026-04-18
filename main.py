from analyzer import NetworkAnalyzer
from reporter import generate_report
from colorama import Fore, Style, init
import time
import threading

init(autoreset=True)

def live_stats(analyzer, stop_event):
    """Prints live stats every 5 seconds while capturing"""
    while not stop_event.is_set():
        time.sleep(5)
        summary = analyzer.get_summary()
        print(Fore.CYAN + f"\n--- Live Stats ---")
        print(f"  Packets captured : {summary['total_packets']}")
        print(f"  TCP              : {summary['protocol_breakdown'].get('TCP', 0)}")
        print(f"  UDP              : {summary['protocol_breakdown'].get('UDP', 0)}")
        print(f"  Retransmissions  : {summary['retransmissions']}")
        if summary["alerts"]:
            for alert in summary["alerts"][-2:]:
                print(Fore.RED + f"  {alert}")
        print(Style.RESET_ALL)

def main():
    print(Fore.BLUE + "=" * 50)
    print("   Network Traffic Analyzer")
    
    print("=" * 50 + Style.RESET_ALL)

    # Ask capture duration
    try:
        duration = int(input("\nEnter capture duration in seconds (recommended: 60): "))
    except ValueError:
        duration = 60

    analyzer = NetworkAnalyzer()

    # Start live stats in background thread
    stop_event = threading.Event()
    stats_thread = threading.Thread(target=live_stats, args=(analyzer, stop_event))
    stats_thread.daemon = True
    stats_thread.start()

    # Start packet capture (runs for 'duration' seconds)
    # On Windows, Scapy auto-selects the interface
    analyzer.start_capture(duration=duration)

    # Stop live stats
    stop_event.set()

    # Get final summary
    summary = analyzer.get_summary()

    # Print final results
    print(Fore.GREEN + "\n========== FINAL RESULTS ==========")
    print(f"Total packets    : {summary['total_packets']}")
    print(f"Duration         : {summary['duration_seconds']}s")
    print(f"Retransmissions  : {summary['retransmissions']}")
    print(f"\nProtocol Breakdown:")
    for proto, count in summary["protocol_breakdown"].items():
        print(f"  {proto:10} : {count}")
    print(f"\nTop 5 IPs by traffic:")
    for ip, count in summary["top_ips"]:
        print(f"  {ip:20} : {count} packets")
    if summary["alerts"]:
        print(Fore.RED + f"\nAlerts ({len(summary['alerts'])}):")
        for alert in summary["alerts"]:
            print(f"  {alert}")
    print(Style.RESET_ALL)

    # Generate PDF report
    generate_report(summary, filename="network_report.pdf")
    print(Fore.YELLOW + "\n[+] Open network_report.pdf to see your full report!")
    print("[+] ran succssfully!"+ Style.RESET_ALL)

if __name__ == "__main__":
    main()
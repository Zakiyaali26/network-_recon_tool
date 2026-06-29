
"""
Network Recon Tool
-------------------
A lightweight, dependency-free network reconnaissance tool:
host discovery -> port scanning -> banner grabbing -> heuristic OS
fingerprinting -> JSON/HTML reporting.

LEGAL / ETHICAL NOTICE
Only run this against systems and networks you own or have explicit,
written authorization to test. Unauthorized scanning may be illegal in
your jurisdiction 
"""
import argparse
import sys
from datetime import datetime

from recon import host_discovery, port_scanner, banner_grabber, fingerprint, report


def parse_args():
    parser = argparse.ArgumentParser(
        description="Network Recon Tool - host discovery, port scan, banner grab, OS guess, reporting."
    )
    parser.add_argument("target", help="Target IP, hostname, or CIDR range (e.g. 192.168.1.0/24)")
    parser.add_argument("-p", "--ports", default=None,
                         help="Ports to scan, e.g. '22,80,443' or '1-1024'. Default: common ports.")
    parser.add_argument("-t", "--threads", type=int, default=100, help="Max concurrent threads (default 100)")
    parser.add_argument("--timeout", type=float, default=0.7, help="Per-connection timeout in seconds (default 0.7)")
    parser.add_argument("--skip-discovery", action="store_true",
                         help="Skip host-alive check; scan the target directly (use for a single known-up host).")
    parser.add_argument("-o", "--output", default="recon_report",
                         help="Output filename prefix (default 'recon_report')")
    parser.add_argument("--json-only", action="store_true", help="Only write JSON, skip the HTML report.")
    parser.add_argument("-y", "--yes", action="store_true", help="Skip the authorization confirmation prompt.")
    return parser.parse_args()


def confirm_authorization(target: str) -> bool:
    print(f"\nYou are about to scan: {target}")
    print("Only proceed if you OWN this target or have EXPLICIT WRITTEN AUTHORIZATION to test it.")
    answer = input("Type 'yes' to confirm and continue: ").strip().lower()
    return answer == "yes"


def main():
    args = parse_args()

    if not args.yes and not confirm_authorization(args.target):
        print("Aborted.")
        sys.exit(0)

    ports = port_scanner.parse_ports(args.ports) if args.ports else port_scanner.COMMON_PORTS

    print(f"\n[1/4] Discovering live hosts on {args.target} ...")
    if args.skip_discovery:
        targets = [args.target]
    else:
        targets = host_discovery.discover_hosts(args.target, max_workers=args.threads)
    print(f"      -> {len(targets)} host(s) alive: {', '.join(targets) if targets else 'none'}")

    results = {
        "target": args.target,
        "scan_time": datetime.now().isoformat(timespec="seconds"),
        "hosts": [],
    }

    for i, ip in enumerate(targets, 1):
        print(f"\n[2/4] Scanning {ip} ({i}/{len(targets)}) - {len(ports)} ports ...")
        open_ports = port_scanner.scan_host(ip, ports, max_workers=args.threads, timeout=args.timeout)
        print(f"      -> {len(open_ports)} open port(s): {open_ports if open_ports else 'none'}")

        print(f"[3/4] Grabbing banners on {ip} ...")
        services = [banner_grabber.identify_service(ip, p) for p in open_ports]

        print(f"[4/4] Fingerprinting {ip} ...")
        ttl = fingerprint.get_ttl(ip)
        os_guess = fingerprint.guess_os(ttl, open_ports)
        print(f"      -> OS guess: {os_guess}")

        results["hosts"].append({
            "ip": ip,
            "open_ports": open_ports,
            "services": services,
            "ttl": ttl,
            "os_guess": os_guess,
        })

    json_path = f"{args.output}.json"
    report.generate_json(results, json_path)
    print(f"\nJSON report saved to: {json_path}")

    if not args.json_only:
        html_path = f"{args.output}.html"
        report.generate_html(results, html_path)
        print(f"HTML report saved to: {html_path}")


if __name__ == "__main__":
    main()

"""
TCP connect-scan port scanner.

Uses Python's socket module directly (no scapy/raw sockets), so it runs
without root/admin privileges on any OS.
"""
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443,
                445, 993, 995, 1723, 3306, 3389, 5900, 8080, 8443]


def parse_ports(port_spec: str):
    """Parse '22,80,443' or '1-1024' or a mix like '22,80,1000-1024' into a sorted list of ints."""
    ports = set()
    for part in port_spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start, end = part.split("-")
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(part))
    return sorted(ports)


def scan_port(ip: str, port: int, timeout: float = 0.7) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            return s.connect_ex((ip, port)) == 0
    except socket.error:
        return False


def scan_host(ip: str, ports=None, max_workers: int = 100, timeout: float = 0.7):
    """Returns a sorted list of open ports on the given host."""
    ports = ports or COMMON_PORTS
    open_ports = []
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_port = {executor.submit(scan_port, ip, port, timeout): port for port in ports}
        for future in as_completed(future_to_port):
            port = future_to_port[future]
            try:
                if future.result():
                    open_ports.append(port)
            except Exception:
                continue
    return sorted(open_ports)

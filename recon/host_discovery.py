"""
Host discovery module.

Determines which hosts in a target range are alive. Uses the OS 'ping'
command (works without root/raw-socket privileges on most systems) and
falls back to a quick TCP probe on common ports, since many hosts/firewalls
block ICMP but still answer on TCP.
"""
import ipaddress
import platform
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed

_IS_WINDOWS = platform.system().lower() == "windows"


def _icmp_ping(ip: str, timeout: float = 1.0) -> bool:
    count_flag = "-n" if _IS_WINDOWS else "-c"
    timeout_flag = "-w" if _IS_WINDOWS else "-W"
    timeout_val = str(int(timeout * 1000)) if _IS_WINDOWS else str(max(1, int(timeout)))
    cmd = ["ping", count_flag, "1", timeout_flag, timeout_val, ip]
    try:
        result = subprocess.run(
            cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout + 1
        )
        return result.returncode == 0
    except Exception:
        return False


def _tcp_probe(ip: str, ports=(80, 443, 22, 445, 3389), timeout: float = 0.5) -> bool:
    for port in ports:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                if s.connect_ex((ip, port)) == 0:
                    return True
        except socket.error:
            continue
    return False


def is_alive(ip: str, timeout: float = 1.0) -> bool:
    return _icmp_ping(ip, timeout) or _tcp_probe(ip, timeout=timeout / 2)


def discover_hosts(network: str, max_workers: int = 50, timeout: float = 1.0):
    """
    network: a CIDR string (e.g. '192.168.1.0/24') or a single IP/hostname.
    Returns a sorted list of alive host IPs.
    """
    try:
        net = ipaddress.ip_network(network, strict=False)
        targets = [str(ip) for ip in net.hosts()] if net.num_addresses > 1 else [str(net.network_address)]
    except ValueError:
        targets = [network]  # plain hostname, let socket resolve it later

    alive = []
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_ip = {executor.submit(is_alive, ip, timeout): ip for ip in targets}
        for future in as_completed(future_to_ip):
            ip = future_to_ip[future]
            try:
                if future.result():
                    alive.append(ip)
            except Exception:
                continue

    def _sort_key(ip):
        try:
            return tuple(int(p) for p in ip.split("."))
        except ValueError:
            return (999, 999, 999, 999)

    return sorted(alive, key=_sort_key)

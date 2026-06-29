"""
Lightweight, heuristic OS fingerprinting.

IMPORTANT: this is NOT equivalent to nmap's TCP/IP stack fingerprinting
(which inspects window size, TCP option ordering, etc. against a huge
signature database). This module uses simple, well-known signals -
ICMP TTL ranges plus open-port patterns - to make an educated *guess*.
Always present results as a guess, not a fact.
"""
import platform
import re
import subprocess

_IS_WINDOWS = platform.system().lower() == "windows"

# Common default TTL ranges by OS family (real-world values vary by hop count)
_TTL_GUESSES = [
    (0, 64, "Linux / Unix-like (TTL <= 64)"),
    (65, 128, "Windows (TTL <= 128)"),
    (129, 255, "Network device / older Unix / Solaris (TTL <= 255)"),
]


def get_ttl(ip: str, timeout: float = 1.0):
    count_flag = "-n" if _IS_WINDOWS else "-c"
    cmd = ["ping", count_flag, "1", ip]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 1)
        match = re.search(r"ttl[=:]\s*(\d+)", result.stdout, re.IGNORECASE)
        if match:
            return int(match.group(1))
    except Exception:
        pass
    return None


def guess_os(ttl, open_ports=None) -> str:
    open_ports = open_ports or []
    guess = "Unknown (no TTL response)"
    if ttl is not None:
        for low, high, label in _TTL_GUESSES:
            if low <= ttl <= high:
                guess = label
                break

    # Cheap corroborating signals from which ports are open
    if 3389 in open_ports or 445 in open_ports:
        guess += " | signal: SMB/RDP open -> likely Windows"
    elif 22 in open_ports and 3389 not in open_ports:
        guess += " | signal: SSH open, no RDP -> likely Linux/Unix"

    return guess

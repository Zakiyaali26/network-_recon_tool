"""
Banner / service identification.

Tries a passive read first (many services like SSH/FTP/SMTP announce
themselves immediately on connect). For services that wait for the client
to speak first (HTTP/HTTPS), sends a minimal probe request.
"""
import socket

COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPCbind", 135: "MSRPC", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
    1723: "PPTP", 3306: "MySQL", 3389: "RDP", 5900: "VNC",
    8080: "HTTP-Proxy", 8443: "HTTPS-Alt",
}

_HTTP_PORTS = {80, 8080, 8443, 443}


def grab_banner(ip: str, port: int, timeout: float = 1.5) -> str:
    """Best-effort banner grab. Returns a short string, '' if nothing came back."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))

            if port in _HTTP_PORTS:
                try:
                    s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                    data = s.recv(512).decode(errors="replace")
                    for line in data.splitlines():
                        if line.lower().startswith("server:"):
                            return line.strip()
                    return data.splitlines()[0].strip() if data else ""
                except socket.error:
                    return ""

            try:
                banner = s.recv(256)
                if banner:
                    return banner.decode(errors="replace").strip().splitlines()[0]
            except socket.timeout:
                return ""
    except socket.error:
        return ""
    return ""


def identify_service(ip: str, port: int) -> dict:
    return {
        "port": port,
        "service": COMMON_SERVICES.get(port, "unknown"),
        "banner": grab_banner(ip, port),
    }

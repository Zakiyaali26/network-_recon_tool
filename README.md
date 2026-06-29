# Network Recon Tool

A lightweight, dependency-free Python network reconnaissance tool. Given a
target IP, hostname, or subnet, it will:

1. **Discover live hosts** (ICMP ping + TCP fallback for hosts that block ping)
2. **Scan for open TCP ports** (threaded connect scan)
3. **Grab service banners** on open ports
4. **Guess the OS** heuristically (TTL + open-port signals)
5. **Generate a report** (JSON for tooling, styled HTML for humans)

No third-party packages required — runs on stock Python 3.8+.

## ⚠️ Legal & Ethical Use

Only run this against systems and networks **you own or have explicit
written authorization to test.** Scanning networks without permission is
illegal in most jurisdictions even if no
"damage" occurs. The tool includes a confirmation prompt by default for
this reason. Good lawful targets to practice on:

- Your own home lab / VMs
- Deliberately vulnerable practice targets (e.g. Metasploitable, TryHackMe/HTB boxes)
- Systems with a signed scope-of-work / pentest authorization

## Usage

```bash
# Scan a single host you own, common ports, with confirmation prompt
python main.py 192.168.1.50

# Scan a whole subnet, custom port range, skip the prompt (scripting use)
python main.py 192.168.1.0/24 -p 1-1024 -y

# Scan a single already-known-up host, skip discovery, JSON only
python main.py 10.0.0.5 --skip-discovery --json-only -y -o my_scan

# Tune concurrency/timeouts for slower or flakier networks
python main.py 192.168.1.0/24 -t 50 --timeout 1.5
```

### Arguments

| Flag | Description |
|---|---|
| `target` | IP, hostname, or CIDR range (e.g. `10.0.0.0/24`) |
| `-p, --ports` | Ports to scan: `22,80,443` or `1-1024` (default: ~20 common ports) |
| `-t, --threads` | Max concurrent threads (default 100) |
| `--timeout` | Per-connection timeout in seconds (default 0.7) |
| `--skip-discovery` | Scan the target directly instead of ping-sweeping first |
| `-o, --output` | Output filename prefix (default `recon_report`) |
| `--json-only` | Skip the HTML report |
| `-y, --yes` | Skip the authorization confirmation prompt |

Output: `<prefix>.json` and `<prefix>.html` in the current directory.

## Architecture

```
main.py                 CLI orchestration
recon/
  host_discovery.py      is_alive(), discover_hosts()
  port_scanner.py         scan_port(), scan_host(), parse_ports()
  banner_grabber.py       grab_banner(), identify_service()
  fingerprint.py          get_ttl(), guess_os()
  report.py               generate_json(), generate_html()
```

Each module is standalone and independently testable/importable — e.g. you
could import just `port_scanner` into another script.

## Known limitations (good "next steps" to extend this project)

- **OS fingerprinting is heuristic**, not a real TCP/IP stack fingerprint
  (unlike nmap's `-O`). TTL values can be skewed by routing hops.
- **TCP connect scans are noisier/slower** than SYN scans (which need raw
  sockets + root). A good v2 feature: add an optional `scapy`-based SYN
  scan mode for users running as root/admin.
- **UDP scanning isn't implemented** — UDP is stateless and harder to do
  reliably without raw sockets; another solid extension.
- **No rate limiting / stealth options** — could add scan delay/jitter.
- **Banner grabbing for HTTPS doesn't do a TLS handshake** — could add
  `ssl.wrap_socket` to grab certs + `Server` headers over HTTPS.


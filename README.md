# Python Network Tools

A collection of small Python scripts for network discovery and port scanning, written while studying cyber security and networking. Each script builds on the last, from a basic socket check up to a threaded recon tool that sweeps a subnet, scans the live hosts and logs the results.

Everything uses the Python standard library, so there is nothing to install.

> **Use responsibly.** Only scan networks and systems you own or have explicit permission to test. `scanme.nmap.org` and your own lab are good targets for practice.

## The tools

| Script | What it does |
| --- | --- |
| `Recon_tool_Network+Port_Scanner.py` | Ping-sweeps a subnet (CIDR), then port-scans every live host with threads and writes a timestamped report to `network_recon_log.txt`. |
| `Mini_Port_Scanner_Advanced.py` | Threaded TCP port scanner with presets (well-known, web, common services) or custom ports and ranges such as `20-25,80,443`. Logs to `port_scan_log.txt` and can export results as CSV and/or JSON. |
| `Network_IP_Scanner.py` | Threaded ping sweep of a subnet that lists which hosts are up. |
| `Mini_Port_Scanner.py` | Simple interactive TCP scanner for a list of ports. |
| `TCP n UDP port scanner.py` | Checks ports 20 to 442 on a host over TCP or UDP. |
| `Network scanner_basic.py` | Early version: checks `192.168.0.1` to `.19` for an open port 135. |
| `Network scanner_Ipv4 and Ipv6.py` | Same idea for an IPv4 range and a single IPv6 address. |
| `Domain to IP finder.py` | Resolves a domain name to its IPv4 address. |

The first two are the most complete; the rest show how the scripts developed.

## Requirements

- Python 3.10 or newer
- No third-party packages
- The ping-sweep tools (`Recon_tool_Network+Port_Scanner.py` and `Network_IP_Scanner.py`) currently call Windows `ping` options (`-n`, `-w`). On Linux or macOS, change them to `-c 1 -W 1`.

## Usage

Clone the repository and run any script with Python 3. The interactive tools ask for their targets and options:

```bash
git clone https://github.com/JlexLAN/Python_Network_Tools.git
cd Python_Network_Tools
python Mini_Port_Scanner_Advanced.py
```

Example session:

```text
Enter host or IP (e.g. 127.0.0.1): scanme.nmap.org
Choose 1–4: 3            # common services preset
[OPEN]   22 (took 0.161s)
[OPEN]   80 (took 0.158s)
...
Open ports: 2
Export results? (n / csv / json / both): json
```

The early scripts (`Network scanner_basic.py`, `Network scanner_Ipv4 and Ipv6.py`, `Domain to IP finder.py`) have their targets set inside the file, so edit the values at the top before running them.

## What I practised

- TCP connections with `socket` and `connect_ex`, timeouts and TCP versus UDP behaviour
- Subnet handling with `ipaddress`
- Speeding up scans with `concurrent.futures` thread pools
- Logging, and exporting results as CSV and JSON

## Licence

[MIT](LICENSE)

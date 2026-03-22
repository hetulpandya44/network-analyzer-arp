# Network Analyzer with ARP

This project started as a small packet analysis dashboard and I cleaned it up into a simpler, portfolio-ready version. It focuses on ARP spoofing detection, basic packet summaries, and a small demo scan mode so the project can still be shown even when real packet capture is not available.

## Features

- Detects ARP cache poisoning by checking whether an IP suddenly maps to a different MAC address.
- Flags a simple TCP port scan pattern and a suspicious long DNS query in the demo traffic.
- Adds a CLI with text/JSON output so the project can be tested without opening the dashboard.
- Shows IP to MAC mappings clearly in both the CLI output and the Flask dashboard.
- Includes a demo CIDR scan mode for quick portfolio testing.
- Saves example output files in the `output/` folder.
- Keeps optional hooks for PCAP analysis and live capture when Scapy is installed.

## Tech Stack

- Python
- Flask
- Scapy (optional for real capture / PCAP analysis)

## Project Structure

```text
network-analyzer-arp/
├── app.py
├── cli.py
├── engine.py
├── requirements.txt
├── test_engine.py
├── docs/
├── logs/
├── output/
├── screenshots/
├── src/
│   └── network_analyzer_arp/
│       ├── core.py
│       ├── cli.py
│       ├── web.py
│       └── static/index.html
└── tests/
```

## Installation

```bash
python -m pip install -r requirements.txt
```

If you want to try real packet capture or PCAP parsing later, install Scapy too.

## Usage

Run the demo packet scenario:

```bash
python cli.py --demo --format text
```

Run the built-in scan preview:

```bash
python cli.py --scan-range 192.168.1.0/28 --demo-scan
```

Save JSON output:

```bash
python cli.py --demo --format json --save output/demo-results.json
```

Start the dashboard:

```bash
python app.py
```

Run tests:

```bash
python test_engine.py
```

## Sample Output

```text
Network Analyzer ARP - Summary
==============================
Total packets : 30
Threats       : 3
ARP entries   : 7

- CRITICAL: ARP Cache Poisoning | source=de:ad:be:ef:00:01
- HIGH: Port Scan Detected | source=203.0.113.5
- HIGH: Suspected DNS Exfiltration | source=192.168.1.20
```

Example files generated in this repo:

- `output/demo-results.txt`
- `output/demo-results.json`
- `output/scan-results.txt`

## Screenshots

![Demo CLI](screenshots/demo-cli.svg)

![Scan CLI](screenshots/scan-cli.svg)

## Notes

- The scan mode falls back to demo host data when Scapy is not installed.
- Live capture and PCAP analysis are still supported in code, but they need Scapy and proper permissions.
- More implementation notes are in [docs/implementation-notes.md](docs/implementation-notes.md).

## Future Improvements

- Add a small packet filter option in the CLI.
- Export a cleaner threat report table to CSV.
- Test the real scan mode on a Linux VM with Scapy installed.

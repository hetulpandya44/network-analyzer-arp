# Implementation Notes

- I kept the original demo-based packet logic, but moved it into `src/network_analyzer_arp/` so the project is easier to read.
- The analyzer now logs to `logs/network-analyzer.log` instead of mixing internal logs into the CLI output.
- ARP entries are shown as a clear IP to MAC table with a simple `stable` or `conflict detected` status.
- The scan mode validates CIDR input and can fall back to built-in sample hosts when Scapy is not installed.
- A small bug in the older state handling was avoided by switching to a re-entrant lock before threat creation.

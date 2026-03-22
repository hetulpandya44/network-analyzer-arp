from __future__ import annotations

import argparse
from pathlib import Path

from .core import (
    OUTPUT_DIR,
    analyze_pcap,
    format_results_as_text,
    format_scan_as_text,
    save_results,
    scan_ip_range,
    simulate_arp_spoof,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Simple network analyzer focused on ARP spoofing and demo packet inspection.",
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--demo", action="store_true", help="Run the built-in demo traffic scenario.")
    group.add_argument("--pcap", help="Analyze a PCAP file if Scapy is available.")
    group.add_argument("--scan-range", help="Scan a CIDR range like 192.168.1.0/24.")

    parser.add_argument(
        "--demo-scan",
        action="store_true",
        help="Use built-in sample hosts for scan mode instead of sending real ARP requests.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Choose console output format.",
    )
    parser.add_argument(
        "--save",
        help="Optional path to save the result. If omitted, a file is written to the output folder.",
    )
    return parser


def _default_output_path(kind: str, output_format: str) -> Path:
    extension = "json" if output_format == "json" else "txt"
    return OUTPUT_DIR / f"{kind}.{extension}"


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.scan_range:
            scan_result = scan_ip_range(args.scan_range, demo_mode=args.demo_scan)
            if args.format == "json":
                import json

                output_text = json.dumps(scan_result, indent=2)
            else:
                output_text = format_scan_as_text(scan_result)
            print(output_text)

            if args.save:
                Path(args.save).write_text(output_text, encoding="utf-8")
            elif args.format == "text":
                _default_output_path("scan-results", "text").write_text(output_text, encoding="utf-8")
            return 0

        if args.pcap:
            results = analyze_pcap(args.pcap)
            report_kind = "pcap-analysis"
        else:
            results = simulate_arp_spoof()
            report_kind = "demo-results"

        if args.format == "json":
            import json

            output_text = json.dumps(results, indent=2)
        else:
            output_text = format_results_as_text(results)

        print(output_text)

        if args.save:
            save_path = Path(args.save)
        else:
            save_path = _default_output_path(report_kind, args.format)

        save_results(results, save_path, output_format=args.format)
        return 0
    except (FileNotFoundError, PermissionError, RuntimeError, ValueError) as exc:
        print(f"Error: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

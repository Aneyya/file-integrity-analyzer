import argparse, json, sys
from pathlib import Path
from analyzer.engine import analyze_file
import core 


def cmd_scan(args: argparse.Namespace) -> int:
    target = Path(args.directory).resolve()
    if not target.exists() or not target.is_dir():
        print(f"Error: Directory not found: {target}", file=sys.stderr)
        return 1

    print(f"Scanning directory: {target} ...")
    current_snapshot = core.scan_directory(target)
    old_snapshot = core.load_snapshot_directory(target)

    if old_snapshot is None:
        snap_path = core.save_snapshot(current_snapshot, target)
        print(f"Baseline snapshot created ({len(current_snapshot)} files) -> {snap_path}")
        return 0

    diff = core.compare_snapshots(old_snapshot, current_snapshot)
    total_changes = (
        len(diff["added"])
        + len(diff["removed"])
        + len(diff["modified"])
        + len(diff["metadata_changed"])
    )

    print(
        f"Changes detected -> Added: {len(diff['added'])}, "
        f"Removed: {len(diff['removed'])}, "
        f"Modified: {len(diff['modified'])}, "
        f"Metadata changed: {len(diff['metadata_changed'])}"
    )

    if total_changes > 0:
        core.save_scan_report(target, diff)
        core.save_snapshot(current_snapshot, target)
    else:
        print("No integrity or metadata changes detected.")

    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    target = Path(args.file).resolve()
    if not target.exists() or not target.is_file():
        print(f"Error: File not found: {target}", file=sys.stderr)
        return 1

    result = analyze_file(target)

    if args.json:
        print(json.dumps(result, indent=2))
        return 0

    insp = result.get("inspection", {})
    meta = result.get("metadata", {})
    pe = result.get("pe_headers")
    obs = result.get("all_observations", [])

    print(f"File         : {result['file_path']}")
    print(f"Extension    : {insp.get('extension') or 'None'} | Magic: {insp.get('magic_hex') or 'Unknown'}")
    print(f"Entropy      : {insp.get('shannon_entropy', 'N/A')}")
    print(f"Created      : {meta.get('created_at')} | Modified: {meta.get('modified_at')}")
    print(f"Attributes   : {', '.join(meta.get('attributes', [])) or 'None'}")

    ads_streams = meta.get("ads_streams", [])
    if ads_streams:
        streams = ", ".join(f"{s['name']} ({s['size']} B)" for s in ads_streams)
        print(f"NTFS ADS     : {streams}")

    if pe:
        print(
            f"PE Header    : {pe['format']} | {pe['machine']} | "
            f"{pe['binary_type']} | Subsystem: {pe['subsystem']} | "
            f"Sections: {pe['section_count']}"
        )

    print(f"Observations : {', '.join(obs) if obs else 'None'}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    target = Path(args.directory).resolve()
    target_report_dir = core.get_report_dir(target, create=False)
    json_path = target_report_dir / "report.json"
    txt_path = target_report_dir / "report.txt"

    if args.json:
        if not json_path.exists():
            print(f"No JSON report found for: {target}", file=sys.stderr)
            return 1
        print(json_path.read_text(encoding="utf-8"))
        return 0

    if not txt_path.exists():
        print(f"No text report found for: {target}", file=sys.stderr)
        return 1

    print(txt_path.read_text(encoding="utf-8"))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fic",
        description="Offline File Integrity Checker & Static Analyzer for Windows",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser(
        "scan", help="Create a baseline snapshot or compare a directory against its snapshot"
    )
    scan_parser.add_argument("directory", help="Path to the directory to monitor")
    scan_parser.set_defaults(func=cmd_scan)

    inspect_parser = subparsers.add_parser(
        "inspect", help="Run read-only static analysis on a single file"
    )
    inspect_parser.add_argument("file", help="Path to the file to inspect")
    inspect_parser.add_argument(
        "--json", action="store_true", help="Output full analysis result as JSON"
    )
    inspect_parser.set_defaults(func=cmd_inspect)

    report_parser = subparsers.add_parser(
        "report", help="Display the latest integrity report for a directory"
    )
    report_parser.add_argument("directory", help="Path to the monitored directory")
    report_parser.add_argument(
        "--json", action="store_true", help="Output full scan history as JSON"
    )
    report_parser.set_defaults(func=cmd_report)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
import os, json, hashlib
from datetime import datetime
from pathlib import Path
from analyzer.engine import analyze_file

SNAPSHOT_DIR = Path("snapshots")
REPORT_DIR = Path("reports")

# Create folders if not exist
SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)
REPORT_DIR.mkdir(parents=True, exist_ok=True)


def compute_file_hash(path) -> str:
    sha = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(8192):
            sha.update(chunk)
    return sha.hexdigest()

def collect_file_state(path) -> dict:
    """Collects SHA-256 hash and basic filesystem metadata for a single file."""
    stat_info = os.stat(path)
    return {
        "sha256": compute_file_hash(path),
        "size": stat_info.st_size,
        "created_at": stat_info.st_birthtime,
        "modified_at": stat_info.st_mtime,
        "attributes": stat_info.st_file_attributes
    }


def scan_directory(directory) -> dict:
    """Scans a directory recursively and returns state metadata for each file."""
    result = {}
    base_path = Path(directory)

    for item in base_path.rglob("*"):
        if not item.is_file():
            continue
        try:
            full_path = str(item)
            result[full_path] = collect_file_state(item)
        except (PermissionError, OSError):
            continue

    return result

def get_name(directory) -> str:
    normalized = str(directory).rstrip("\\/")
    folder_name = Path(normalized).name
    short_hash = hashlib.sha1(normalized.encode("utf-8")).hexdigest()[:8]
    return f"{folder_name}_{short_hash}.json"

def get_report_dir(directory, create: bool = True) -> Path:
    """Returns (and optionally creates) a dedicated report subfolder for a monitored directory."""
    folder_id = get_name(directory).removesuffix(".json")
    target_report_dir = REPORT_DIR / folder_id
    if create:
        target_report_dir.mkdir(parents=True, exist_ok=True)
    return target_report_dir

def save_snapshot(snapshot: dict, directory) -> str:
    snapshot_path = SNAPSHOT_DIR / get_name(directory)

    data = {
        "directory": str(directory),
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "files": snapshot
    }

    with open(snapshot_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4)

    return str(snapshot_path)


def load_snapshot_directory(target_dir) -> dict | None:
    path = SNAPSHOT_DIR / get_name(target_dir)

    if not path.exists():
        return None

    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
        return data["files"]


def compare_snapshots(old: dict, new: dict) -> dict:
    old_files = set(old.keys())
    new_files = set(new.keys())

    added = sorted(new_files - old_files)
    removed = sorted(old_files - new_files)
    modified = []
    metadata_changed = []
    analysis = {}

    for f in added:
        analysis[f] = analyze_file(f, old_meta=None)

    for f in sorted(old_files & new_files):
        old_entry = old[f]
        new_entry = new[f]

        # Backward compatibility if an old snapshot stored only a hash string
        if isinstance(old_entry, str):
            if old_entry != new_entry["sha256"]:
                modified.append(f)
                analysis[f] = analyze_file(f, old_meta=None)
            continue

        if old_entry["sha256"] != new_entry["sha256"]:
            modified.append(f)
            analysis[f] = analyze_file(f, old_meta=old_entry)
        elif (
            old_entry.get("created_at") != new_entry.get("created_at")
            or old_entry.get("modified_at") != new_entry.get("modified_at")
            or old_entry.get("attributes") != new_entry.get("attributes")
        ):
            metadata_changed.append(f)
            analysis[f] = analyze_file(f, old_meta=old_entry)

    return {
        "added": added,
        "removed": removed,
        "modified": modified,
        "metadata_changed": metadata_changed,
        "analysis": analysis,
    }


def save_text_report(directory, scan_entry: dict) -> str:
    """Writes a human-readable text summary of the latest scan alongside the JSON report."""
    txt_path = get_report_dir(directory) / "report.txt"
    summary = scan_entry["summary"]
    details = scan_entry["details"]
    analysis = details["analysis"]

    lines = [
        "============================================================",
        "OFFLINE FILE INTEGRITY & STATIC ANALYSIS REPORT",
        "============================================================",
        f"Directory : {directory}",
        f"Scan time : {scan_entry['scan_time']}",
        "------------------------------------------------------------",
        f"Added: {summary['added']}",
        f"Removed: {summary['removed']}",
        f"Modified: {summary['modified']}",
        f"Metadata changed: {summary['metadata_changed']}",
        "------------------------------------------------------------",
    ]

    if details["removed"]:
        lines.append("\n[REMOVED FILES]")
        for f in details["removed"]:
            lines.append(f"  - {f}")

    if analysis:
        lines.append("\n[STATIC ANALYSIS OF CHANGED / NEW FILES]")
        for f, info in analysis.items():
            insp = info.get("inspection", {})
            meta = info.get("metadata", {})
            pe = info.get("pe_headers")
            obs = info.get("all_observations", [])

            lines.append(f"\nFile: {f}")
            lines.append(f"Entropy: {insp.get('shannon_entropy', 'N/A')}")
            lines.append(f"Extension: {insp.get('extension', '')} | Magic: {insp.get('magic_hex') or 'Unknown'}")
            lines.append(f"Attributes: {', '.join(meta.get('attributes', [])) or 'None'}")

            ads_streams = meta.get("ads_streams", [])
            if ads_streams:
                streams = ", ".join(s["name"] for s in ads_streams)
                lines.append(f"NTFS ADS: {streams}")

            if pe:
                lines.append(
                    f"PE Header: {pe['format']} | {pe['machine']} | "
                    f"{pe['binary_type']} | Sections: {pe['section_count']}"
                )

            lines.append(f"Observations: {', '.join(obs) if obs else 'None'}")
    else:
        lines.append("\nNo new or modified files required static inspection.")

    lines.append("\n============================================================\n")

    with open(txt_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    return str(txt_path)


def save_scan_report(directory, diff: dict) -> str:
    report_path = get_report_dir(directory) / "report.json"

    scan_entry = {
        "scan_time": datetime.now().isoformat(timespec="seconds"),
        "summary": {
            "added": len(diff.get("added", [])),
            "removed": len(diff.get("removed", [])),
            "modified": len(diff.get("modified", [])),
            "metadata_changed": len(diff.get("metadata_changed", []))
        },
        "details": diff
    }

    if report_path.exists():
        with open(report_path, "r", encoding="utf-8") as f:
            report_data = json.load(f)
    else:
        report_data = {
            "directory": str(directory),
            "scans": []
        }

    report_data["scans"].append(scan_entry)

    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report_data, f, indent=4)

    txt_path = save_text_report(directory, scan_entry)
    print(f"Scan report updated (JSON: {report_path} | TXT: {txt_path})")
    return str(report_path)
import json
from pathlib import Path
import core as cr


def run_scan():
    print("\n---- New scan -----\n")
    directory = input("Enter directory to scan: ").strip().strip('"')

    if not Path(directory).is_dir():
        print(f"\nDirectory does not exist: {directory}\n")
        return

    print("\nScanning directory...\n")
    snapshot = cr.scan_directory(directory)

    print(f"Found {len(snapshot)} files. Saving snapshot...\n")
    path = cr.save_snapshot(snapshot, directory)

    print(f"Snapshot saved to: {path}\n")


def compare_directory(directory, read_only):
    old_snapshot = cr.load_snapshot_directory(directory)

    print(f"\nScanning directory {directory} ...")
    new_snapshot = cr.scan_directory(directory)

    if old_snapshot is None:
        print("\nNo previous snapshot found for this directory.")
        print("Saving first snapshot now...")
        cr.save_snapshot(new_snapshot, directory)
        print("No data to compare.\n")
        return

    diff = cr.compare_snapshots(old_snapshot, new_snapshot)

    print("\n---- Changes since last scan -----\n")
    print("Added:", len(diff.get("added", [])))
    print("Removed:", len(diff.get("removed", [])))
    print("Modified:", len(diff.get("modified", [])))
    print("Metadata changed:", len(diff.get("metadata_changed", [])))

    if not read_only:
        answer = input("\nDo you want to update the snapshot (y/n): ").strip().lower()
        if answer == "y":
            cr.save_snapshot(new_snapshot, directory)
            print("\nSnapshot updated.\n")
        else:
            print("\nSnapshot not updated.\n")
    else:
        print("\nSnapshot not updated (Read-Only Mode).\n")

    report_path = cr.save_scan_report(directory, diff)
    print(f"Scan report: {report_path}\n")


def compare_scan():
    print("\n---- Compare scan -----\n")
    directory = input("Enter directory to compare: ").strip()
    if not Path(directory).is_dir():
        print(f"\nDirectory does not exist: {directory}\n")
        return

    compare_directory(directory, False)


def compare_all_snapshots():
    print("\n---- Compare all saved snapshots -----\n")

    snapshot_files = sorted(cr.SNAPSHOT_DIR.glob("*.json"))

    if not snapshot_files:
        print("No snapshots found.")
        return

    for path in snapshot_files:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            directory = data["directory"]

        if not Path(directory).is_dir():
            print(f"Skipping missing directory: {directory}\n")
            continue

        compare_directory(directory, True)

    print("\n All snapshots processed.\n")

def main():
    print("---- Offline File Integrity Checker -----\n")

    while True:
        print("1. Run basic scan \n")
        print("2. Run and compare scan \n")
        print("3. Compare all saved snapshots\n")
        print("4. Exit \n")

        choice = input("Select option: ").strip()

        if choice == "1":
            run_scan()
        elif choice == "2":
            compare_scan()
        elif choice == "3":
            compare_all_snapshots()
        elif choice == "4":
            print("\nGoodbye :))")
            break
        else:
            print("Invalid option! Try again :)) \n")


if __name__ == "__main__":
    main()
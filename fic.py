import os, json
from core import (scan_directory,
                  save_snapshot,
                  compare_snapshots,
                  load_snapshot_directory,
                  save_scan_report)


def run_scan():
    print("\n---- New scan -----\n")
    directory = input("Enter directory to scan: ")

    print("\nScanning directory...\n")
    snapshot = scan_directory(directory)

    print(f"Found {len(snapshot)} files. Saving snapshot...\n")
    path = save_snapshot(snapshot, directory)

    print(f"Snapshot save to: {path}\n")

def compare_directory(directory: str, read_only: bool):
    # Load snapshot for directory
    old_snapshot = load_snapshot_directory(directory)

    print(f"\nScanning directory {directory} ...")
    new_snapshot = scan_directory(directory)

    if old_snapshot is None:
        print("\nNo previous snapshot found for this directory.")
        print("Saving first snapshot now...")
        save_snapshot(new_snapshot, directory)
        print("No data to compare.\n")
        return

    # Compare with old snapshot
    diff = compare_snapshots(old_snapshot, new_snapshot)

    print("\n---- Changes since last scan -----\n")
    print("Added: ", len(diff["added"]))
    print("Removed: ", len(diff["removed"]))
    print("Modified: ", len(diff["modified"]))

    if not read_only:
        answer = input("\nDo you want update the snapshot (y/n): ")
        if answer == "y":
            # Save updated snapshot
            save_snapshot(new_snapshot, directory)
            print("\nSnapshot updated.\n")
        else:
            print("\nSnapshot not updated.\n")
    else:
        print("\nSnapshot not updated (Read-Only Mode).\n")

    # Always add scan changes to report
    report_path = save_scan_report(directory, diff)
    print(f"Scan report: {report_path}\n")

def compare_scan():
    print ("\n---- Compare scan -----\n")
    directory = input("Enter directory to compare: ")
    compare_directory(directory, False)

def compare_all_snapshots():
    print("\n---- Compare all saved snapshots -----\n")

    snapshot_files = os.listdir("snapshots")

    if not snapshot_files:
        print("No snapshots found.")
        return

    for file in snapshot_files:
        path = os.path.join("snapshots", file)
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            directory = data["directory"]

        compare_directory(directory, True)

    print("\n All snapshots processed.\n")

def main():
    print("---- Offline File Integrity Checker -----\n")

    while True:
        print("1. Run basic scan \n")
        print("2. Run and compare scan \n")
        print("3. Compare all saved snapshots\n")
        print("4. Exit \n")

        choice = input("Select option: ")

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
from core import *

def run_scan():
    print("\n---- New Scan -----\n")
    directory = input("Enter directory to scan: ")

    print("\nScanning directory...\n")
    snapshot = scan_directory(directory)

    print(f"Found {len(snapshot)} files. Saving snapshot...\n")
    path = save_snapshot(snapshot, directory)

    print(f"Snapshot save to: {path}\n")

def compare_scan():
    print ("\n---- Compare Scan -----\n")
    directory = input("Enter directory to compare: ")

    # Load snapshot for directory
    old_snapshot, stored_dir = load_snapshot_directory(directory)

    print("\nScanning directory...")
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
    print("Addes: ", len(diff["added"]))
    print("Removed: ", len(diff["removed"]))
    print("Modified: ", len(diff["modified"]))

    # Save updated snapshot and report
    save_snapshot(new_snapshot, directory)
    report_path = save_scan_report(directory, diff)
    print("\nNew update snapshot saved.\n")
    print(f"Scan report: {report_path}\n")

def main():
    print("---- Offline File Integrity Checker -----\n")

    while True:
        print("1. Run basic scan \n")
        print("2. Run and compare scan \n")
        print("3. Exit \n")

        choice = input("Select option: ")

        if choice == "1":
            run_scan()
        elif choice == "2":
            compare_scan()
        elif choice == "3":
            print("\nGoodbye :))")
            break
        else:
            print("Invalid option! Try again :)) \n")


if __name__ == "__main__":
    main()
from core import scan_directory, save_snapshot

def main():
    print("----Offline File Integrity Checker-----\n")
    directory = input("Enter directory to scan: ")

    print("\nScanning directory...\n")
    snapshot = scan_directory(directory)

    print(f"Found {len(snapshot)} files. Saving snapshot...\n")
    path = save_snapshot(snapshot, directory)

    print(f"Snapshot save to: {path}")

if __name__ == "__main__":
    main()
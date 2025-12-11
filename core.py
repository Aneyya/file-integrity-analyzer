import os
import hashlib
import json
from datetime import datetime

snapshot_dir = "snapshots"
report_dir = "reports"

# Create folders if not exist
os.makedirs(snapshot_dir, exist_ok=True)
os.makedirs(report_dir, exist_ok=True)

def compute_file_hash(path:str):
    sha = hashlib.sha256() # Create hash object
    with open(path, "rb") as f:
        while chunk := f.read(8192):
            sha.update(chunk)
    return sha.hexdigest() # Return hash string

# Scan a directory recursively
def scan_directory(directory: str):
    result = {}
    for root, _, files in os.walk(directory):
        for f in files:
            full_path=os.path.join(root, f)
            result[full_path]=compute_file_hash(full_path)
    return result


def save_snapshot(snapshot: dict, directory: str):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"{timestamp}.json" # Each snapshot file is named with the timestamp.
    snapshot_path = os.path.join(snapshot_dir, filename)

    data = {
        "directory": directory,
        "timestamp": timestamp,
        "files": snapshot
    }

    with open(snapshot_path, "w") as f: # Write snapshot JSON
        json.dump(data, f, indent=4)

    return snapshot_path



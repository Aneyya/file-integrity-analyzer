import os, json
import hashlib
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

def get_name(directory: str):
    folder_name = os.path.basename(directory.rstrip("\\/"))
    short_hash = hashlib.sha1(directory.encode("utf-8")).hexdigest()[:8]

    return f"{folder_name}_{short_hash}.json"

def save_snapshot(snapshot: dict, directory: str):
    filename = get_name(directory) # Each snapshot file is named by directory.
    snapshot_path = os.path.join(snapshot_dir, filename)

    data = {
        "directory": directory,
        "timestamp": datetime.now().isoformat(),
        "files": snapshot
    }

    with open(snapshot_path, "w") as f: # Write snapshot JSON
        json.dump(data, f, indent=4)

    return snapshot_path

def load_snapshot_directory(target_dir: str):
    name = get_name(target_dir)
    path = os.path.join(snapshot_dir, name)

    if not os.path.exists(path):
        return None, None # No snapshot found for this folder

    with open(path) as f:
        data = json.load(f)
        return data["files"], data["directory"]


def compare_snapshots(old: dict, new: dict):
    old_files = set(old.keys())
    new_files = set(new.keys())

    added = list(new_files - old_files)
    removed = (old_files - new_files)

    modified = []
    for f in old_files & new_files:
        if old[f] != new[f]:
            modified.append(f)

    return {
        "added": added,
        "removed": removed,
        "modified": modified
    }

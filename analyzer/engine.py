from pathlib import Path
from analyzer.metadata import analyze_metadata
from analyzer.file_inspect import inspect_file
from analyzer.pe_parser import parse_pe_headers


def analyze_file(path, old_meta: dict | None = None) -> dict:
    """Runs all static analysis modules on a single file in read-only mode."""
    file_path = Path(path)
    result = {
        "file_path": str(file_path),
        "file_name": file_path.name,
        "metadata": {},
        "inspection": {},
        "pe_headers": None,
        "all_observations": [],
    }

    try:
        meta_res = analyze_metadata(file_path, old_meta=old_meta)
        result["metadata"] = meta_res
        result["all_observations"].extend(meta_res.get("observations", []))
    except (PermissionError, OSError) as exc:
        result["all_observations"].append(f"metadata_error:{type(exc).__name__}")

    try:
        inspect_res = inspect_file(file_path)
        result["inspection"] = inspect_res
        result["all_observations"].extend(inspect_res.get("observations", []))
    except (PermissionError, OSError) as exc:
        result["all_observations"].append(f"inspection_error:{type(exc).__name__}")

    magic_hex = result["inspection"].get("magic_hex")
    ext = result["inspection"].get("extension", "")
    if magic_hex == "4D5A" or ext in {".exe", ".dll", ".sys", ".scr", ".ocx"}:
        try:
            pe_res = parse_pe_headers(file_path)
            result["pe_headers"] = pe_res
            if pe_res:
                result["all_observations"].extend(pe_res.get("observations", []))
        except (PermissionError, OSError) as exc:
            result["all_observations"].append(f"pe_parse_error:{type(exc).__name__}")

    return result
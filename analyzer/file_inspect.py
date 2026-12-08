import math
from collections import Counter
from pathlib import Path


MAGIC_SIGNATURES = [
    (b"MZ", {".exe", ".dll", ".sys", ".scr", ".ocx"}),
    (b"%PDF-", {".pdf"}),
    (b"\x89PNG\r\n\x1a\n", {".png"}),
    (b"\xff\xd8\xff", {".jpg", ".jpeg"}),
    (b"GIF87a", {".gif"}),
    (b"GIF89a", {".gif"}),
    (b"PK\x03\x04", {".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk"}),
    (b"Rar!\x1a\x07", {".rar"}),
    (b"7z\xbc\xaf\x27\x1c", {".7z"}),
    (b"\x1f\x8b", {".gz", ".tgz"}),
    (b"BM", {".bmp"}),
    (b"{\\rtf", {".rtf"}),
]

DECOY_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".txt", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".mp3", ".mp4", ".zip",
}

EXECUTABLE_OR_SCRIPT_EXTENSIONS = {
    ".exe", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs",
    ".vbe", ".js", ".jse", ".wsf", ".wsh", ".msi", ".hta", ".pif", ".lnk",
}

BIDI_CONTROL_CHARS = {
    "\u202a",  # LRE
    "\u202b",  # RLE
    "\u202c",  # PDF
    "\u202d",  # LRO
    "\u202e",  # RLO (RTLO)
    "\u2066",  # LRI
    "\u2067",  # RLI
    "\u2068",  # FSI
    "\u2069",  # PDI
}


def compute_shannon_entropy(path) -> float:
    """Calculates Shannon entropy (0.0 - 8.0) of a file by reading byte chunks."""
    byte_counts = Counter()
    total_bytes = 0

    with open(path, "rb") as f:
        while chunk := f.read(8192):
            byte_counts.update(chunk)
            total_bytes += len(chunk)

    if total_bytes == 0:
        return 0.0

    entropy = 0.0
    for count in byte_counts.values():
        probability = count / total_bytes
        entropy -= probability * math.log2(probability)

    return round(entropy, 4)


def detect_magic_type(header: bytes) -> tuple[str | None, set[str]]:
    """Matches file header bytes against known magic signatures."""
    for signature, valid_exts in MAGIC_SIGNATURES:
        if header.startswith(signature):
            return signature.hex().upper(), valid_exts
    return None, set()


def inspect_filename(filename) -> dict:
    """Checks filename for RTLO/bidi characters and double extensions."""
    suffixes = [ext.lower() for ext in Path(filename).suffixes]
    has_rtlo = any(char in filename for char in BIDI_CONTROL_CHARS)

    has_double_extension = False
    if len(suffixes) >= 2:
        prev_ext = suffixes[-2]
        last_ext = suffixes[-1]
        if prev_ext in DECOY_EXTENSIONS and last_ext in EXECUTABLE_OR_SCRIPT_EXTENSIONS:
            has_double_extension = True

    return {
        "has_rtlo": has_rtlo,
        "has_double_extension": has_double_extension,
        "suffixes": suffixes,
    }


def inspect_file(path) -> dict:
    """Performs static content and filename inspection on a file."""
    file_path = Path(path)
    extension = file_path.suffix.lower()

    with open(file_path, "rb") as f:
        header = f.read(16)

    matched_magic, expected_exts = detect_magic_type(header)
    entropy = compute_shannon_entropy(file_path)
    name_info = inspect_filename(file_path.name)

    observations = []

    if matched_magic and extension and extension not in expected_exts:
        observations.append("extension_magic_mismatch")

    if name_info["has_rtlo"]:
        observations.append("rtlo_character_detected")

    if name_info["has_double_extension"]:
        observations.append("double_extension_detected")

    if entropy >= 7.2:
        observations.append("high_entropy")

    return {
        "extension": extension,
        "magic_hex": matched_magic,
        "expected_extensions": sorted(expected_exts),
        "shannon_entropy": entropy,
        "has_rtlo": name_info["has_rtlo"],
        "has_double_extension": name_info["has_double_extension"],
        "observations": observations,
    }
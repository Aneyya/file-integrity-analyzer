import math, struct
from collections import Counter
from datetime import datetime, timezone


MACHINE_TYPES = {
    0x014C: "x86 (32-bit)",
    0x8664: "x64 (AMD64)",
    0x01C0: "ARM",
    0xAA64: "ARM64",
}

SUBSYSTEM_TYPES = {
    1: "Native",
    2: "Windows GUI",
    3: "Windows Console (CUI)",
    9: "Windows CE GUI",
    10: "EFI Application",
}

IMAGE_FILE_DLL = 0x2000


def _bytes_entropy(data: bytes) -> float:
    """Calculates Shannon entropy for a raw byte buffer."""
    if not data:
        return 0.0

    counts = Counter(data)
    total = len(data)
    entropy = 0.0

    for count in counts.values():
        prob = count / total
        entropy -= prob * math.log2(prob)

    return round(entropy, 4)


def parse_pe_headers(path) -> dict | None:
    """Parses basic DOS, COFF, Optional headers, and Section Table of a Windows PE file.
    None if the file is not a valid PE binary."""
    with open(path, "rb") as f:
        data = f.read()

    if len(data) < 64 or data[:2] != b"MZ":
        return None

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]

    if e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return None

    coff_offset = e_lfanew + 4
    (
        machine,
        num_sections,
        time_date_stamp,
        size_of_opt_header,
        characteristics,
    ) = struct.unpack_from("<HHI8xHH", data, coff_offset)

    opt_offset = coff_offset + 20
    pe_format = "Unknown"
    entry_point = None
    subsystem = None

    if size_of_opt_header >= 2 and opt_offset + size_of_opt_header <= len(data):
        opt_magic = struct.unpack_from("<H", data, opt_offset)[0]
        if opt_magic == 0x10B:
            pe_format = "PE32 (32-bit)"
        elif opt_magic == 0x20B:
            pe_format = "PE32+ (64-bit)"

        if size_of_opt_header >= 20:
            entry_point = struct.unpack_from("<I", data, opt_offset + 16)[0]

        if size_of_opt_header >= 70:
            subsystem_code = struct.unpack_from("<H", data, opt_offset + 68)[0]
            subsystem = SUBSYSTEM_TYPES.get(subsystem_code, f"Other ({subsystem_code})")

    section_table_offset = opt_offset + size_of_opt_header
    sections = []
    observations = []

    for i in range(num_sections):
        sec_offset = section_table_offset + (i * 40)
        if sec_offset + 40 > len(data):
            break

        raw_name = data[sec_offset:sec_offset + 8]
        sec_name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace")

        (
            virtual_size,
            virtual_addr,
            raw_size,
            raw_ptr,
        ) = struct.unpack_from("<IIII", data, sec_offset + 8)

        sec_entropy = 0.0
        if raw_size > 0 and raw_ptr + raw_size <= len(data):
            sec_bytes = data[raw_ptr:raw_ptr + raw_size]
            sec_entropy = _bytes_entropy(sec_bytes)

        sections.append({
            "name": sec_name,
            "virtual_size": virtual_size,
            "virtual_address": hex(virtual_addr),
            "raw_size": raw_size,
            "entropy": sec_entropy,
        })

        if raw_size == 0 and virtual_size > 0:
            observations.append(f"section_{sec_name}_zero_raw_size")
        if sec_entropy >= 7.2:
            observations.append(f"section_{sec_name}_high_entropy")

    try:
        compile_time = datetime.fromtimestamp(time_date_stamp, tz=timezone.utc).isoformat()
    except (OSError, OverflowError, ValueError):
        compile_time = None
        observations.append("invalid_compile_timestamp")

    if time_date_stamp == 0:
        observations.append("zero_compile_timestamp")
    elif time_date_stamp > datetime.now(tz=timezone.utc).timestamp():
        observations.append("future_compile_timestamp")

    if num_sections == 0 or num_sections > 15:
        observations.append("unusual_section_count")

    is_dll = bool(characteristics & IMAGE_FILE_DLL)

    return {
        "is_pe": True,
        "format": pe_format,
        "machine": MACHINE_TYPES.get(machine, hex(machine)),
        "binary_type": "DLL" if is_dll else "EXE",
        "compile_timestamp_utc": compile_time,
        "entry_point": hex(entry_point) if entry_point is not None else None,
        "subsystem": subsystem,
        "section_count": num_sections,
        "sections": sections,
        "observations": observations,
    }
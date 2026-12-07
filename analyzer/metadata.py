import os, stat, ctypes
from ctypes import wintypes
from datetime import datetime

FindStreamInfoStandard = 0
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


class WIN32_FIND_STREAM_DATA(ctypes.Structure):
    _fields_ = [
        ("StreamSize", wintypes.LARGE_INTEGER),
        ("cStreamName", wintypes.WCHAR * 296),
    ]

# Configure Windows API signatures once at module load
if os.name == "nt":
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.FindFirstStreamW.argtypes = [
        wintypes.LPCWSTR,
        ctypes.c_int,
        ctypes.POINTER(WIN32_FIND_STREAM_DATA),
        wintypes.DWORD,
    ]
    kernel32.FindFirstStreamW.restype = wintypes.HANDLE

    kernel32.FindNextStreamW.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(WIN32_FIND_STREAM_DATA),
    ]
    kernel32.FindNextStreamW.restype = wintypes.BOOL

    kernel32.FindClose.argtypes = [wintypes.HANDLE]
    kernel32.FindClose.restype = wintypes.BOOL
else:
    kernel32 = None


def decode_windows_attributes(attr_mask) -> list[str]:
    """Translates Windows st_file_attributes bitmask into human-readable flags."""
    if attr_mask is None:
        return []

    flag_map = {
        stat.FILE_ATTRIBUTE_READONLY: "READONLY",
        stat.FILE_ATTRIBUTE_HIDDEN: "HIDDEN",
        stat.FILE_ATTRIBUTE_SYSTEM: "SYSTEM",
        stat.FILE_ATTRIBUTE_ARCHIVE: "ARCHIVE",
        stat.FILE_ATTRIBUTE_TEMPORARY: "TEMPORARY",
        stat.FILE_ATTRIBUTE_COMPRESSED: "COMPRESSED",
        stat.FILE_ATTRIBUTE_ENCRYPTED: "ENCRYPTED",
        stat.FILE_ATTRIBUTE_REPARSE_POINT: "REPARSE_POINT",
    }

    return [name for bit, name in flag_map.items() if attr_mask & bit]


def get_ntfs_ads(path) -> list[dict]:
    """Enumerates non-default NTFS Alternate Data Streams using Windows API."""
    if kernel32 is None:
        return []

    stream_data = WIN32_FIND_STREAM_DATA()
    handle = kernel32.FindFirstStreamW(
        str(path),
        FindStreamInfoStandard,
        ctypes.byref(stream_data),
        0,
    )

    if handle == INVALID_HANDLE_VALUE:
        return []

    ads_list = []
    try:
        while True:
            stream_name = stream_data.cStreamName
            # Ignore default unnamed file content stream
            if stream_name and stream_name != "::$DATA":
                ads_list.append({
                    "name": stream_name,
                    "size": stream_data.StreamSize,
                })

            if not kernel32.FindNextStreamW(handle, ctypes.byref(stream_data)):
                break
    finally:
        kernel32.FindClose(handle)

    return ads_list


def format_ts(ts) -> str | None:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts).isoformat(timespec="seconds")


def analyze_metadata(path, old_meta: dict | None = None) -> dict:
    """Analyzes timestamps, Windows file attributes, and NTFS ADS for a file."""
    stat_info = os.stat(path)
    created_at = stat_info.st_birthtime
    modified_at = stat_info.st_mtime
    attr_mask = stat_info.st_file_attributes

    attributes = decode_windows_attributes(attr_mask)
    ads_streams = get_ntfs_ads(path)
    observations = []

    if modified_at < created_at:
        observations.append("modified_before_created")

    if "HIDDEN" in attributes:
        observations.append("hidden_attribute_set")
    if "SYSTEM" in attributes:
        observations.append("system_attribute_set")
    if ads_streams:
        observations.append("ntfs_ads_detected")

    if isinstance(old_meta, dict):
        old_created = old_meta.get("created_at")
        old_modified = old_meta.get("modified_at")
        old_attrs = decode_windows_attributes(old_meta.get("attributes"))

        if old_created is not None and created_at != old_created:
            observations.append("created_timestamp_changed")
        if old_modified is not None and modified_at < old_modified:
            observations.append("modified_timestamp_backdated")
        if set(attributes) != set(old_attrs):
            observations.append("attributes_changed")

    return {
        "created_at": format_ts(created_at),
        "modified_at": format_ts(modified_at),
        "attributes": attributes,
        "ads_streams": ads_streams,
        "observations": observations,
    }
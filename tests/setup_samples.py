import os, struct
from pathlib import Path

SAMPLES_DIR = Path(__file__).parent / "samples"


def create_test_samples() -> None:
    SAMPLES_DIR.mkdir(parents=True, exist_ok=True)

    (SAMPLES_DIR / "readme_notes.txt").write_text(
        "Standard project notes for baseline integrity testing.\n",
        encoding="utf-8",
    )

    (SAMPLES_DIR / "faktura_2026.pdf.exe").write_bytes(b"MZ\x90\x00\x03\x00\x00\x00")

    (SAMPLES_DIR / "zdjecie_wakacje.jpg").write_bytes(b"MZ\x90\x00\x03\x00\x00\x00")

    (SAMPLES_DIR / "raport_\u202egnp.exe").write_bytes(b"MZ\x00\x00")

    rng = os.urandom(4096)
    (SAMPLES_DIR / "encrypted_payload.bin").write_bytes(rng)

    dos_header = bytearray(0x40)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 0x3C, 0x40)
    coff_header = struct.pack("<HHI8xHH", 0x8664, 0, 0, 0, 0x0002)
    (SAMPLES_DIR / "suspicious_stub.exe").write_bytes(
        bytes(dos_header) + b"PE\x00\x00" + coff_header
    )

    print(f"Created 6 test samples in: {SAMPLES_DIR.resolve()}")


if __name__ == "__main__":
    create_test_samples()
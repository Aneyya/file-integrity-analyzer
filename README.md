# Offline File Integrity Checker & Static Analyzer

Offline file integrity monitoring and read-only static analysis tool designed for Windows (NTFS / PE environments). Built entirely with the Python standard library (`pathlib`, `hashlib`, `ctypes`, `struct`, `argparse`, `unittest`) with zero external dependencies.

Polska wersja dokumentacji znajduje się w pliku [README_PL.md](README_PL.md).

## Features

- **Directory Integrity Monitoring (`core.py`):** Recursive SHA-256 hashing, baseline snapshot creation, and state comparison detecting `added`, `removed`, `modified`, and `metadata_changed` files.
- **Windows Metadata & NTFS Forensics (`analyzer/metadata.py`):** Windows file attribute decoding (`HIDDEN`, `SYSTEM`, `READONLY`, etc.), timestamp anomaly detection (*timestomping* / backdated timestamps), and direct WinAPI enumeration of NTFS Alternate Data Streams (ADS).
- **Static Content & Filename Inspection (`analyzer/file_inspect.py`):** Streaming Shannon entropy calculation (`0.0-8.0`), file header magic bytes verification against extensions, double-extension decoy detection, and Unicode RTLO/Bidi control character checks.
- **PE Header & Section Parser (`analyzer/pe_parser.py`):** Safe binary parsing of DOS, COFF, Optional headers, and Section Table (including per-section entropy) for Windows `.exe` / `.dll` binaries without execution.
- **Grouped Reporting:** Per-directory report folders (`reports/<folder>_<hash>/`) containing full JSON scan history (`report.json`) and human-readable summaries (`report.txt`).

## Project Structure

    file_integrity_analyzer/
    ├── analyzer/
    │   ├── engine.py         # Orchestrates all static analysis modules
    │   ├── file_inspect.py   # Entropy, magic bytes, RTLO, and double-extension checks
    │   ├── metadata.py       # Windows attributes, timestamps, and NTFS ADS (WinAPI)
    │   └── pe_parser.py      # Binary DOS/COFF/Optional/Section parser for PE files
    ├── tests/
    │   ├── setup_samples.py  # Generates safe local test fixtures in tests/samples/
    │   └── test_fic.py       # Unit and integration test suite (unittest)
    ├── core.py               # Snapshot hashing, comparison, and report generation
    ├── fic.py                # Command-line interface (argparse)
    ├── README.md             # English documentation
    └── README_PL.md          # Polish documentation

## Usage

### 1. Create a baseline snapshot (first run) or scan for changes (subsequent runs)
``` bash
python fic.py scan C:\\path\\to\\directory
```
### 2. Run read-only static analysis on a single file or recursively on a directory
``` bash
python fic.py inspect C:\\path\\to\\file.exe
python fic.py inspect C:\\path\\to\\directory
python fic.py inspect C:\\path\\to\\file.exe --json
```
### 3. View the latest integrity report for a monitored directory
``` bash
python fic.py report C:\\path\\to\\directory
python fic.py report C:\\path\\to\\directory --json
``` 

## Running Tests

### Generate local test fixtures (optional, also triggered automatically by tests)
``` bash
python tests/setup_samples.py
```
### Run the automated test suite
``` bash
    python -m unittest discover -s tests -v
```

**Note:** Test fixtures generated in `tests/samples/` contain synthetic `MZ` headers and Unicode RTLO characters for parser testing and are excluded from Git via `.gitignore` to avoid antivirus false positives.

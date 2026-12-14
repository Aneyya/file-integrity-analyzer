# Offline File Integrity Checker & Static Analyzer

Narzędzie offline do monitorowania integralności plików oraz bezpiecznej analizy statycznej w środowisku Windows (NTFS / PE). Zbudowane w całości w oparciu o bibliotekę standardową Pythona (`pathlib`, `hashlib`, `ctypes`, `struct`, `argparse`, `unittest`) — bez żadnych zewnętrznych zależności.

English documentation is available in [README.md](README.md).

## Funkcjonalności

- **Monitorowanie integralności katalogów (`core.py`):** Rekurencyjne obliczanie skrótów SHA-256, tworzenie bazowych migawek (*snapshots*) oraz porównywanie stanu z wykrywaniem plików dodanych (`added`), usuniętych (`removed`), zmodyfikowanych (`modified`) i o zmienionych metadatach (`metadata_changed`).
- **Analiza metadanych Windows i NTFS (`analyzer/metadata.py`):** Dekodowanie atrybutów systemowych (`HIDDEN`, `SYSTEM`, `READONLY` itd.), wykrywanie anomalii znaczników czasu (*timestomping*) oraz bezpośrednie wyliczanie alternatywnych strumieni danych NTFS (ADS) przez WinAPI.
- **Statyczna inspekcja zawartości i nazwy (`analyzer/file_inspect.py`):** Strumieniowe obliczanie entropii Shannona (`0.0-8.0`), weryfikacja nagłówków *magic bytes* względem rozszerzenia, wykrywanie podwójnych rozszerzeń oraz znaków sterujących Unicode RTLO/Bidi.
- **Parser nagłówków i sekcji PE (`analyzer/pe_parser.py`):** Bezpieczne parsowanie binarne nagłówków DOS, COFF, Optional oraz tablicy sekcji (wraz z entropią dla każdej sekcji z osobna) dla plików `.exe` / `.dll` bez ich uruchamiania.
- **Pogrupowane raportowanie:** Dedykowane podkatalogi raportów dla każdego monitorowanego folderu (`reports/<folder>_<hash>/`) zawierające pełną historię skanów (`report.json`) oraz czytelne podsumowanie ostatniego skanu (`report.txt`).

## Struktura projektu

    file_integrity_analyzer/
    ├── analyzer/
    │   ├── engine.py         # Orkiestrator łączący wszystkie moduły analizy statycznej
    │   ├── file_inspect.py   # Entropia Shannona, magic bytes, RTLO i podwójne rozszerzenia
    │   ├── metadata.py       # Atrybuty Windows, znaczniki czasu oraz NTFS ADS (WinAPI)
    │   └── pe_parser.py      # Binarny parser nagłówków DOS/COFF/Optional i sekcji PE
    ├── tests/
    │   ├── setup_samples.py  # Generator bezpiecznych próbek testowych w tests/samples/
    │   └── test_fic.py       # Zestaw testów jednostkowych i integracyjnych (unittest)
    ├── core.py               # Haszowanie, porównywanie snapshotów i generowanie raportów
    ├── fic.py                # Interfejs wiersza poleceń (argparse)
    ├── README.md             # Dokumentacja w języku angielskim
    └── README_PL.md          # Dokumentacja w języku polskim

## Użycie

### 1. Utwórz bazowy snapshot (pierwsze uruchomienie) lub przeskanuj katalog pod kątem zmian
``` bash
python fic.py scan C:\\sciezka\\do\\katalogu
```

### 2. Wykonaj statyczną analizę pojedynczego pliku lub całego katalogu w trybie tylko do odczytu
``` bash
python fic.py inspect C:\\sciezka\\do\\pliku.exe
python fic.py inspect C:\\sciezka\\do\\katalogu
python fic.py inspect C:\\sciezka\\do\\pliku.exe --json
```

### 3. Wyświetl najnowszy raport integralności dla monitorowanego katalogu
``` bash
python fic.py report C:\\sciezka\\do\\katalogu
python fic.py report C:\\sciezka\\do\\katalogu --json
``` 

## Uruchamianie testów

### Wygeneruj lokalne próbki testowe (opcjonalnie — testy generują je też automatycznie)
``` bash
python tests/setup_samples.py
```

### Uruchom zestaw testów automatycznych
``` bash
    python -m unittest discover -s tests -v
```

**Uwaga:** Próbki generowane w `tests/samples/` zawierają syntetyczne nagłówki `MZ` oraz znaki Unicode RTLO na potrzeby testów parsera i są wykluczone z Gita w `.gitignore`, aby uniknąć fałszywych alarmów programów antywirusowych.

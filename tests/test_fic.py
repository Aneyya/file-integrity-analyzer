import tempfile, unittest
from pathlib import Path
from unittest.mock import patch

import core
from analyzer.engine import analyze_file
from analyzer.file_inspect import compute_shannon_entropy, inspect_file
from analyzer.pe_parser import parse_pe_headers
from tests.setup_samples import SAMPLES_DIR, create_test_samples


class TestPreparedSamples(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not SAMPLES_DIR.exists() or not any(SAMPLES_DIR.iterdir()):
            create_test_samples()

    def test_clean_text_sample(self):
        res = analyze_file(SAMPLES_DIR / "readme_notes.txt")
        self.assertEqual(res["all_observations"], [])

    def test_double_extension_sample(self):
        res = inspect_file(SAMPLES_DIR / "faktura_2026.pdf.exe")
        self.assertTrue(res["has_double_extension"])
        self.assertIn("double_extension_detected", res["observations"])

    def test_magic_mismatch_sample(self):
        res = inspect_file(SAMPLES_DIR / "zdjecie_wakacje.jpg")
        self.assertEqual(res["magic_hex"], "4D5A")
        self.assertIn("extension_magic_mismatch", res["observations"])

    def test_rtlo_sample(self):
        res = inspect_file(SAMPLES_DIR / "raport_\u202egnp.exe")
        self.assertTrue(res["has_rtlo"])
        self.assertIn("rtlo_character_detected", res["observations"])

    def test_high_entropy_sample(self):
        sample = SAMPLES_DIR / "encrypted_payload.bin"
        self.assertGreaterEqual(compute_shannon_entropy(sample), 7.2)
        res = inspect_file(sample)
        self.assertIn("high_entropy", res["observations"])

    def test_synthetic_pe_sample(self):
        res = analyze_file(SAMPLES_DIR / "suspicious_stub.exe")
        self.assertIsNotNone(res["pe_headers"])
        self.assertEqual(res["pe_headers"]["machine"], "x64 (AMD64)")
        self.assertIn("zero_compile_timestamp", res["all_observations"])
        self.assertIn("unusual_section_count", res["all_observations"])

    def test_pe_parser_on_system_notepad(self):
        notepad = Path(r"C:\Windows\System32\notepad.exe")
        if notepad.exists():
            pe_info = parse_pe_headers(notepad)
            self.assertIsNotNone(pe_info)
            self.assertTrue(pe_info["is_pe"])
            self.assertEqual(pe_info["binary_type"], "EXE")


class TestCoreIntegrityAndReporting(unittest.TestCase):
    def test_snapshot_diff_and_grouped_reports(self):
        with tempfile.TemporaryDirectory() as workspace:
            ws = Path(workspace)
            monitored_dir = ws / "monitored"
            monitored_dir.mkdir()
            snap_dir = ws / "snapshots"
            rep_dir = ws / "reports"
            snap_dir.mkdir()
            rep_dir.mkdir()

            file_keep = monitored_dir / "keep.txt"
            file_mod = monitored_dir / "config.ini"
            file_del = monitored_dir / "old.log"

            file_keep.write_text("unchanged", encoding="utf-8")
            file_mod.write_text("v1", encoding="utf-8")
            file_del.write_text("to delete", encoding="utf-8")

            with patch.object(core, "SNAPSHOT_DIR", snap_dir), patch.object(core, "REPORT_DIR", rep_dir):
                baseline = core.scan_directory(monitored_dir)
                core.save_snapshot(baseline, monitored_dir)

                file_mod.write_text("v2 modified", encoding="utf-8")
                file_del.unlink()
                file_add = monitored_dir / "doc.pdf.exe"
                file_add.write_bytes(b"MZ\x90\x00\x03\x00")

                current = core.scan_directory(monitored_dir)
                loaded = core.load_snapshot_directory(monitored_dir)
                diff = core.compare_snapshots(loaded, current)

                self.assertEqual(diff["added"], [str(file_add)])
                self.assertEqual(diff["removed"], [str(file_del)])
                self.assertEqual(diff["modified"], [str(file_mod)])
                self.assertIn(
                    "double_extension_detected",
                    diff["analysis"][str(file_add)]["all_observations"],
                )

                report_json_path = Path(core.save_scan_report(monitored_dir, diff))
                report_txt_path = report_json_path.parent / "report.txt"

                self.assertTrue(report_json_path.exists())
                self.assertTrue(report_txt_path.exists())
                self.assertIn(
                    "double_extension_detected",
                    report_txt_path.read_text(encoding="utf-8"),
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
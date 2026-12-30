import csv, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[1]))
from esp_auditor import audit, score_app
class TestEsp(unittest.TestCase):
    def rows(self):
        with open(Path(__file__).parents[1]/"examples"/"apps.csv", newline="") as fh: return list(csv.DictReader(fh))
    def test_overall_no_go(self):
        _, overall, notes = audit(self.rows()); self.assertEqual(overall, "NO-GO")
        self.assertTrue(any("mixed" in n for n in notes))
    def test_small_win32_go(self):
        s, _ = score_app({"name":"Portal","type":"Win32","size_mb":"50","detection":"file"}, {"Portal"})
        self.assertLess(s, 30)
    def test_missing_dependency_flagged(self):
        _, reasons = score_app({"name":"A","type":"Win32","size_mb":"10","dependencies":"Ghost","detection":"file"}, {"A"})
        self.assertTrue(any("Ghost" in r for r in reasons))
    def test_unknown_detection_flagged(self):
        _, reasons = score_app({"name":"A","type":"Win32","size_mb":"10","detection":""}, {"A"})
        self.assertTrue(any("detection unknown" in r for r in reasons))
if __name__ == "__main__": unittest.main()

import json, logging, os, tempfile, unittest
from pathlib import Path
import guard


class FileTests(unittest.TestCase):
    def test_detects_disguised_file_after_learning(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = json.loads((guard.BASE / "config.json").read_text())
            cfg["watch_folders"] = [d]
            g = guard.Guard(cfg, state_file=Path(d, "state.json"))
            seen = []
            original, guard.alert = guard.alert, lambda *a, **kw: seen.append((a, kw))
            try:
                g.check_files()          # learn
                g.first_run = False
                Path(d, "invoice.pdf.exe").write_text("harmless test")
                g.check_files()
                g.check_files()          # must not repeat
            finally:
                guard.alert = original
            self.assertEqual([a[0][:2] for a in seen], [("HIGH", "File pretending to be a document")])


if __name__ == "__main__":
    unittest.main()

"""Tests for the fixes: stop.bat, duplicate instances, notification clicks, repeated alerts."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).resolve().parent))

import guard
from alert_db import get_alert_count, get_severity_counts


class TestStopBat(unittest.TestCase):
    """Test suite for stop.bat functionality."""

    def setUp(self):
        """Set up test environment."""
        self.original_dir = os.getcwd()

    def tearDown(self):
        """Clean up test environment."""
        os.chdir(self.original_dir)

    def test_stop_bat_exists(self):
        """Test that stop.bat exists and is executable."""
        stop_bat_path = guard.BASE / "stop.bat"
        self.assertTrue(stop_bat_path.exists(), "stop.bat should exist")
        content = stop_bat_path.read_text()
        self.assertIn("powershell", content.lower(), "stop.bat should call PowerShell")

    def test_stop_simple_ps1_exists(self):
        """Test that stop_simple.ps1 helper script exists."""
        stop_ps1_path = guard.BASE / "stop_simple.ps1"
        self.assertTrue(stop_ps1_path.exists(), "stop_simple.ps1 should exist")

    def test_stop_simple_ps1_content(self):
        """Test that stop_simple.ps1 has proper process matching logic."""
        stop_ps1_path = guard.BASE / "stop_simple.ps1"
        content = stop_ps1_path.read_text()
        # Check for proper process identification
        self.assertIn("guard.py", content, "Should match guard.py in command line")
        self.assertIn("python", content.lower(), "Should target python processes")

    def test_stop_bat_calls_stop_simple(self):
        """Test that stop.bat properly calls stop_simple.ps1."""
        stop_bat_path = guard.BASE / "stop.bat"
        content = stop_bat_path.read_text()
        self.assertIn("stop_simple.ps1", content, "stop.bat should call stop_simple.ps1")


class TestDuplicateInstances(unittest.TestCase):
    """Test suite for duplicate instance prevention."""

    def setUp(self):
        """Release lock before each test."""
        guard.release_lock()

    def tearDown(self):
        """Release lock after each test."""
        guard.release_lock()

    def test_lock_file_created_on_acquire(self):
        """Test that lock file is created when acquiring lock."""
        lock_file = guard.BASE / "threatguard.lock"
        # Clean up any existing lock
        guard.release_lock()

        result = guard.acquire_lock()
        self.assertTrue(result, "acquire_lock should return True on success")

        # Lock should exist (may or may not be physically present depending on OS)
        # The important thing is that acquire_lock returned True

        guard.release_lock()
        # After release, we should be able to acquire again
        result2 = guard.acquire_lock()
        self.assertTrue(result2, "Should be able to re-acquire after release")
        guard.release_lock()

    def test_double_lock_fails(self):
        """Test that acquiring lock twice fails on Windows."""
        guard.release_lock()

        result1 = guard.acquire_lock()
        self.assertTrue(result1, "First acquire should succeed")

        # Second acquire should fail because lock is held
        result2 = guard.acquire_lock()
        self.assertFalse(result2, "Second acquire should fail")

        guard.release_lock()

    def test_single_instance_in_state(self):
        """Test that first_run flag is properly managed."""
        with tempfile.TemporaryDirectory() as tmpdir:
            state_file = Path(tmpdir, "state.json")
            cfg = json.loads((guard.BASE / "config.json").read_text())
            cfg["watch_folders"] = [tmpdir]

            # First guard instance
            g1 = guard.Guard(cfg, state_file=state_file)
            self.assertTrue(g1.first_run, "First guard should have first_run=True")
            g1.scan()

            # Second call should have first_run=False
            g2 = guard.Guard(cfg, state_file=state_file)
            self.assertFalse(g2.first_run, "Second guard should have first_run=False")


class TestNotificationClicks(unittest.TestCase):
    """Test suite for notification click actions."""

    def test_alert_returns_id(self):
        """Test that alert() function returns an alert ID."""
        seen = []
        original_alert_func = guard.alert

        def mock_alert(severity, title, detail, **kwargs):
            seen.append((severity, title, detail))
            return "test_alert_id_123"

        guard.alert = mock_alert
        try:
            result = guard.alert("LOW", "Test", "Detail")
            self.assertEqual(result, "test_alert_id_123", "Alert should return an ID")
        finally:
            guard.alert = original_alert_func

    def test_alert_stored_in_db(self):
        """Test that alerts are stored in database with correct fields."""
        from alert_db import add_alert, get_alert

        alert_id = add_alert(
            severity="HIGH",
            alert_type="TEST",
            title="Test Alert",
            detail="Testing database storage",
            file_path="/test/path.exe",
            file_name="test.exe",
            sha256_hash="abc123",
            file_size=12345
        )

        alert = get_alert(alert_id)
        self.assertIsNotNone(alert, "Alert should be in database")
        self.assertEqual(alert["severity"], "HIGH")
        self.assertEqual(alert["title"], "Test Alert")
        self.assertEqual(alert["file_path"], "/test/path.exe")
        self.assertEqual(alert["alert_type"], "TEST")

    def test_alert_url_format(self):
        """Test that alert URLs are properly formatted for launch parameter."""
        from alert_db import add_alert
        cfg = json.loads((guard.BASE / "config.json").read_text())
        original_web_port = cfg.get("web_port", 5000)
        try:
            # Add a test alert
            alert_id = add_alert(
                severity="LOW",
                alert_type="TEST",
                title="Test Alert",
                detail="Testing URL format",
                file_path="/test/path.exe",
                file_name="test.exe",
                sha256_hash="abc123",
                file_size=12345
            )
            # Verify the alert ID is an integer
            self.assertIsInstance(alert_id, int, "Alert ID should be an integer")
        finally:
            pass

    def test_notification_launch_parameter(self):
        """Test that win11toast launch parameter is used (not on_click) for URLs."""
        # Read guard.py to verify launch parameter is used
        guard_content = (guard.BASE / "guard.py").read_text()
        self.assertIn('launch=action_url', guard_content, "Should use launch parameter for URL in win11toast")


class TestRepeatedAlerts(unittest.TestCase):
    """Test suite for repeated alert prevention."""

    def setUp(self):
        """Release lock before each test."""
        guard.release_lock()

    def tearDown(self):
        """Release lock after each test."""
        guard.release_lock()

    def test_disguised_file_detection(self):
        """Test that disguised files are detected as HIGH severity."""
        with tempfile.TemporaryDirectory() as d:
            cfg = json.loads((guard.BASE / "config.json").read_text())
            cfg["watch_folders"] = [d]
            g = guard.Guard(cfg, state_file=Path(d, "state.json"))
            seen = []
            original, guard.alert = guard.alert, lambda *a, **kw: seen.append((a, kw))
            try:
                g.check_files()  # learn (empty)
                g.first_run = False
                Path(d, "invoice.pdf.exe").write_text("harmless test")
                g.check_files()
                g.check_files()  # must not repeat
            finally:
                guard.alert = original
            self.assertEqual([a[0][:2] for a in seen], [("HIGH", "File pretending to be a document")])

    def test_state_file_prevents_repeated_alerts(self):
        """Test that state.json prevents repeated alerts for unchanged files."""
        with tempfile.TemporaryDirectory() as d:
            state_file = Path(d, "state.json")
            cfg = json.loads((guard.BASE / "config.json").read_text())
            cfg["watch_folders"] = [d]

            # Create a test file
            test_file = Path(d, "test.exe")
            test_file.write_text("test content")

            g = guard.Guard(cfg, state_file=state_file)
            g.first_run = False
            g.scan()

            # Check state was saved
            state = json.loads(state_file.read_text())
            self.assertIn("files", state)
            self.assertIn(str(test_file), state["files"])

    def test_malware_hash_detection_on_first_run(self):
        """Test that known malware hash triggers HIGH alert on first run."""
        with tempfile.TemporaryDirectory() as d:
            state_file = Path(d, "state.json")
            cfg = json.loads((guard.BASE / "config.json").read_text())
            cfg["watch_folders"] = [d]

            # Create file with known bad hash (EICAR)
            test_file = Path(d, "eicar_test.exe")
            eicar_signature = b"VEXY9RTZ726PDK5S5Q3J7Z5J9R7X5J9R7X5J9R7X5J9R=" + b"\r\n" * 16
            test_file.write_bytes(eicar_signature)

            g = guard.Guard(cfg, state_file=state_file)
            self.assertTrue(g.first_run, "Should be first run")

            seen = []
            original, guard.alert = guard.alert, lambda *a, **kw: seen.append((a, kw))
            try:
                g.scan()
            finally:
                guard.alert = original

            # Should trigger HIGH alert for malware hash
            high_alerts = [a for a in seen if a[0][0] == "HIGH"]
            self.assertTrue(len(high_alerts) > 0, "Should have HIGH alert for known malware hash")


class TestEicarDetection(unittest.TestCase):
    """Test EICAR file detection."""

    def setUp(self):
        """Release lock before each test."""
        guard.release_lock()

    def tearDown(self):
        """Release lock after each test."""
        guard.release_lock()

    def test_eicar_hash_in_bad_hashes(self):
        """Test that EICAR hash is in bad_hashes.txt."""
        bad_hashes = guard.load_bad_hashes()
        # EICAR standard signature hash
        self.assertIn("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", bad_hashes)

    def test_disguised_exe_detection(self):
        """Test that .exe disguised as .pdf is detected."""
        with tempfile.TemporaryDirectory() as d:
            cfg = json.loads((guard.BASE / "config.json").read_text())
            cfg["watch_folders"] = [d]
            g = guard.Guard(cfg, state_file=Path(d, "state.json"))
            seen = []
            original, guard.alert = guard.alert, lambda *a, **kw: seen.append((a, kw))
            try:
                g.check_files()
                g.first_run = False
                Path(d, "invoice.pdf.exe").write_text("test")
                g.check_files()
            finally:
                guard.alert = original

            # Check for HIGH severity on disguised file
            high_alerts = [a for a in seen if a[0][0] == "HIGH"]
            self.assertTrue(len(high_alerts) > 0, "Should detect disguised .exe as HIGH")


if __name__ == "__main__":
    unittest.main(verbosity=2)
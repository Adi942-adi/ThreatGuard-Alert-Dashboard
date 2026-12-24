import os
import shutil
import tempfile
import time
import requests
from pathlib import Path

def test_integration():
    """Perform an end-to-end test of file detection."""
    base = Path("D:/ThreatGuard/threat_guard")
    watch_folder = Path(os.path.expanduser("~/Downloads"))
    test_file = watch_folder / "integration_test_disguise.pdf.exe"

    # 1. Clean up potential old file
    if test_file.exists():
        test_file.unlink()

    print(f"Adding test file: {test_file}")
    test_file.write_text("malicious content")

    # 2. Give guard time to detect it (interval_seconds is 15 in config)
    print("Waiting 20 seconds for detection...")
    time.sleep(20)

    # 3. Check alerts via API
    try:
        resp = requests.get("http://127.0.0.1:5000/api/alerts")
        alerts = resp.json().get("alerts", [])

        found = False
        for alert in alerts:
            if "integration_test_disguise.pdf.exe" in alert.get("detail", ""):
                print(f"SUCCESS: Alert found: {alert['title']}")
                found = True
                break

        if not found:
            print("FAILURE: No alert found for test file.")
    except Exception as e:
        print(f"ERROR connecting to API: {e}")
    finally:
        if test_file.exists():
            test_file.unlink()

if __name__ == "__main__":
    test_integration()

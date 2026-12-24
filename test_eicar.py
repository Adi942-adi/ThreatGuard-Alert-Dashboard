import hashlib
import json
import os
import time
from pathlib import Path

def test_hash_detection():
    """Test that file hash matching works."""
    # Read bad hashes
    bad_hashes_path = Path(__file__).parent / "bad_hashes.txt"
    bad_hashes = {l.split("#")[0].strip().lower() for l in bad_hashes_path.read_text().splitlines() if l.split("#")[0].strip()}

    print(f"Loaded {len(bad_hashes)} bad hashes")

    # Create a test file that matches EICAR hash
    # EICAR is: X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*
    eicar_content = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

    # Compute what the correct EICAR hash is
    eicar_hash = hashlib.sha256(eicar_content).hexdigest()
    print(f"EICAR hash: {eicar_hash}")
    print(f"Known bad hashes: {bad_hashes}")

    # Create file in Downloads
    test_file = Path.home() / "Downloads" / "eicar_test.exe"
    test_file.write_bytes(eicar_content)

    print(f"Created test file: {test_file}")

    # Wait for detection (15 second interval)
    print("Waiting 20 seconds for detection...")
    for i in range(3):
        time.sleep(7)
        print(f"  {i+1}/3 waiting...")

    # Check database
    import sqlite3
    conn = sqlite3.connect(str(Path(__file__).parent / "alerts.db"))
    c = conn.execute("SELECT id, severity, title, detail FROM alerts WHERE detail LIKE '%eicar%' OR detail LIKE '%EICAR%' ORDER BY id DESC LIMIT 5")
    results = c.fetchall()
    conn.close()

    print(f"\nFound {len(results)} EICAR-related alerts")
    for r in results:
        print(f"  {r}")

    # Clean up
    if test_file.exists():
        test_file.unlink()

    return len(results) > 0

if __name__ == "__main__":
    success = test_hash_detection()
    print(f"\nTest {'PASSED' if success else 'FAILED'}")
    exit(0 if success else 1)
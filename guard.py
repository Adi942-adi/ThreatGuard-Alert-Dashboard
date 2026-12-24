"""Threat Guard: a small background monitor that alerts on suspicious activity.

It only watches and warns. It never deletes files or kills programs.
"""
import argparse
import hashlib
import json
import logging
import os
import platform
import subprocess
import sys
import tempfile
import threading
import time
import atexit
from logging.handlers import RotatingFileHandler
from pathlib import Path

import psutil

# Local modules
from alert_db import add_alert, get_alert
from web_app import start_web_server, trigger_alert_notification

BASE = Path(__file__).resolve().parent
SYSTEM = platform.system()  # "Windows", "Darwin" (macOS) or "Linux"
log = logging.getLogger("guard")

# Single-instance lock file
LOCK_FILE = BASE / "threatguard.lock"

_lock_handle = None


def acquire_lock():
    """Acquire single-instance lock. Returns True if successful."""
    global _lock_handle

    # If we already have a lock handle, we already hold the lock
    if _lock_handle is not None:
        return False

    try:
        if SYSTEM == "Windows":
            import msvcrt
            # Create or open the lock file
            _lock_handle = open(LOCK_FILE, "a+")
            _lock_handle.seek(0)
            try:
                # Try non-blocking lock on first byte
                msvcrt.locking(_lock_handle.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError:
                # Lock failed - another instance has it
                _lock_handle.close()
                _lock_handle = None
                return False
        else:
            import fcntl
            _lock_handle = open(LOCK_FILE, "w")
            fcntl.flock(_lock_handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except (OSError, IOError):
        if _lock_handle:
            try:
                _lock_handle.close()
            except:
                pass
            _lock_handle = None
        return False


def release_lock():
    """Release single-instance lock."""
    global _lock_handle
    if _lock_handle:
        try:
            if SYSTEM == "Windows":
                import msvcrt
                msvcrt.locking(_lock_handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(_lock_handle, fcntl.LOCK_UN)
        except (OSError, IOError):
            pass
        _lock_handle.close()
        _lock_handle = None
    try:
        LOCK_FILE.unlink(missing_ok=True)
    except OSError:
        pass


# Register cleanup on exit
atexit.register(release_lock)

# Windows Toast notification support
try:
    import win11toast
    HAS_WINRT = True
except ImportError:
    HAS_WINRT = False


# ---------------------------------------------------------------- setup
def load_config():
    return json.loads((BASE / "config.json").read_text(encoding="utf-8"))


def load_bad_hashes():
    path = BASE / "bad_hashes.txt"
    if not path.exists():
        return set()
    lines = path.read_text(encoding="utf-8").splitlines()
    return {l.split("#")[0].strip().lower() for l in lines if l.split("#")[0].strip()}


def setup_logging():
    log.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    handlers = [RotatingFileHandler(BASE / "alerts.log", maxBytes=1_000_000,
                                    backupCount=3, encoding="utf-8")]
    if sys.stderr:  # pythonw.exe has no console
        handlers.append(logging.StreamHandler())
    for h in handlers:
        h.setFormatter(fmt)
        log.addHandler(h)


# ---------------------------------------------------------------- alerts
def _show_windows_toast_sync(title, message, action_url=None):
    """Show a Windows Toast notification with optional click action using win11toast (synchronous).
    action_url: if provided, opens this HTTP URL when clicked (e.g., http://127.0.0.1:5000/alert/123)
    """
    if not HAS_WINRT:
        return False
    try:
        if action_url:
            # Use win11toast with launch to open the web dashboard in browser
            win11toast.toast(
                title[:60],
                message[:250],
                app_id="Threat Guard",
                launch=action_url,
                duration="long"
            )
        else:
            win11toast.toast(
                title[:60],
                message[:250],
                app_id="Threat Guard",
                duration="long"
            )
        return True
    except Exception as exc:
        log.debug("win11toast failed: %s", exc)
        return False


def _notify_async(title, message, action_url=None):
    """Run notification in a background thread so it never blocks scanning."""
    def _notify_worker():
        try:
            if SYSTEM == "Windows":
                # Try WinRT toast with click action first
                if action_url and _show_windows_toast_sync(title, message, action_url):
                    return
                # Fallback to plyer
                from plyer import notification
                notification.notify(title=title[:60], message=message[:250],
                                    app_name="Threat Guard", timeout=10)
            elif SYSTEM == "Darwin":
                script = ("on run argv\n display notification (item 2 of argv) "
                          "with title (item 1 of argv)\nend run")
                subprocess.run(["osascript", "-e", script, title, message], check=False)
            else:
                subprocess.run(["notify-send", title, message], check=False)
        except Exception as exc:  # a failed popup must not stop monitoring
            log.info("Popup failed (%s). The alert is still in this log.", exc)

    thread = threading.Thread(target=_notify_worker, daemon=True)
    thread.start()


def alert(severity, title, detail, action_path=None, alert_type="FILE", **kwargs):
    """Log, store in SQLite, and show alert with optional click action (non-blocking).

    Args:
        severity: Alert severity (CRITICAL, HIGH, MEDIUM, LOW, INFO)
        title: Alert title
        detail: Alert detail message
        action_path: File/folder path related to alert (for context, not for click)
        alert_type: Type of alert (FILE, PROCESS, STARTUP, PORT, REGISTRY, etc.)
        **kwargs: Additional fields for SQLite storage (file_path, file_name, sha256, file_size,
                  process_name, process_pid, port, registry_entry, reason, recommendation)
    """
    log.warning("[%s] %s: %s", severity, title, detail)

    # Store in SQLite database
    alert_id = add_alert(
        severity=severity,
        alert_type=alert_type,
        title=title,
        detail=detail,
        file_path=kwargs.get("file_path"),
        file_name=kwargs.get("file_name"),
        sha256_hash=kwargs.get("sha256"),
        file_size=kwargs.get("file_size"),
        process_name=kwargs.get("process_name"),
        process_pid=kwargs.get("process_pid"),
        port=kwargs.get("port"),
        registry_entry=kwargs.get("registry_entry"),
        reason=kwargs.get("reason"),
        recommendation=kwargs.get("recommendation"),
    )

    # Build web URL for notification click
    # This will be http://127.0.0.1:<port>/alert/<id>
    cfg = load_config()
    web_port = cfg.get("web_port", 5000)
    action_url = f"http://127.0.0.1:{web_port}/alert/{alert_id}"

    # Send notification with web URL as click target
    _notify_async(f"{severity}: {title}", detail, action_url)

    # Trigger SSE notification for real-time web dashboard update
    trigger_alert_notification()

    return alert_id


# ---------------------------------------------------------------- helpers
def sha256(path, max_bytes):
    if os.path.getsize(path) > max_bytes:
        return None
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def is_inside(path, folders):
    path = os.path.normcase(os.path.realpath(path))
    for folder in folders:
        root = os.path.normcase(os.path.realpath(folder))
        if path == root or path.startswith(root + os.sep):
            return True
    return False


# ---------------------------------------------------------------- detectors
class Guard:
    def __init__(self, config, state_file=BASE / "state.json"):
        self.cfg = config
        self.bad = load_bad_hashes()
        self.max_bytes = config["max_hash_mb"] * 1024 * 1024
        self.state_file = Path(state_file)
        self.first_run = not self.state_file.exists()
        self.state = {"files": {}, "startup": [], "ports": []}
        if not self.first_run:
            try:
                self.state.update(json.loads(self.state_file.read_text(encoding="utf-8")))
            except (OSError, ValueError):
                log.info("State file unreadable, learning the system again.")
                self.first_run = True
        self.seen_procs = set()

    def save(self):
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state), encoding="utf-8")
        tmp.replace(self.state_file)

    # 1. Programs that are running
    def check_processes(self):
        risky = [tempfile.gettempdir()] + [os.path.expanduser(p) for p in self.cfg["watch_folders"]]
        current = set()
        for proc in psutil.process_iter(["pid", "name", "exe", "create_time"]):
            info = proc.info
            key = (info["pid"], info["create_time"])
            current.add(key)
            if key in self.seen_procs or not info["exe"]:
                continue
            exe = info["exe"]
            try:
                file_hash = sha256(exe, self.max_bytes)
                if file_hash in self.bad:
                    alert("HIGH", "Known malware is running",
                          f"{info['name']} ({exe})",
                          alert_type="PROCESS",
                          file_path=exe,
                          file_name=info["name"],
                          sha256=file_hash,
                          process_name=info["name"],
                          process_pid=info["pid"],
                          reason="Process matches known malware hash",
                          recommendation="Terminate process immediately and scan system")
                elif is_inside(exe, risky):
                    alert("MEDIUM", "Program running from a risky folder",
                          f"{info['name']} ({exe})",
                          alert_type="PROCESS",
                          file_path=exe,
                          file_name=info["name"],
                          sha256=file_hash,
                          process_name=info["name"],
                          process_pid=info["pid"],
                          reason="Executable located in a commonly targeted folder",
                          recommendation="Verify the program is legitimate")
            except OSError:
                pass
        self.seen_procs = current

    # 2. New or changed files in Downloads, Desktop, etc.
    def check_files(self):
        old, new = self.state["files"], {}
        for folder in self.cfg["watch_folders"]:
            root = Path(os.path.expanduser(folder))
            if not root.is_dir():
                continue
            for path in root.iterdir():
                try:
                    if not path.is_file() or path.suffix.lower() in (".crdownload", ".part", ".tmp"):
                        continue
                    st = path.stat()
                    stamp = f"{st.st_size}:{st.st_mtime_ns}"
                    path_str = str(path)
                    file_hash = sha256(path, self.max_bytes)
                    file_size = st.st_size
                    file_name = path.name

                    if self.first_run:
                        # On first run, learn baseline AND flag suspicious files
                        if file_hash in self.bad:
                            alert("HIGH", "Known malware file found", path_str,
                                  alert_type="FILE",
                                  file_path=path_str,
                                  file_name=file_name,
                                  sha256=file_hash,
                                  file_size=file_size,
                                  reason="File matches known malware hash",
                                  recommendation="Delete file immediately and run full system scan")
                        else:
                            # Also check for disguised files and risky extensions on first run
                            self.inspect_file(path, file_hash, file_size, file_name)
                    elif old.get(path_str) != stamp:
                        # Changed or new file after learning
                        self.inspect_file(path, file_hash, file_size, file_name)
                    new[path_str] = stamp
                except OSError:
                    pass  # locked or removed: try again next round
        self.state["files"] = new

    def inspect_file(self, path, file_hash, file_size, file_name):
        suffixes = [s.lower() for s in path.suffixes]
        risky = set(self.cfg["risky_extensions"])
        disguise = {".pdf", ".doc", ".docx", ".jpg", ".png", ".txt", ".mp4", ".xlsx"}
        path_str = str(path)
        if file_hash in self.bad:
            alert("HIGH", "Known malware file found", path_str,
                  alert_type="FILE",
                  file_path=path_str,
                  file_name=file_name,
                  sha256=file_hash,
                  file_size=file_size,
                  reason="File matches known malware hash",
                  recommendation="Delete file immediately and run full system scan")
        elif len(suffixes) >= 2 and suffixes[-1] in risky and suffixes[-2].strip() in disguise:
            alert("HIGH", "File pretending to be a document", path_str,
                  alert_type="FILE",
                  file_path=path_str,
                  file_name=file_name,
                  sha256=file_hash,
                  file_size=file_size,
                  reason=f"Double extension detected: {''.join(suffixes[-2:])} - executable disguised as document",
                  recommendation="Do not open. Delete file immediately.")
        elif suffixes and suffixes[-1] in risky:
            alert("LOW", "New program or script file", path_str,
                  alert_type="FILE",
                  file_path=path_str,
                  file_name=file_name,
                  sha256=file_hash,
                  file_size=file_size,
                  reason=f"New file with risky extension: {suffixes[-1]}",
                  recommendation="Verify the file is legitimate before opening")

    # 3. Things set to start automatically
    def startup_items(self):
        items = []
        if SYSTEM == "Windows":
            import winreg
            for hive, label in ((winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
                for sub in ("Run", "RunOnce"):
                    try:
                        with winreg.OpenKey(hive, rf"Software\Microsoft\Windows\CurrentVersion\{sub}") as key:
                            for i in range(winreg.QueryInfoKey(key)[1]):
                                name, value, _ = winreg.EnumValue(key, i)
                                items.append(f"{label}\\{sub}: {name} = {value}")
                    except OSError:
                        pass
            folders = [os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
                       os.path.expandvars(r"%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\StartUp")]
        elif SYSTEM == "Darwin":
            folders = ["~/Library/LaunchAgents", "/Library/LaunchAgents", "/Library/LaunchDaemons"]
        else:
            folders = ["~/.config/autostart", "~/.config/systemd/user"]
        for folder in folders:
            root = Path(os.path.expanduser(folder))
            if root.is_dir():
                items += [str(p) for p in root.iterdir()]
        return items

    def check_startup(self):
        items = self.startup_items()
        if not self.first_run:
            for item in set(items) - set(self.state["startup"]):
                # Try to extract a path from the startup item for click action
                action_path = None
                if " = " in item:
                    # Registry entry: "HKCU\Run: name = path"
                    potential_path = item.split(" = ", 1)[1].strip().strip('"')
                    # Handle environment variables and arguments
                    if potential_path and os.path.exists(potential_path.split()[0].strip('"')):
                        action_path = potential_path.split()[0].strip('"')
                elif os.path.exists(item):
                    # File in Startup folder
                    action_path = item
                alert("HIGH", "New auto-start entry", item,
                      alert_type="STARTUP",
                      registry_entry=item,
                      file_path=action_path,
                      reason="New persistent startup entry detected",
                      recommendation="Verify this entry is legitimate. Malware often uses startup for persistence.")
        self.state["startup"] = items

    # 4. New programs waiting for network connections
    def check_ports(self):
        try:
            conns = psutil.net_connections(kind="tcp")
        except psutil.AccessDenied:
            return  # macOS needs admin rights for this check
        found = {}
        for c in conns:
            if c.status != psutil.CONN_LISTEN or c.laddr.ip in ("127.0.0.1", "::1"):
                continue
            try:
                proc = psutil.Process(c.pid) if c.pid else None
                name = proc.name() if proc else "unknown"
                exe = proc.exe() if proc else None
            except psutil.Error:
                name = "unknown"
                exe = None
            key = f"{name} on port {c.laddr.port}"
            found[key] = {"name": name, "port": c.laddr.port, "exe": exe, "pid": c.pid}
        if not self.first_run:
            for key, info in found.items():
                if key not in self.state["ports"]:
                    alert("MEDIUM", "New program accepting connections", key,
                          alert_type="PORT",
                          process_name=info["name"],
                          process_pid=info["pid"],
                          port=info["port"],
                          file_path=info["exe"],
                          reason=f"Process {info['name']} (PID {info['pid']}) listening on external port {info['port']}",
                          recommendation="Verify this network service is expected. Unknown listeners may indicate malware.")
        # remember everything ever seen, so restarts of an app stay quiet
        self.state["ports"] = sorted(found.keys())

    def scan(self):
        for check in (self.check_processes, self.check_files,
                      self.check_startup, self.check_ports):
            try:
                check()
            except Exception:
                log.exception("Check %s failed", check.__name__)
        self.first_run = False
        self.save()


def check_port_available(host: str, port: int) -> bool:
    """Check if a TCP port is available for binding."""
    import socket
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1)
            s.bind((host, port))
            return True
    except OSError:
        return False


def main():
    parser = argparse.ArgumentParser(description="Threat Guard")
    parser.add_argument("--once", action="store_true", help="scan one time and exit")
    parser.add_argument("--test-alert", action="store_true", help="show a sample popup")
    parser.add_argument("--no-web", action="store_true", help="disable web dashboard")
    args = parser.parse_args()
    setup_logging()

    # Acquire single-instance lock
    if not acquire_lock():
        log.error("Another instance of Threat Guard is already running.")
        print("ERROR: Another instance of Threat Guard is already running.")
        print("Use stop.bat to stop it first, or check Task Manager for pythonw.exe")
        sys.exit(1)

    cfg = load_config()

    # Start web dashboard (unless disabled)
    web_thread = None
    if not args.no_web:
        web_port = cfg.get("web_port", 5000)
        if not check_port_available("127.0.0.1", web_port):
            log.error(f"Port {web_port} is already in use. Web dashboard cannot start.")
            print(f"ERROR: Port {web_port} is already in use.")
            print(f"       Either stop the other process using this port,")
            print(f"       or change 'web_port' in config.json and restart.")
            sys.exit(1)
        web_thread = start_web_server(web_port)
        log.info(f"Web dashboard started at http://127.0.0.1:{web_port}")

    if args.test_alert:
        alert("LOW", "Test alert", "Threat Guard notifications are working.", alert_type="TEST")
        # Give notification time to appear
        time.sleep(3)
        # Keep process alive so web server stays up for URL clicks
        print("Press Ctrl+C to exit (or wait 10 seconds)...")
        try:
            time.sleep(10)
        except KeyboardInterrupt:
            pass
        return

    guard = Guard(cfg)
    log.info("Threat Guard started.")
    while True:
        guard.scan()
        if args.once:
            break
        time.sleep(cfg["interval_seconds"])


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
    finally:
        release_lock()

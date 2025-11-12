import os
import sys
import time
import threading
import queue
import logging
from logging.handlers import RotatingFileHandler
from datetime import datetime
from pathlib import Path

import psutil
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

import tkinter as tk
from tkinter import ttk, messagebox

# -----------------------------
# Config
# -----------------------------
APP_TITLE = "Windows IDS - Process & File Monitor"
POLL_INTERVAL_SEC = 1.5
SUSPICIOUS_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".scr", ".com", ".jar", ".dll"
}
LOG_DIR = Path("logs")
LOG_FILE = LOG_DIR / "events.log"

# -----------------------------
# Logging setup
# -----------------------------
LOG_DIR.mkdir(parents=True, exist_ok=True)
logger = logging.getLogger("ids")
logger.setLevel(logging.INFO)
handler = RotatingFileHandler(LOG_FILE, maxBytes=1_000_000, backupCount=3, encoding="utf-8")
formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
handler.setFormatter(formatter)
logger.addHandler(handler)

# -----------------------------
# Utilities
# -----------------------------

def human_time(ts: float | None = None) -> str:
    if ts is None:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def get_documents_dir() -> Path:
    # Default to user's Documents
    try:
        from ctypes import windll, wintypes, create_unicode_buffer  # type: ignore
        CSIDL_PERSONAL = 5
        SHGFP_TYPE_CURRENT = 0
        buf = create_unicode_buffer(wintypes.MAX_PATH)
        if windll.shell32.SHGetFolderPathW(None, CSIDL_PERSONAL, None, SHGFP_TYPE_CURRENT, buf) == 0:
            return Path(buf.value)
    except Exception:
        pass
    return Path.home() / "Documents"

# -----------------------------
# File system monitoring
# -----------------------------

class SuspiciousFileHandler(FileSystemEventHandler):
    def __init__(self, event_queue: queue.Queue, alerted_paths: set[str]):
        super().__init__()
        self.event_queue = event_queue
        self.alerted_paths = alerted_paths

    def _maybe_alert(self, path: Path):
        ext = path.suffix.lower()
        if ext in SUSPICIOUS_EXTENSIONS:
            norm = str(path)
            if norm not in self.alerted_paths:
                self.alerted_paths.add(norm)
                self.event_queue.put({
                    "type": "suspicious_file",
                    "message": f"Suspicious file detected: {norm}",
                    "path": norm,
                    "time": human_time()
                })

    def on_created(self, event):
        # Only files
        if event.is_directory:
            return
        path = Path(event.src_path)
        self._maybe_alert(path)

    def on_modified(self, event):
        # Some editors create file, then write, then rename, or directly modify a new file
        if event.is_directory:
            return
        path = Path(event.src_path)
        self._maybe_alert(path)

    def on_moved(self, event):
        # Handle temp->final renames common in editors and browsers
        if event.is_directory:
            return
        dest = Path(getattr(event, "dest_path", event.src_path))
        self._maybe_alert(dest)

# -----------------------------
# Process monitoring
# -----------------------------

class ProcessMonitor(threading.Thread):
    def __init__(self, event_queue: queue.Queue, stop_event: threading.Event):
        super().__init__(daemon=True)
        self.event_queue = event_queue
        self.stop_event = stop_event
        # Track which process NAMES are currently present to alert once per app
        self.prev_names: set[str] = set()

    def run(self):
        # Initialize with current names so we only alert on future name appearances
        try:
            self.prev_names = {p.name() for p in map(psutil.Process, psutil.pids()) if p.is_running()}
        except Exception:
            self.prev_names = set()
        while not self.stop_event.is_set():
            try:
                # Build current set of running process names
                curr_names: set[str] = set()
                name_example_pid: dict[str, int] = {}
                for pid in psutil.pids():
                    try:
                        p = psutil.Process(pid)
                        if not p.is_running():
                            continue
                        name = p.name()
                        curr_names.add(name)
                        if name not in name_example_pid:
                            name_example_pid[name] = pid
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        continue
                    except Exception:
                        continue

                # Names that just appeared: alert once per name
                new_names = curr_names - self.prev_names
                for name in new_names:
                    pid = name_example_pid.get(name)
                    if pid is None:
                        continue
                    try:
                        p = psutil.Process(pid)
                        exe = p.exe() if p.exe() else name
                        create_time = p.create_time() if hasattr(p, "create_time") else None
                        ts = human_time(create_time)
                        self.event_queue.put({
                            "type": "new_process",
                            "message": f"New process started: {name}",
                            "pid": pid,
                            "name": name,
                            "exe": exe,
                            "time": ts
                        })
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        continue
                    except Exception:
                        continue

                # Update for next cycle. When all instances of a name exit, it will be allowed to alert again later.
                self.prev_names = curr_names
            finally:
                self.stop_event.wait(POLL_INTERVAL_SEC)

# -----------------------------
# GUI
# -----------------------------

class IDSApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title(APP_TITLE)
        self.root.geometry("900x520")

        # Shared state
        self.event_queue: queue.Queue = queue.Queue()
        self.stop_event = threading.Event()
        self.observer: Observer | None = None
        self.proc_thread: ProcessMonitor | None = None
        self.alerted_paths: set[str] = set()

        self._build_ui()
        self._start_monitors()
        self._drain_queue()

    def _build_ui(self):
        # Top controls
        controls = ttk.Frame(self.root)
        controls.pack(side=tk.TOP, fill=tk.X, padx=10, pady=8)

        self.start_btn = ttk.Button(controls, text="Start Monitoring", command=self._start_monitors)
        self.start_btn.pack(side=tk.LEFT)

        self.stop_btn = ttk.Button(controls, text="Stop Monitoring", command=self._stop_monitors, state=tk.DISABLED)
        self.stop_btn.pack(side=tk.LEFT, padx=(8, 0))

        docs_dir = get_documents_dir()
        self.path_var = tk.StringVar(value=str(docs_dir))
        ttk.Label(controls, text="Watching folder:").pack(side=tk.LEFT, padx=(16, 4))
        self.path_entry = ttk.Entry(controls, textvariable=self.path_var, width=60)
        self.path_entry.pack(side=tk.LEFT, fill=tk.X, expand=True)

        # Event list
        columns = ("time", "type", "details")
        self.tree = ttk.Treeview(self.root, columns=columns, show="headings", height=18)
        self.tree.heading("time", text="Time")
        self.tree.heading("type", text="Event")
        self.tree.heading("details", text="Details")
        self.tree.column("time", width=160, anchor=tk.W)
        self.tree.column("type", width=140, anchor=tk.W)
        self.tree.column("details", width=560, anchor=tk.W)
        self.tree.pack(side=tk.TOP, fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))

        # Status bar
        self.status_var = tk.StringVar(value="Idle")
        status = ttk.Label(self.root, textvariable=self.status_var, anchor=tk.W, relief=tk.SUNKEN)
        status.pack(side=tk.BOTTOM, fill=tk.X)

    def _start_monitors(self):
        if self.proc_thread and self.proc_thread.is_alive():
            # Already running
            pass
        else:
            self.stop_event.clear()
            self.proc_thread = ProcessMonitor(self.event_queue, self.stop_event)
            self.proc_thread.start()

        if not self.observer or not self.observer.is_alive():
            watch_dir = Path(self.path_var.get()).expanduser()
            try:
                watch_dir.mkdir(parents=True, exist_ok=True)
            except Exception:
                pass
            self.observer = Observer()
            handler = SuspiciousFileHandler(self.event_queue, self.alerted_paths)
            self.observer.schedule(handler, str(watch_dir), recursive=True)
            self.observer.start()

        self.status_var.set("Monitoring started")
        self.start_btn.configure(state=tk.DISABLED)
        self.stop_btn.configure(state=tk.NORMAL)
        logger.info("Monitoring started")

    def _stop_monitors(self):
        self.stop_event.set()
        if self.observer and self.observer.is_alive():
            try:
                self.observer.stop()
                self.observer.join(timeout=3)
            except Exception:
                pass
        self.observer = None
        self.status_var.set("Monitoring stopped")
        self.start_btn.configure(state=tk.NORMAL)
        self.stop_btn.configure(state=tk.DISABLED)
        logger.info("Monitoring stopped")

    def _drain_queue(self):
        try:
            while True:
                item = self.event_queue.get_nowait()
                self._handle_event(item)
        except queue.Empty:
            pass
        finally:
            self.root.after(300, self._drain_queue)

    def _handle_event(self, item: dict):
        etype = item.get("type")
        ts = item.get("time", human_time())
        if etype == "new_process":
            msg = item.get("message", "New process")
            self._add_event(ts, "Process", msg)
            logger.info(msg)
            self._notify_popup(msg, bg="#174d2e", fg="#eafff5")
        elif etype == "suspicious_file":
            msg = item.get("message", "Suspicious file detected")
            self._add_event(ts, "File", msg)
            logger.warning(msg)
            self._notify_popup(f"\u26a0\ufe0f {msg}", bg="#7a0d0d", fg="#ffecec")
        else:
            msg = str(item)
            self._add_event(ts, "Info", msg)
            logger.info(msg)

    def _add_event(self, ts: str, etype: str, details: str):
        self.tree.insert("", tk.END, values=(ts, etype, details))
        # Auto-scroll to bottom
        self.tree.yview_moveto(1)

    def _notify_popup(self, message: str, bg: str = "#7a0d0d", fg: str = "#fff"):
        # A small transient red-ish popup that auto-hides
        popup = tk.Toplevel(self.root)
        popup.title("Alert")
        popup.configure(bg=bg)
        popup.attributes("-topmost", True)
        popup.geometry("420x80+60+60")
        # Avoid appearing in taskbar
        popup.overrideredirect(True)
        frame = tk.Frame(popup, bg=bg)
        frame.pack(fill=tk.BOTH, expand=True, padx=12, pady=12)
        lbl = tk.Label(frame, text=message, bg=bg, fg=fg, justify=tk.LEFT, wraplength=390, font=("Segoe UI", 10, "bold"))
        lbl.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        # Close after 4 seconds
        popup.after(4000, popup.destroy)

    def on_close(self):
        try:
            self._stop_monitors()
        finally:
            self.root.destroy()


def main():
    root = tk.Tk()
    app = IDSApp(root)
    root.protocol("WM_DELETE_WINDOW", app.on_close)
    root.mainloop()


if __name__ == "__main__":
    main()

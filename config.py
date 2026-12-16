"""WIR (Wired Intrusion Recon) - configuration.

Change the values here, not in the code. Secrets (Supabase key, Flask
secret) go in the .env file next to this one.
"""
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# ---------------- Capture ----------------
# Laptop prototype: the Wi-Fi card. On the Raspberry Pi this becomes "eth1".
CAPTURE_INTERFACE = "Wi-Fi"
# Full path to tshark. On the Raspberry Pi this is simply "tshark".
TSHARK_PATH = r"C:\Program Files\Wireshark\tshark.exe"
CAPTURE_FILTER = "ip and (tcp or udp)"

# ---------------- Detection rule (Table 4.10 / 5.11) ----------------
WINDOW_SECONDS = 10          # sliding window
PORT_THRESHOLD = 15          # distinct destination ports that raise an alert
HIGH_SEVERITY_PORTS = 100    # 100+ distinct ports -> High
COOLDOWN_SECONDS = 60        # update the open alert instead of creating a new one
ALLOW_LIST = set()           # trusted scanner IPs, e.g. {"192.168.10.50"}
SENSOR_ID = "wir-laptop-prototype"

# ---------------- Storage and retention ----------------
# The database lives outside OneDrive so syncing never locks it.
_DATA_DIR = os.path.join(os.environ.get("LOCALAPPDATA", BASE_DIR), "WIR")
os.makedirs(_DATA_DIR, exist_ok=True)
DB_PATH = os.path.join(_DATA_DIR, "wir.db")
TRAFFIC_RETENTION_DAYS = 7
ALERT_RETENTION_DAYS = 90
LOG_RETENTION_DAYS = 90

# ---------------- Dashboard ----------------
DASHBOARD_HOST = "0.0.0.0"
DASHBOARD_PORT = 5000
SESSION_MINUTES = 15
PAGE_SIZE = 50

# ---------------- Cloud sync (Supabase) ----------------
SYNC_INTERVAL_SECONDS = 60
SYNC_MAX_ATTEMPTS = 10
SUPABASE_TABLE = "wir_alerts"


def load_env():
    """Read KEY=VALUE lines from .env into a dict (no extra packages needed)."""
    env = {}
    path = os.path.join(BASE_DIR, ".env")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    env[k.strip()] = v.strip().strip('"').strip("'")
    for k in ("SUPABASE_URL", "SUPABASE_KEY", "FLASK_SECRET"):
        if os.environ.get(k):
            env[k] = os.environ[k]
    return env

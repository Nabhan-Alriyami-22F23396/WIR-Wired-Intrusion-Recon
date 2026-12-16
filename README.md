# WIR – Wired Intrusion Recon

**A portable Raspberry Pi-based network security monitoring probe that detects TCP port scans on a small wired network.**

Final-year Bachelor project – Department of Computing & Electronics Engineering, Middle East College (Oman)
Student: Nabhan Al Riyami (22F23396) · Supervisor: Mr. Abdullah Abbasi

![WIR system architecture](docs/images/architecture.png)

---

## What it does

A managed switch copies (mirrors) the traffic of the monitored ports to the probe using **SPAN port mirroring**.
The probe captures that copy passively, extracts packet **metadata only** (no payloads), and raises an alert
when one source shows port-scan behaviour. Results are stored locally and shown on a secure web dashboard.
Alert summaries can optionally be synchronised to Supabase.

```
Capture (TShark) → Metadata extraction (Python) → Detection rule → SQLite → HTTPS Flask dashboard → (optional) Supabase
```

**Selected attack:** TCP port scanning – MITRE ATT&CK [T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/).

## Detection rule

| Parameter | Value |
|---|---|
| Packets counted | TCP with SYN = 1 and ACK = 0 (new connection attempts) |
| Grouped by | Source IP address |
| Counted | Distinct destination ports |
| Time window | 10 seconds, sliding |
| Alert threshold | 15 distinct ports |
| Severity | Medium: 15–99 ports · High: 100+ ports |
| Duplicate control | 60-second cool-down: an open alert is updated instead of creating a new one |
| Allow list | Optional trusted scanner IPs (`config.py`) |

All values live in `config.py` and can be changed without touching the code.

## Repository contents

| File | Purpose |
|---|---|
| `config.py` | All settings: capture interface, detection rule, retention, dashboard, sync |
| `db.py` | Creates the SQLite database (7 tables + sync state) and the retention clean-up |
| `capture.py` | Runs TShark, stores packet metadata, feeds the detector |
| `detector.py` | The port-scan detection rule |
| `app.py` | HTTPS Flask dashboard: Login, Dashboard, Traffic Records, Alerts, Alert Details, Cloud Sync |
| `sync.py` | Uploads alert summaries to Supabase (upsert on `alert_uid`) |
| `create_user.py` | Creates a dashboard login (password stored as a salted hash) |
| `Start WIR.bat` | Windows one-click start (capture + dashboard + browser) |
| `.env.example` | Template for the optional secrets file |
| `docs/supabase_table.sql` | Optional cloud table definition |

## Lab setup

![WIR lab setup](docs/images/lab-setup.png)

| Switch port (TP-Link TL-SG105E) | Device | Mirroring |
|---|---|---|
| 1 | Router (192.168.10.1) | Source |
| 2 | Test laptop (192.168.10.20) | Source |
| 3 | Network Device 1 (192.168.10.101) | Source |
| 4 | Raspberry Pi **eth0** – management, 192.168.10.10 | Not mirrored |
| 5 | Raspberry Pi **eth1** – USB-Ethernet adapter, **no IP** | Mirror destination |

## Installation

### Requirements
- Python 3.10+
- Wireshark / TShark (on Windows also Npcap)
- Nmap (for testing only)

### Windows (laptop prototype)
```
pip install -r requirements.txt
python db.py
python create_user.py
```
Then double-click `Start WIR.bat`, or run `python capture.py` and `python app.py` in two windows,
and open **https://localhost:5000**. The browser warns about the self-signed certificate:
choose *Advanced → Proceed*.

### Raspberry Pi (final deployment)
```
sudo apt install tshark python3-flask python3-cryptography
```
In `config.py` set:
```python
CAPTURE_INTERFACE = "eth1"
TSHARK_PATH = "tshark"
SENSOR_ID = "wir-raspberry-pi"
```
Give `eth0` the static address 192.168.10.10/24 and leave `eth1` without an IP address.

### Optional: Supabase sync
Copy `.env.example` to `.env`, add your Supabase URL and key, and create the table in
`docs/supabase_table.sql`. Without it, alerts stay *Pending* and everything else works offline.

## Testing

Run only against devices you own or are authorised to test.

```
nmap -sS 192.168.10.1                  # SYN scan, 1,000 ports      → High alert
nmap -sT 192.168.10.1                  # TCP connect scan           → High alert
nmap -sS -p 1-20 192.168.10.1          # small range                → Medium alert
nmap -sS -T2 -p 1-30 192.168.10.1      # slowed scan                → alert
nmap -sS -p 22,80,443 192.168.10.1     # 3 ports (below threshold)  → no alert
```

### Results (laptop prototype, 11 Dec 2026)

| Test | Result |
|---|---|
| Normal-speed scans | Detected in **0.12–0.46 s** |
| Slowed scan (`-T2`) | Detected in **8.21 s** |
| 3-port scan | No alert (as expected) |
| Normal activity | **0 false alerts** in 26,593 packets (75.9 min) |
| Test cases | **16 / 21 passed**, 0 failed, 5 pending the physical lab |

![Dashboard](docs/images/dashboard.jpg)
![Alert details](docs/images/alert-details.jpg)

## Security measures
- HTTPS only (self-signed TLS certificate generated on first run)
- Login with salted password hashes (PBKDF2-SHA256), 15-minute session timeout, HttpOnly/Secure cookies
- CSRF token on every form, parameterised SQL, validated filter input
- Every login attempt written to the access log
- Secrets kept in `.env` (never committed); only alert summaries leave the device

## Limitations
- Detects only TCP scans that send SYN packets (not UDP, FIN, NULL, Xmas or ACK scans)
- Very slow scans (e.g. `nmap -T1`) and scans distributed across many sources stay under the threshold
- SPAN may drop mirrored packets on a heavily loaded switch

## License
Developed for academic purposes at Middle East College.

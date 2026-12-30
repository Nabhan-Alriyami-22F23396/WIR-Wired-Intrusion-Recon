"""WIR - capture module.

Runs TShark on the capture interface, stores the metadata of each packet in
SQLite and passes TCP connection attempts to the port scan detector.

Run:  python capture.py
Stop: Ctrl + C
"""
import subprocess
import sys
import time
from datetime import datetime

import config
import db
from detector import PortScanDetector

FIELDS = ["frame.time_epoch", "ip.src", "ip.dst", "ip.proto",
          "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
          "tcp.flags", "frame.len"]
PROTO = {"6": "TCP", "17": "UDP"}


def tshark_command():
    cmd = [config.TSHARK_PATH, "-i", config.CAPTURE_INTERFACE, "-l", "-n",
           "-f", config.CAPTURE_FILTER, "-T", "fields",
           "-E", "separator=|", "-E", "occurrence=f"]
    for f in FIELDS:
        cmd += ["-e", f]
    return cmd


def to_int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def parse(line):
    """Turn one line of TShark output into a dict, or None if unusable."""
    parts = line.rstrip("\r\n").split("|")
    if len(parts) != len(FIELDS):
        return None
    ts, src, dst, proto, tsp, tdp, usp, udp_, flags, size = parts
    if not ts or not src or not dst:
        return None
    protocol = PROTO.get(proto, proto)
    flag_val = 0
    if flags:
        try:
            flag_val = int(flags, 16)
        except ValueError:
            flag_val = 0
    if protocol == "TCP":
        sport, dport = to_int(tsp), to_int(tdp)
    else:
        sport, dport = to_int(usp), to_int(udp_)
    names = [n for bit, n in ((0x02, "SYN"), (0x10, "ACK"), (0x01, "FIN"), (0x04, "RST"),
                              (0x08, "PSH")) if flag_val & bit]
    return {"ts": float(ts), "src": src, "dst": dst, "protocol": protocol,
            "sport": sport, "dport": dport,
            "syn": bool(flag_val & 0x02), "ack": bool(flag_val & 0x10),
            "flags": ",".join(names) if protocol == "TCP" else "",
            "size": to_int(size)}


def main():
    db.init()
    conn = db.connect()
    db.cleanup(conn)
    detector = PortScanDetector(conn)

    print(f"[WIR] Capturing on '{config.CAPTURE_INTERFACE}'  (Ctrl+C to stop)")
    print(f"[WIR] Rule: {config.PORT_THRESHOLD} ports / {config.WINDOW_SECONDS} s, "
          f"cool-down {config.COOLDOWN_SECONDS} s")
    try:
        proc = subprocess.Popen(tshark_command(), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, bufsize=1)
    except FileNotFoundError:
        sys.exit(f"[WIR] TShark not found at {config.TSHARK_PATH}. Check TSHARK_PATH in config.py")

    count, last_commit, last_cleanup = 0, time.time(), time.time()
    try:
        for line in proc.stdout:
            rec = parse(line)
            if rec is None:
                continue
            cur = conn.execute(
                "INSERT INTO traffic_records (timestamp, source_ip, destination_ip, source_port, "
                "destination_port, transport_protocol, tcp_flags, packet_size, interface_name) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                (rec["ts"], rec["src"], rec["dst"], rec["sport"], rec["dport"], rec["protocol"],
                 rec["flags"], rec["size"], config.CAPTURE_INTERFACE))
            result = detector.process(rec, cur.lastrowid)
            count += 1
            now = time.time()
            if result == "created":
                conn.commit()
                last_commit = now
                delay = now - detector.windows[rec["src"]][0][0]
                print(f"[ALERT] {datetime.now():%H:%M:%S}  Port scan from {rec['src']}  "
                      f"(detected {delay:.2f} s after first SYN)")
            if True:  # commit every packet so the write lock is never held while idle
                conn.commit()
                last_commit = now
            if now - last_cleanup > 3600:
                db.cleanup(conn)
                last_cleanup = now
            if count % 500 == 0:
                print(f"[WIR] {count} packets stored")
    except KeyboardInterrupt:
        pass
    finally:
        conn.commit()
        proc.terminate()
        err = proc.stderr.read() if proc.stderr else ""
        if count == 0 and err:
            print("[WIR] TShark said:", err.strip()[-500:])
        print(f"[WIR] Stopped. {count} packets stored.")


if __name__ == "__main__":
    main()

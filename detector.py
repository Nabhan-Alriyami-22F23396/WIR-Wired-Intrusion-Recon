"""WIR - port scan detection rule (Table 4.10).

For each source IP we keep the TCP connection attempts (SYN without ACK)
seen in the last WINDOW_SECONDS. When the number of distinct destination
ports reaches PORT_THRESHOLD an alert is raised. While the same source keeps
scanning and its alert was updated less than COOLDOWN_SECONDS ago, the
existing alert is updated instead of creating a duplicate.
"""
import time
import uuid
from collections import Counter, defaultdict, deque

import config

RULE_TEXT = (f">= {config.PORT_THRESHOLD} distinct destination ports with TCP SYN (no ACK) "
             f"from one source within {config.WINDOW_SECONDS} s; "
             f"{config.COOLDOWN_SECONDS} s cool-down")


class PortScanDetector:
    def __init__(self, conn):
        self.conn = conn
        self.windows = defaultdict(deque)   # src_ip -> deque[(ts, dport, dst, traffic_id)]
        self.alert_ports = {}               # alert_id -> set of all ports seen

    @staticmethod
    def severity(ports):
        return "High" if ports >= config.HIGH_SEVERITY_PORTS else "Medium"

    def process(self, rec, traffic_id):
        """Check one parsed packet. Returns 'created', 'updated' or None.
        The caller commits the transaction."""
        if rec["protocol"] != "TCP" or not rec["syn"] or rec["ack"]:
            return None
        src, dport = rec["src"], rec["dport"]
        if src in config.ALLOW_LIST or dport is None:
            return None

        ts = rec["ts"]
        win = self.windows[src]
        win.append((ts, dport, rec["dst"], traffic_id))
        while win and win[0][0] < ts - config.WINDOW_SECONDS:
            win.popleft()

        ports = {p for _, p, _, _ in win}
        if len(ports) < config.PORT_THRESHOLD:
            return None

        # the target is the destination that received the most connection attempts
        target = Counter(d for _, _, d, _ in win).most_common(1)[0][0]

        row = self.conn.execute(
            "SELECT alert_id, destination_ip, distinct_ports FROM alerts "
            "WHERE source_ip=? AND status='Open' AND last_seen>=? ORDER BY last_seen DESC LIMIT 1",
            (src, ts - config.COOLDOWN_SECONDS)).fetchone()

        if row is None:
            # first scan packet = earliest attempt in the window towards the main target
            first_seen = min(t for t, _, d, _ in win if d == target)
            cur = self.conn.execute(
                "INSERT INTO alerts (alert_uid, source_ip, destination_ip, alert_type, severity, "
                "detection_rule, distinct_ports, first_seen, last_seen, event_count, status, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,'Open',?)",
                (str(uuid.uuid4()), src, target, "Potential TCP port scan", self.severity(len(ports)),
                 RULE_TEXT, len(ports), first_seen, ts, len(win), time.time()))
            alert_id = cur.lastrowid
            self.conn.executemany(
                "INSERT OR IGNORE INTO alert_traffic (alert_id, traffic_id) VALUES (?,?)",
                [(alert_id, tid) for _, _, _, tid in win])
            self.conn.execute("INSERT OR IGNORE INTO sync_records (record_id) VALUES (?)", (alert_id,))
            self.alert_ports[alert_id] = set(ports)
            return "created"

        alert_id = row["alert_id"]
        seen = self.alert_ports.setdefault(alert_id, set())
        seen |= ports
        total = max(len(seen), row["distinct_ports"] or 0)
        self.conn.execute(
            "UPDATE alerts SET last_seen=?, event_count=event_count+1, distinct_ports=?, "
            "severity=? WHERE alert_id=?",
            (ts, total, self.severity(total), alert_id))
        self.conn.execute("INSERT OR IGNORE INTO alert_traffic (alert_id, traffic_id) VALUES (?,?)",
                          (alert_id, traffic_id))
        # a changed alert has to be uploaded again
        self.conn.execute("UPDATE sync_records SET sync_status='Pending', attempt_count=0 "
                          "WHERE record_id=? AND sync_status IN ('Synced','Failed')", (alert_id,))
        return "updated"

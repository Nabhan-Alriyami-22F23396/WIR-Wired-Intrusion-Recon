"""WIR - Flask web dashboard (HTTPS + login).

Run: python app.py   then open  https://localhost:5000
"""
import datetime
import ipaddress
import os
import secrets
import threading
import time
from functools import wraps

from flask import Flask, abort, flash, redirect, render_template_string, request, session, url_for
from markupsafe import Markup
from werkzeug.security import check_password_hash

import config
import db
import sync

app = Flask(__name__)
env = config.load_env()
_secret_file = os.path.join(config.BASE_DIR, ".flask_secret")
if env.get("FLASK_SECRET"):
    app.secret_key = env["FLASK_SECRET"]
else:
    if not os.path.exists(_secret_file):
        with open(_secret_file, "w") as f:
            f.write(secrets.token_hex(32))
    app.secret_key = open(_secret_file).read().strip()
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SECURE=True,
                  SESSION_COOKIE_SAMESITE="Lax",
                  PERMANENT_SESSION_LIFETIME=datetime.timedelta(minutes=config.SESSION_MINUTES))


# ---------------------------------------------------------------- helpers
def fmt(ts):
    return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else "-"


app.jinja_env.filters["fmt"] = fmt


def log_access(action, status, username=None, user_id=None):
    with db.connect() as conn:
        conn.execute("INSERT INTO access_logs (user_id, username, client_ip, access_action, resource, "
                     "access_status, timestamp) VALUES (?,?,?,?,?,?,?)",
                     (user_id, username, request.remote_addr, action, request.path, status, time.time()))


def login_required(view):
    @wraps(view)
    def wrapper(*a, **kw):
        if "user_id" not in session:
            return redirect(url_for("login", next=request.path))
        return view(*a, **kw)
    return wrapper


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def check_csrf():
    if request.method == "POST" and request.endpoint != "login":
        if request.form.get("csrf") != session.get("csrf"):
            abort(400)


def render(body, **ctx):
    return render_template_string(BASE.replace("{% block body %}{% endblock %}", body), **ctx)


# ---------------------------------------------------------------- pages
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        with db.connect() as conn:
            user = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session.permanent = True
            session["user_id"], session["username"] = user["user_id"], user["username"]
            log_access("login", "success", username, user["user_id"])
            nxt = request.args.get("next", "/")
            return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else "/")
        log_access("login", "failed", username)
        flash("Invalid username or password.")
    return render(LOGIN, title="Login")


@app.route("/logout")
def logout():
    if "user_id" in session:
        log_access("logout", "success", session.get("username"), session.get("user_id"))
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def dashboard():
    now = time.time()
    with db.connect() as conn:
        packets_hour = conn.execute("SELECT COUNT(*) FROM traffic_records WHERE timestamp>=?",
                                    (now - 3600,)).fetchone()[0]
        last_packet = conn.execute("SELECT MAX(timestamp) FROM traffic_records").fetchone()[0]
        open_alerts = conn.execute("SELECT COUNT(*) FROM alerts WHERE status='Open'").fetchone()[0]
        state = conn.execute("SELECT * FROM sync_state WHERE id=1").fetchone()
        recent = conn.execute("SELECT * FROM alerts ORDER BY created_at DESC LIMIT 5").fetchall()
        per_min = conn.execute(
            "SELECT CAST((timestamp-?)/60 AS INTEGER) AS m, COUNT(*) AS c FROM traffic_records "
            "WHERE timestamp>=? GROUP BY m", (now - 3600, now - 3600)).fetchall()
        protos = conn.execute("SELECT transport_protocol AS p, COUNT(*) AS c FROM traffic_records "
                              "WHERE timestamp>=? GROUP BY p", (now - 3600,)).fetchall()
    capturing = bool(last_packet and now - last_packet < 30)
    counts = [0] * 60
    for r in per_min:
        if 0 <= r["m"] < 60:
            counts[r["m"]] = r["c"]
    return render(DASHBOARD, title="Dashboard", packets_hour=packets_hour, capturing=capturing,
                  open_alerts=open_alerts, state=state, recent=recent, chart=bar_chart(counts),
                  protos=protos, refresh=10)


def bar_chart(counts):
    """Small inline SVG chart (works offline, no CDN)."""
    w, h, top = 600, 140, max(counts) or 1
    bw = w / len(counts)
    bars = "".join(
        f'<rect x="{i*bw+1:.1f}" y="{h-(c/top)*(h-10):.1f}" width="{bw-2:.1f}" '
        f'height="{(c/top)*(h-10):.1f}" fill="#2f6fb3"><title>{c} packets</title></rect>'
        for i, c in enumerate(counts))
    return Markup(f'<svg viewBox="0 0 {w} {h+18}" class="chart">{bars}'
                  f'<line x1="0" y1="{h}" x2="{w}" y2="{h}" stroke="#999"/>'
                  f'<text x="0" y="{h+14}" font-size="11">-60 min</text>'
                  f'<text x="{w}" y="{h+14}" font-size="11" text-anchor="end">now</text>'
                  f'<text x="2" y="12" font-size="11">max {top}/min</text></svg>')


def valid_ip(v):
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


@app.route("/traffic")
@login_required
def traffic():
    f = {k: request.args.get(k, "").strip() for k in ("src", "dst", "proto", "port")}
    where, params, errors = [], [], []
    if f["src"]:
        (where.append("source_ip=?"), params.append(f["src"])) if valid_ip(f["src"]) else errors.append("Source IP is not valid.")
    if f["dst"]:
        (where.append("destination_ip=?"), params.append(f["dst"])) if valid_ip(f["dst"]) else errors.append("Destination IP is not valid.")
    if f["proto"]:
        (where.append("transport_protocol=?"), params.append(f["proto"])) if f["proto"] in ("TCP", "UDP") else errors.append("Protocol must be TCP or UDP.")
    if f["port"]:
        (where.append("destination_port=?"), params.append(int(f["port"]))) if f["port"].isdigit() and int(f["port"]) < 65536 else errors.append("Port must be 0-65535.")
    page = max(int(request.args.get("page", "1")) if request.args.get("page", "1").isdigit() else 1, 1)
    sql_where = ("WHERE " + " AND ".join(where)) if where and not errors else ""
    if errors:
        params = []
    with db.connect() as conn:
        rows = conn.execute(f"SELECT * FROM traffic_records {sql_where} ORDER BY traffic_id DESC LIMIT ? OFFSET ?",
                            params + [config.PAGE_SIZE, (page - 1) * config.PAGE_SIZE]).fetchall()
    from urllib.parse import urlencode
    qs = urlencode({k: v for k, v in f.items() if v})
    return render(TRAFFIC, title="Traffic Records", rows=rows, f=f, page=page, errors=errors,
                  has_next=len(rows) == config.PAGE_SIZE, qs=qs)


@app.route("/alerts")
@login_required
def alerts():
    with db.connect() as conn:
        rows = conn.execute("SELECT * FROM alerts ORDER BY created_at DESC LIMIT 200").fetchall()
    return render(ALERTS, title="Alerts", rows=rows, refresh=10)


@app.route("/alerts/<int:alert_id>", methods=["GET", "POST"])
@login_required
def alert_detail(alert_id):
    with db.connect() as conn:
        if request.method == "POST" and request.form.get("action") == "ack":
            conn.execute("UPDATE alerts SET status='Acknowledged' WHERE alert_id=?", (alert_id,))
            conn.execute("UPDATE sync_records SET sync_status='Pending', attempt_count=0 WHERE record_id=?",
                         (alert_id,))
            return redirect(url_for("alert_detail", alert_id=alert_id))
        a = conn.execute("SELECT * FROM alerts WHERE alert_id=?", (alert_id,)).fetchone()
        if not a:
            abort(404)
        linked = conn.execute("SELECT COUNT(*) FROM alert_traffic WHERE alert_id=?", (alert_id,)).fetchone()[0]
        rows = conn.execute("SELECT t.* FROM alert_traffic x JOIN traffic_records t ON t.traffic_id=x.traffic_id "
                            "WHERE x.alert_id=? ORDER BY t.timestamp LIMIT 200", (alert_id,)).fetchall()
    return render(ALERT_DETAIL, title=f"Alert {alert_id}", a=a, rows=rows, linked=linked,
                  detection_time=a["created_at"] - a["first_seen"])


@app.route("/sync", methods=["GET", "POST"])
@login_required
def sync_page():
    if request.method == "POST":
        if request.form.get("action") == "retry":
            sync.retry_failed()
        flash("Sync result: " + sync.run_once())
        return redirect(url_for("sync_page"))
    with db.connect() as conn:
        state = conn.execute("SELECT * FROM sync_state WHERE id=1").fetchone()
        counts = {r["sync_status"]: r["c"] for r in conn.execute(
            "SELECT sync_status, COUNT(*) c FROM sync_records GROUP BY sync_status")}
        rows = conn.execute("SELECT s.*, a.alert_uid, a.source_ip FROM sync_records s JOIN alerts a "
                            "ON a.alert_id=s.record_id ORDER BY s.sync_id DESC LIMIT 50").fetchall()
    configured = bool(config.load_env().get("SUPABASE_URL"))
    return render(SYNC, title="Cloud Sync", state=state, counts=counts, rows=rows, configured=configured)


# ---------------------------------------------------------------- HTTPS certificate
def ensure_certificate():
    cert = os.path.join(config.BASE_DIR, "cert.pem")
    key = os.path.join(config.BASE_DIR, "key.pem")
    if os.path.exists(cert) and os.path.exists(key):
        return cert, key
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "WIR dashboard")])
    now = datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now)
         .not_valid_after(now + datetime.timedelta(days=825))
         .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                        x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
         .sign(k, hashes.SHA256()))
    with open(key, "wb") as f:
        f.write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                serialization.NoEncryption()))
    with open(cert, "wb") as f:
        f.write(c.public_bytes(serialization.Encoding.PEM))
    return cert, key


# ---------------------------------------------------------------- templates
BASE = """<!doctype html><html><head><meta charset="utf-8">
<title>WIR - {{ title }}</title>
{% if refresh %}<meta http-equiv="refresh" content="{{ refresh }}">{% endif %}
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f4f6f9;color:#1f2937}
nav{background:#1f3b63;color:#fff;padding:12px 24px;display:flex;gap:20px;align-items:center}
nav a{color:#dbe7f7;text-decoration:none}nav b{margin-right:auto}
main{padding:24px;max-width:1150px;margin:auto}
.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin-bottom:20px}
.card{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:16px}
.card .v{font-size:26px;font-weight:600}.card .l{color:#64748b;font-size:13px}
table{width:100%;border-collapse:collapse;background:#fff;font-size:13px}
th,td{padding:7px 9px;border-bottom:1px solid #e5e7eb;text-align:left}th{background:#eef2f7}
.High{color:#b91c1c;font-weight:600}.Medium{color:#b45309;font-weight:600}
.ok{color:#15803d}.bad{color:#b91c1c}.flash{background:#fff7d6;padding:10px;border-radius:6px;margin-bottom:12px}
input,select,button{padding:6px 8px;margin-right:6px}.chart{width:100%;background:#fff;border:1px solid #e2e8f0;border-radius:10px}
</style></head><body>
{% if session.user_id %}<nav><b>WIR - Wired Intrusion Recon</b>
<a href="/">Dashboard</a><a href="/traffic">Traffic Records</a><a href="/alerts">Alerts</a>
<a href="/sync">Cloud Sync</a><a href="/logout">Logout ({{ session.username }})</a></nav>{% endif %}
<main>{% for m in get_flashed_messages() %}<div class="flash">{{ m }}</div>{% endfor %}
{% block body %}{% endblock %}</main></body></html>"""

LOGIN = """<div style="max-width:340px;margin:80px auto" class="card">
<h2>WIR Login</h2><p class="l">Wired Intrusion Recon - authorised users only</p>
<form method="post"><p><input name="username" placeholder="Username" required style="width:93%"></p>
<p><input name="password" type="password" placeholder="Password" required style="width:93%"></p>
<button>Log in</button></form></div>"""

DASHBOARD = """<h2>Dashboard</h2><div class="cards">
<div class="card"><div class="l">Capture status ({{ config_iface }})</div>
<div class="v {{ 'ok' if capturing else 'bad' }}">{{ 'Running' if capturing else 'No packets (30 s)' }}</div></div>
<div class="card"><div class="l">Packets in last hour</div><div class="v">{{ packets_hour }}</div></div>
<div class="card"><div class="l">Open alerts</div><div class="v {{ 'bad' if open_alerts else 'ok' }}">{{ open_alerts }}</div></div>
<div class="card"><div class="l">Last cloud sync</div><div class="v" style="font-size:16px">{{ state.last_success|fmt }}</div></div></div>
<h3>Traffic per minute (last 60 minutes)</h3>{{ chart }}
<p class="l">Protocols (last hour): {% for p in protos %}{{ p.p }}: {{ p.c }} &nbsp; {% endfor %}</p>
<h3>Recent alerts</h3><table><tr><th>Time</th><th>Source IP</th><th>Target</th><th>Ports</th><th>Severity</th><th>Status</th></tr>
{% for a in recent %}<tr><td><a href="/alerts/{{ a.alert_id }}">{{ a.created_at|fmt }}</a></td><td>{{ a.source_ip }}</td>
<td>{{ a.destination_ip }}</td><td>{{ a.distinct_ports }}</td><td class="{{ a.severity }}">{{ a.severity }}</td><td>{{ a.status }}</td></tr>
{% else %}<tr><td colspan="6">No alerts yet.</td></tr>{% endfor %}</table>"""

TRAFFIC = """<h2>Traffic Records</h2>{% for e in errors %}<div class="flash">{{ e }}</div>{% endfor %}
<form method="get"><input name="src" placeholder="Source IP" value="{{ f.src }}">
<input name="dst" placeholder="Destination IP" value="{{ f.dst }}">
<select name="proto"><option value="">Any protocol</option><option {{ 'selected' if f.proto=='TCP' }}>TCP</option>
<option {{ 'selected' if f.proto=='UDP' }}>UDP</option></select>
<input name="port" placeholder="Dest. port" value="{{ f.port }}" size="8"><button>Filter</button><a href="/traffic">Clear</a></form><br>
<table><tr><th>ID</th><th>Time</th><th>Source IP</th><th>Src port</th><th>Destination IP</th><th>Dst port</th><th>Protocol</th><th>TCP flags</th><th>Size</th></tr>
{% for r in rows %}<tr><td>{{ r.traffic_id }}</td><td>{{ r.timestamp|fmt }}</td><td>{{ r.source_ip }}</td><td>{{ r.source_port }}</td>
<td>{{ r.destination_ip }}</td><td>{{ r.destination_port }}</td><td>{{ r.transport_protocol }}</td><td>{{ r.tcp_flags }}</td><td>{{ r.packet_size }}</td></tr>
{% else %}<tr><td colspan="9">No records.</td></tr>{% endfor %}</table>
<p>{% if page>1 %}<a href="?{{ qs }}&page={{ page-1 }}">&laquo; Newer</a>{% endif %}
Page {{ page }} {% if has_next %}<a href="?{{ qs }}&page={{ page+1 }}">Older &raquo;</a>{% endif %}</p>"""

ALERTS = """<h2>Alerts</h2><table><tr><th>ID</th><th>Created</th><th>Source IP</th><th>Target</th><th>Distinct ports</th>
<th>Events</th><th>Severity</th><th>First seen</th><th>Last seen</th><th>Status</th></tr>
{% for a in rows %}<tr><td><a href="/alerts/{{ a.alert_id }}">{{ a.alert_id }}</a></td><td>{{ a.created_at|fmt }}</td><td>{{ a.source_ip }}</td>
<td>{{ a.destination_ip }}</td><td>{{ a.distinct_ports }}</td><td>{{ a.event_count }}</td><td class="{{ a.severity }}">{{ a.severity }}</td>
<td>{{ a.first_seen|fmt }}</td><td>{{ a.last_seen|fmt }}</td><td>{{ a.status }}</td></tr>
{% else %}<tr><td colspan="10">No alerts yet.</td></tr>{% endfor %}</table>"""

ALERT_DETAIL = """<h2>Alert {{ a.alert_id }} - {{ a.alert_type }}</h2><div class="cards">
<div class="card"><div class="l">Source IP</div><div class="v">{{ a.source_ip }}</div></div>
<div class="card"><div class="l">Distinct ports</div><div class="v">{{ a.distinct_ports }}</div></div>
<div class="card"><div class="l">Severity / Status</div><div class="v {{ a.severity }}">{{ a.severity }}</div><div>{{ a.status }}</div></div>
<div class="card"><div class="l">Detection time</div><div class="v">{{ '%.2f'|format(detection_time) }} s</div></div></div>
<p><b>Rule:</b> {{ a.detection_rule }}<br><b>Target:</b> {{ a.destination_ip }} &nbsp; <b>Events:</b> {{ a.event_count }}
&nbsp; <b>First seen:</b> {{ a.first_seen|fmt }} &nbsp; <b>Last seen:</b> {{ a.last_seen|fmt }} &nbsp; <b>UID:</b> {{ a.alert_uid }}</p>
{% if a.status=='Open' %}<form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<button name="action" value="ack">Acknowledge alert</button></form>{% endif %}
<h3>Linked traffic records ({{ linked }} in alert_traffic, first 200 shown)</h3>
<table><tr><th>ID</th><th>Time</th><th>Source</th><th>Destination</th><th>Dst port</th><th>Flags</th></tr>
{% for r in rows %}<tr><td>{{ r.traffic_id }}</td><td>{{ r.timestamp|fmt }}</td><td>{{ r.source_ip }}:{{ r.source_port }}</td>
<td>{{ r.destination_ip }}</td><td>{{ r.destination_port }}</td><td>{{ r.tcp_flags }}</td></tr>{% endfor %}</table>"""

SYNC = """<h2>Cloud Sync Status (Supabase)</h2><div class="cards">
<div class="card"><div class="l">Internet</div><div class="v {{ 'ok' if state.internet_ok else 'bad' }}">{{ 'Online' if state.internet_ok else 'Offline / unknown' }}</div></div>
<div class="card"><div class="l">Pending</div><div class="v">{{ counts.get('Pending',0) }}</div></div>
<div class="card"><div class="l">Synced</div><div class="v ok">{{ counts.get('Synced',0) }}</div></div>
<div class="card"><div class="l">Failed</div><div class="v bad">{{ counts.get('Failed',0) }}</div></div></div>
<p>Configured: <b>{{ 'Yes' if configured else 'No (add SUPABASE_URL and SUPABASE_KEY to .env)' }}</b> &nbsp;
Last attempt: {{ state.last_attempt|fmt }} &nbsp; Last success: {{ state.last_success|fmt }} &nbsp;
Last error: {{ state.last_error or '-' }}</p>
<form method="post" style="display:inline"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><button name="action" value="run">Sync now</button>
<button name="action" value="retry">Retry failed</button></form>
<p class="l">Only alert summaries are uploaded. Traffic records stay on this device.</p>
<table><tr><th>Sync ID</th><th>Alert UID</th><th>Source IP</th><th>Status</th><th>Attempts</th><th>Last attempt</th><th>Synced at</th><th>Error</th></tr>
{% for r in rows %}<tr><td>{{ r.sync_id }}</td><td>{{ r.alert_uid[:8] }}…</td><td>{{ r.source_ip }}</td><td>{{ r.sync_status }}</td>
<td>{{ r.attempt_count }}</td><td>{{ r.last_attempt|fmt }}</td><td>{{ r.synced_at|fmt }}</td><td>{{ r.error_message or '' }}</td></tr>
{% else %}<tr><td colspan="8">No alerts to sync yet.</td></tr>{% endfor %}</table>"""


@app.context_processor
def inject():
    return {"config_iface": config.CAPTURE_INTERFACE, "refresh": None}


if __name__ == "__main__":
    db.init()
    threading.Thread(target=sync.loop, daemon=True).start()
    cert, key = ensure_certificate()
    print(f"[WIR] Dashboard: https://localhost:{config.DASHBOARD_PORT}  (Ctrl+C to stop)")
    app.run(host=config.DASHBOARD_HOST, port=config.DASHBOARD_PORT, ssl_context=(cert, key), debug=False)

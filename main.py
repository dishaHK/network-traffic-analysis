import csv
import hmac
import math
import os
import secrets
import uuid
from collections import OrderedDict
from datetime import datetime, timedelta
from io import BytesIO, StringIO

from flask import Flask, Response, jsonify, redirect, render_template, request, send_file, session
from flask_socketio import SocketIO, emit
from werkzeug.utils import secure_filename

from core import auth, db
from core.auth import login_required
from core.capture import LiveCapture
from core.ml_detection import ml
from core.packets import SCAPY_OK
from core.pcap_analysis import analyze_pcap
from core.report import build_pdf

ROOT = os.path.dirname(os.path.abspath(__file__))
UPLOAD_DIR = os.path.join(ROOT, "uploads")
DATA_DIR = os.path.join(ROOT, "data")


def load_secret_key():
    """Use SECRET_KEY from the environment, or create a random one once and keep it in data/.secret_key."""
    if os.getenv("SECRET_KEY"):
        return os.environ["SECRET_KEY"]
    path = os.path.join(DATA_DIR, ".secret_key")
    try:
        with open(path, "r", encoding="utf-8") as f:
            saved = f.read().strip()
        if saved:
            return saved
    except OSError:
        pass
    key = secrets.token_hex(32)
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(key)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key


app = Flask(__name__)
app.config.update(
    SECRET_KEY=load_secret_key(),
    MAX_CONTENT_LENGTH=100 * 1024 * 1024,  # 100 MB uploads
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE") == "1",  # set COOKIE_SECURE=1 when serving over HTTPS
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
)
socketio = SocketIO(app, async_mode="threading", manage_session=False)
db.init()

capture = LiveCapture(lambda event, data: socketio.emit(event, data))
ANALYSES = OrderedDict()  # keeps the last 20 PCAP analyses for PDF export


def stamp():
    return datetime.now().strftime("%Y%m%d_%H%M%S")


# ---------- security helpers ----------
def csrf_token():
    if "user" not in session:
        return ""
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def csrf_protect():
    """Logged-in POSTs must send the X-CSRF-Token header (app.js adds it)."""
    if request.method in ("GET", "HEAD", "OPTIONS") or request.endpoint in ("api_login", "api_signup"):
        return None
    if "user" not in session:
        return None
    sent = request.headers.get("X-CSRF-Token", "").encode()
    if not hmac.compare_digest(sent, session.get("csrf", "").encode()):
        return jsonify(success=False, message="Security check failed. Refresh the page and try again."), 403
    return None


@app.after_request
def security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    if request.path.startswith("/api/") or request.path.startswith("/export/"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


# ---------- pages ----------
@app.route("/")
def index():
    if "user" in session:
        return redirect("/home")
    return render_template("login.html")


@app.route("/signup")
def signup():
    return render_template("signup.html")


@app.route("/home")
@login_required
def home():
    return render_template("home.html")


@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html")


@app.route("/pcap")
@login_required
def pcap():
    return render_template("pcap.html")


@app.route("/incidents")
@login_required
def incidents():
    return render_template("incidents.html")


@app.route("/profile")
def profile():
    return redirect("/incidents")  # the profile page was replaced by Incidents; change password is in the account menu


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


# ---------- auth API ----------
@app.post("/api/login")
def api_login():
    data = request.get_json(silent=True) or {}
    email = str(data.get("email") or "").strip().lower()
    ip = request.remote_addr or "unknown"

    wait = auth.lock_remaining(email, ip)
    if wait:
        return jsonify(success=False, message=f"Too many failed attempts. Try again in {math.ceil(wait / 60)} min."), 429

    ok, message = auth.check_login(email, data.get("password"))
    if not ok:
        if auth.record_failure(email, ip):
            db.save_alerts([{
                "type": "Brute force login", "severity": "High", "ip": ip, "mitre": "T1110", "detector": "rule",
                "time": datetime.now().strftime("%H:%M:%S"),
                "message": f"{auth.MAX_FAILS} failed logins for '{email[:60]}' from {ip}. Login locked for "
                           f"{auth.LOCK_TIME // 60} minutes.",
            }], "web app")
        return jsonify(success=False, message=message), 401

    auth.clear_failures(email, ip)
    session.clear()
    session["user"] = email
    session["csrf"] = secrets.token_hex(16)
    session.permanent = True
    return jsonify(success=True, message=message)


@app.post("/api/signup")
def api_signup():
    data = request.get_json(silent=True) or {}
    ok, message = auth.create_user(data.get("email"), data.get("password"))
    return jsonify(success=ok, message=message), (201 if ok else 400)


@app.post("/api/change-password")
@login_required
def api_change_password():
    data = request.get_json(silent=True) or {}
    ok, message = auth.change_password(session["user"], data.get("old"), data.get("new"))
    return jsonify(success=ok, message=message), (200 if ok else 400)


# ---------- PCAP analysis ----------
@app.post("/api/upload")
@login_required
def api_upload():
    file = request.files.get("file")
    if not file or not file.filename:
        return jsonify(success=False, message="Choose a capture file first."), 400
    ext = os.path.splitext(file.filename)[1].lower()
    if ext not in (".pcap", ".pcapng", ".cap"):
        return jsonify(success=False, message="Only .pcap, .pcapng and .cap files are supported."), 400

    os.makedirs(UPLOAD_DIR, exist_ok=True)
    path = os.path.join(UPLOAD_DIR, uuid.uuid4().hex + ext)
    file.save(path)
    try:
        result = analyze_pcap(path, secure_filename(file.filename))
    except ValueError as error:
        return jsonify(success=False, message=str(error)), 400
    finally:
        try:
            os.remove(path)
        except OSError:
            pass

    db.save_alerts(result.get("alerts", []), "pcap: " + result["filename"])
    analysis_id = uuid.uuid4().hex[:12]
    ANALYSES[analysis_id] = result
    while len(ANALYSES) > 20:
        ANALYSES.popitem(last=False)
    return jsonify(success=True, id=analysis_id, result=result)


# ---------- incidents (saved alerts) ----------
def _filters():
    a = request.args
    return {"severity": a.get("severity") or None, "type_": a.get("type") or None,
            "status": a.get("status") or None, "q": (a.get("q") or "").strip()[:100] or None}


@app.get("/api/alerts")
@login_required
def api_alerts():
    return jsonify(success=True, alerts=db.list_alerts(**_filters(), limit=500), stats=db.stats())


@app.post("/api/alerts/<int:alert_id>/review")
@login_required
def api_review(alert_id):
    data = request.get_json(silent=True) or {}
    ok = db.set_reviewed(alert_id, bool(data.get("reviewed", True)))
    return jsonify(success=ok), (200 if ok else 404)


@app.post("/api/alerts/review-all")
@login_required
def api_review_all():
    count = db.mark_all_reviewed()
    return jsonify(success=True, updated=count)


@app.post("/api/alerts/clear-reviewed")
@login_required
def api_clear_reviewed():
    count = db.clear_reviewed()
    return jsonify(success=True, deleted=count)


@app.get("/api/overview")
@login_required
def api_overview():
    recent_pcaps = [
        {"id": aid, "filename": r["filename"], "total_packets": r["total_packets"], "alerts": len(r.get("alerts", []))}
        for aid, r in list(ANALYSES.items())[-5:][::-1]
    ]
    return jsonify(
        success=True,
        capture={**capture.status(), "total_packets": capture.total},
        stats=db.stats(),
        recent_alerts=db.list_alerts(limit=5),
        recent_pcaps=recent_pcaps,
        capabilities={"scapy": SCAPY_OK, "ml": ml.ready, "ml_trees": 200 if ml.ready else 0},
    )


def _csv_safe(value):
    """Stops spreadsheet formula injection when the CSV is opened in Excel."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


@app.get("/export/alerts.csv")
@login_required
def export_alerts():
    rows = db.list_alerts(**_filters(), limit=2000)
    out = StringIO()
    writer = csv.writer(out)
    writer.writerow(["id", "date_time", "severity", "type", "source_ip", "message", "mitre", "detector", "ml_score", "origin", "reviewed"])
    for r in rows:
        when = datetime.fromtimestamp(r["created"]).strftime("%Y-%m-%d %H:%M:%S")
        writer.writerow([r["id"], when, r["severity"], r["type"], _csv_safe(r["ip"]), _csv_safe(r["message"]),
                         r["mitre"] or "", r["detector"], "" if r["score"] is None else r["score"],
                         _csv_safe(r["source"]), "yes" if r["reviewed"] else "no"])
    return Response(out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename=incidents_{stamp()}.csv"})


# ---------- PDF export ----------
def _pdf_response(title, summary, name):
    pdf = build_pdf(title, summary)
    return send_file(BytesIO(pdf), mimetype="application/pdf", as_attachment=True,
                     download_name=f"{name}_{stamp()}.pdf")


@app.route("/export/live")
@login_required
def export_live():
    summary = capture.summary()
    if not summary["total_packets"]:
        return jsonify(success=False, message="Run a capture first."), 400
    return _pdf_response("Live capture report", summary, "live_capture")


@app.route("/export/pcap/<analysis_id>")
@login_required
def export_pcap(analysis_id):
    result = ANALYSES.get(analysis_id)
    if not result:
        return jsonify(success=False, message="Analysis not found. Upload the file again."), 404
    return _pdf_response(f"PCAP report: {result['filename']}", result, "pcap_report")


# ---------- live capture (Socket.IO) ----------
@socketio.on("connect")
def on_connect():
    if "user" not in session:
        return False
    emit("capture_status", capture.status())


@socketio.on("start_capture")
def on_start(data=None):
    if "user" in session:
        capture.start(demo=bool((data or {}).get("demo")))


@socketio.on("stop_capture")
def on_stop():
    if "user" in session:
        capture.stop()


if __name__ == "__main__":
    # Set FLASK_DEBUG=1 only on your own machine while developing.
    socketio.run(app, host="127.0.0.1", port=5000, debug=os.getenv("FLASK_DEBUG") == "1", allow_unsafe_werkzeug=True)
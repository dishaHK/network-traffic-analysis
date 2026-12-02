import json
import os
import re
import tempfile
import threading
import time
from datetime import datetime
from functools import wraps

import bcrypt
from flask import jsonify, redirect, request, session

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(ROOT, "data")
USERS_FILE = os.path.join(DATA_DIR, "users.json")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_lock = threading.Lock()

# ---- login rate limiting (in memory) ----
MAX_FAILS = 5        # failed logins allowed...
WINDOW = 15 * 60     # ...within this many seconds
LOCK_TIME = 15 * 60  # then locked for this many seconds
_fails, _locked = {}, {}
_rl_lock = threading.Lock()
_DUMMY_HASH = bcrypt.hashpw(b"dummy-password", bcrypt.gensalt()).decode()  # keeps timing equal for unknown emails


def _keys(email, ip):
    return (f"em:{email}", f"ip:{ip}")


def lock_remaining(email, ip):
    """Seconds left on a lockout for this email or IP, or 0 if not locked."""
    now = time.time()
    with _rl_lock:
        left = max((_locked.get(k, 0) - now for k in _keys(email, ip)), default=0)
    return int(left) + 1 if left > 0 else 0


def record_failure(email, ip):
    """Count a failed login. Returns True if this failure started a new lockout."""
    now = time.time()
    newly = False
    with _rl_lock:
        if len(_fails) > 5000:  # stop memory growing if someone sprays random emails
            for k in [k for k, v in _fails.items() if not v or now - v[-1] > WINDOW]:
                _fails.pop(k, None)
        for k in _keys(email, ip):
            hits = [t for t in _fails.get(k, []) if now - t < WINDOW] + [now]
            _fails[k] = hits
            if len(hits) >= MAX_FAILS and _locked.get(k, 0) < now:
                _locked[k] = now + LOCK_TIME
                _fails[k] = []
                newly = True
    return newly


def clear_failures(email, ip):
    with _rl_lock:
        for k in _keys(email, ip):
            _fails.pop(k, None)


# ---- user storage ----
def _load():
    if not os.path.exists(USERS_FILE):
        return {}
    with open(USERS_FILE, "r", encoding="utf-8") as f:
        try:
            return json.load(f)
        except json.JSONDecodeError:
            return {}


def _save(users):
    os.makedirs(DATA_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=DATA_DIR, suffix=".tmp")  # write then swap, so a crash can't corrupt users.json
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(users, f, indent=2)
    os.replace(tmp, USERS_FILE)


def password_error(password):
    if not password or len(password) < 8:
        return "Password must be at least 8 characters."
    if len(password.encode()) > 72:
        return "Password must be 72 characters or fewer."
    if not (re.search(r"[A-Za-z]", password) and re.search(r"\d", password)):
        return "Password needs at least one letter and one number."
    return None


def validate(email, password):
    if not email or not EMAIL_RE.match(email):
        return "Enter a valid email address."
    return password_error(password)


def create_user(email, password):
    email = (email or "").strip().lower()
    error = validate(email, password)
    if error:
        return False, error
    with _lock:
        users = _load()
        if email in users:
            return False, "This email is already registered."
        hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
        users[email] = {"hash": hashed, "created": datetime.now().isoformat(timespec="seconds")}
        _save(users)
    return True, "Account created."


def _stored_hash(user):
    return user.get("hash") if isinstance(user, dict) else user


def check_login(email, password):
    email = (email or "").strip().lower()
    stored = _stored_hash(_load().get(email))
    if not password or not isinstance(password, str):
        return False, "Incorrect email or password."
    try:
        ok = bcrypt.checkpw(password.encode(), (stored or _DUMMY_HASH).encode()) and bool(stored)
    except ValueError:
        ok = False
    return (True, "Login successful.") if ok else (False, "Incorrect email or password.")


def change_password(email, old_password, new_password):
    ok, _ = check_login(email, old_password)
    if not ok:
        return False, "Your current password is incorrect."
    error = password_error(new_password)
    if error:
        return False, error.replace("Password", "New password", 1)
    with _lock:
        users = _load()
        created = users[email].get("created", "") if isinstance(users.get(email), dict) else ""
        hashed = bcrypt.hashpw(new_password.encode(), bcrypt.gensalt()).decode()
        users[email] = {"hash": hashed, "created": created}
        _save(users)
    return True, "Password updated."


def get_user(email):
    user = _load().get(email)
    created = user.get("created") if isinstance(user, dict) else None
    return {"email": email, "created": created or "Unknown"}


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user" not in session:
            if request.path.startswith(("/api/", "/export/")):
                return jsonify({"success": False, "message": "Please log in first."}), 401
            return redirect("/")
        return view(*args, **kwargs)
    return wrapped
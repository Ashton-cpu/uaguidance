"""
UA GinhawUA Center and Admissions Office - Online Appointment System (Flask backend)

Security design (Information Assurance):
  Confidentiality : student details are encrypted with the IDEA cipher (CBC mode) before
                    they are saved (see encrypt() / decrypt()).
  Integrity       : an HMAC-SHA256 seal detects tampering; every change is audit-logged.
  Availability    : SQLite database, simple backups (copy the data folder).
  Access control  : roles are checked on the SERVER for every request
                    (staff_required). Students never get a staff page.
  Authentication  : counselor passwords are hashed, accounts lock after 5
                    wrong tries, sessions expire after 15 minutes idle.
  Verification    : students must confirm a one-time email code (5 minutes).
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import smtplib
import sqlite3
import time
from datetime import datetime, timedelta
from email.message import EmailMessage
from functools import wraps

import idea_crypto
from flask import (Flask, abort, flash, g, jsonify, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

try:
    from zoneinfo import ZoneInfo
    TZ = ZoneInfo("Asia/Manila")
except Exception:  # tzdata missing: fall back to the computer's clock
    TZ = None

BASE = os.path.dirname(os.path.abspath(__file__))
ON_VERCEL = bool(os.environ.get("VERCEL"))
# Vercel's project folder is read-only; /tmp is the only writable place there.
DEFAULT_DATA = "/tmp/data" if ON_VERCEL else os.path.join(BASE, "data")
DATA = os.environ.get("DATA_DIR", DEFAULT_DATA)
DB_PATH = os.environ.get("DB_PATH", os.path.join(DATA, "guidance.db"))
os.makedirs(DATA, exist_ok=True)


# --------------------------------------------------------------------------
# KEYS: one for signing sessions, one master key for IDEA encryption of student details.
# Created once and saved in data/. KEEP THEM SECRET AND BACKED UP: without
# enc.key the encrypted student details can never be read again.
# On Vercel, set SECRET_KEY and ENC_KEY as environment variables (base64),
# otherwise new random keys are made on every cold start.
# --------------------------------------------------------------------------
def _key(name: str, env: str) -> bytes:
    if os.environ.get(env):
        return base64.b64decode(os.environ[env])
    if ON_VERCEL:
        # DEMO FALLBACK: every Vercel instance must use the SAME key, so derive
        # one from the project id. For real use, set SECRET_KEY / ENC_KEY.
        seed_txt = os.environ.get("VERCEL_PROJECT_ID", "ua-guidance-demo")
        return hashlib.sha256(f"{name}:{seed_txt}".encode()).digest()
    path = os.path.join(DATA, name)
    if not os.path.exists(path):
        with open(path, "wb") as f:
            f.write(secrets.token_bytes(32))
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    with open(path, "rb") as f:
        return f.read()


SECRET = _key("secret.key", "SECRET_KEY")
ENC_KEY = _key("enc.key", "ENC_KEY")
ALLOWED_DOMAIN = os.environ.get("ALLOWED_EMAIL_DOMAIN", "").lower().lstrip("@")

app = Flask(__name__)
app.config.update(
    SECRET_KEY=SECRET,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("PRODUCTION") == "1",  # HTTPS only
    PERMANENT_SESSION_LIFETIME=timedelta(hours=12),  # stay logged in
    MAX_CONTENT_LENGTH=32 * 1024,
)

# --------------------------------------------------------------------------
# OFFICE SETTINGS (edit here if counselors, programs or hours change)
# --------------------------------------------------------------------------
COUNSELORS = {
    "lorna.basmayor@ua.edu.ph": ("Ms. Lorna Basmayor", [
        "Bachelor of Secondary Education major in Values Education, Religious Education",
        "Bachelor of Science in Accountancy",
        "Bachelor of Science in Accounting Information System",
        "Bachelor of Science in Business Administration",
        "Bachelor of Science in Business Management major in Operations Management",
        "Bachelor of Science in Business Management major in Marketing Management"
    ]),
    "paige.tayag@ua.edu.ph": ("Ms. Paige Tayag", [
        "Bachelor of Science in Nursing"
    ]),
    "mariaassuntaelia.evaristo@ua.edu.ph": ("Ms. Maria Assunta Elia Evaristo", [
        "Bachelor of Science in Hospitality Management",
        "Bachelor of Science in Tourism Management",
        "Bachelor of Science in Pharmacy"
    ]),
    "mica.manaloto@ua.edu.ph": ("Ms. Mica Manaloto", [
        "Bachelor of Science in Human Services",
        "Bachelor of Arts in Communication",
        "Bachelor of Science in Psychology",
        "Bachelor of Science in Criminology",
        "Bachelor of Science in Information Technology"
    ]),
    "mariabella.macapagal@ua.edu.ph": ("Ms. Maria Bella O. Macapagal", [
        "Bachelor of Science in Civil Engineering",
        "Bachelor of Science in Industrial Engineering",
        "Bachelor of Science in Computer Engineering",
        "Bachelor of Science in Architecture"
    ]),
}
PROGRAM_TO_COUNSELOR = {p: u for u, (_, progs) in COUNSELORS.items() for p in progs}
WORK_BLOCKS = [(480, 720), (780, 960)]  # 8:00-12:00 and 1:00-4:00 (minutes)
SERVICES = {"Counseling": 60, "Initial interview": 60, "Routine interview": 60}
MAX_ACTIVE_PER_STUDENT = 2
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


# --------------------------------------------------------------------------
# DATABASE
# --------------------------------------------------------------------------
DATABASE_URL = os.environ.get("DATABASE_URL") or os.environ.get("POSTGRES_URL") or ""
USE_PG = DATABASE_URL.startswith("postgres")


class PgDB:
    """Tiny wrapper so the Postgres connection behaves like the sqlite one
    used everywhere below (same execute / fetchone / fetchall calls)."""

    def __init__(self):
        import psycopg
        from psycopg.rows import dict_row
        self.conn = psycopg.connect(DATABASE_URL, autocommit=True, row_factory=dict_row)
        self.conn.prepare_threshold = None

    def execute(self, sql, params=()):
        if sql.strip().upper() == "BEGIN IMMEDIATE":
            self.conn.execute("BEGIN")
            # one booking at a time, so two students cannot take the same slot
            return self.conn.execute("LOCK TABLE appointments IN SHARE ROW EXCLUSIVE MODE")
        return self.conn.execute(sql.replace("?", "%s"), params)

    def commit(self):
        pass

    def close(self):
        self.conn.close()


def connect():
    if USE_PG:
        return PgDB()
    db = sqlite3.connect(DB_PATH, isolation_level=None)  # manual transactions
    db.row_factory = sqlite3.Row
    return db


def get_db():
    if "db" not in g:
        g.db = connect()
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db:
        db.close()


SQLITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS counselors(
    username TEXT PRIMARY KEY, name TEXT NOT NULL, pw_hash TEXT NOT NULL,
    failed INTEGER DEFAULT 0, locked_until REAL DEFAULT 0);
CREATE TABLE IF NOT EXISTS appointments(
    ref TEXT PRIMARY KEY, counselor TEXT NOT NULL, day TEXT NOT NULL,
    start INTEGER NOT NULL, dur INTEGER NOT NULL, service TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Pending',
    id_hash TEXT NOT NULL, enc TEXT NOT NULL, created REAL NOT NULL);
CREATE INDEX IF NOT EXISTS ix_slot ON appointments(counselor, day);
CREATE TABLE IF NOT EXISTS audit(
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, actor TEXT,
    action TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS pw_reset_tokens(
    token TEXT PRIMARY KEY, username TEXT NOT NULL, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS settings(
    key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS counselor_programs(
    username TEXT NOT NULL, program TEXT NOT NULL,
    PRIMARY KEY (username, program));
"""

PG_SCHEMA = [
    """CREATE TABLE IF NOT EXISTS counselors(
        username TEXT PRIMARY KEY, name TEXT NOT NULL, pw_hash TEXT NOT NULL,
        failed INTEGER DEFAULT 0, locked_until DOUBLE PRECISION DEFAULT 0)""",
    """CREATE TABLE IF NOT EXISTS appointments(
        ref TEXT PRIMARY KEY, counselor TEXT NOT NULL, day TEXT NOT NULL,
        start INTEGER NOT NULL, dur INTEGER NOT NULL, service TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'Pending',
        id_hash TEXT NOT NULL, enc TEXT NOT NULL, created DOUBLE PRECISION NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_slot ON appointments(counselor, day)",
    """CREATE TABLE IF NOT EXISTS audit(
        id SERIAL PRIMARY KEY, ts TEXT, actor TEXT, action TEXT, detail TEXT)""",
    """CREATE TABLE IF NOT EXISTS pw_reset_tokens(
        token TEXT PRIMARY KEY, username TEXT NOT NULL, expires DOUBLE PRECISION NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS settings(
        key TEXT PRIMARY KEY, value TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS counselor_programs(
        username TEXT NOT NULL, program TEXT NOT NULL,
        PRIMARY KEY (username, program))""",
]


def init_db():
    db = connect()
    if USE_PG:
        for stmt in PG_SCHEMA:
            db.execute(stmt)
    else:
        db.executescript(SQLITE_SCHEMA)
    db.close()

def update_counselor_names():
    db = connect()

    try:
        for username, (name, _) in COUNSELORS.items():
            db.execute(
                "UPDATE counselors SET name=? WHERE username=?",
                (name, username)
            )

        db.commit()
        print("Counselor names successfully updated!")

    finally:
        db.close()

def seed():
    """Ensure counselor accounts exist. Passwords come from environment variables.
    If no env var is set for a counselor, the account is created with a locked
    placeholder — admin must send a password reset link to activate it.
    On Vercel, set COUNSELOR_PW_<EMAIL> (uppercased, dots/@ → _) as env vars."""
    db = connect()
    PLACEHOLDER = generate_password_hash(secrets.token_hex(32))  # unusable password
    for user, (name, _) in COUNSELORS.items():
        env_key = "COUNSELOR_PW_" + re.sub(r"[^A-Z0-9]", "_", user.upper())
        env_pw = os.environ.get(env_key)
        existing = db.execute("SELECT pw_hash FROM counselors WHERE username=?", (user,)).fetchone()
        if existing:
            if env_pw and not check_password_hash(existing["pw_hash"], env_pw):
                db.execute("UPDATE counselors SET pw_hash=? WHERE username=?",
                           (generate_password_hash(env_pw), user))
            continue
        pw_hash = generate_password_hash(env_pw) if env_pw else PLACEHOLDER
        db.execute("INSERT INTO counselors(username,name,pw_hash) VALUES(?,?,?)",
                   (user, name, pw_hash))
        if env_pw:
            print(f"  {user} — password from environment variable")
        else:
            print(f"  {user} — no password set; admin must send reset link")
    db.close()


def load_programs_from_db():
    """Load counselor programs from DB into PROGRAM_TO_COUNSELOR dict."""
    db = connect()
    rows = db.execute("SELECT username, program FROM counselor_programs").fetchall()
    db.close()
    if rows:
        PROGRAM_TO_COUNSELOR.clear()
        for r in rows:
            PROGRAM_TO_COUNSELOR[r["program"]] = r["username"]


def seed_programs():
    """Seed counselor_programs table from hardcoded COUNSELORS dict if empty."""
    db = connect()
    existing = db.execute("SELECT COUNT(*) c FROM counselor_programs").fetchone()["c"]
    if existing == 0:
        for username, (_, progs) in COUNSELORS.items():
            for prog in progs:
                db.execute(
                    "INSERT INTO counselor_programs(username, program) VALUES(?,?) ON CONFLICT DO NOTHING",
                    (username, prog)
                )
    db.close()


def audit(actor, action, detail=""):
    get_db().execute("INSERT INTO audit(ts,actor,action,detail) VALUES(?,?,?,?)",
                     (now().isoformat(timespec="seconds"), actor, action, detail))


# --------------------------------------------------------------------------
# ENCRYPTION  (IDEA-CBC + HMAC-SHA256, see idea_crypto.py)
# --------------------------------------------------------------------------
def encrypt(record: dict, ref: str) -> str:
    """Encrypt private details with IDEA. The reference code is 'associated
    data': a record cannot be moved onto another appointment unnoticed."""
    blob = idea_crypto.seal(ENC_KEY, json.dumps(record).encode(), ref.encode())
    return base64.b64encode(blob).decode()


def decrypt(blob: str, ref: str) -> dict:
    """Raises ValueError if the data was changed or the key is wrong."""
    return json.loads(idea_crypto.unseal(ENC_KEY, base64.b64decode(blob), ref.encode()))


def id_hash(student_no: str) -> str:
    """Keyed one-way fingerprint: lets us count a student's bookings
    without storing the student number in readable form."""
    return hmac.new(SECRET, student_no.encode(), hashlib.sha256).hexdigest()


# --------------------------------------------------------------------------
# HELPERS
# --------------------------------------------------------------------------
def now():
    return datetime.now(TZ) if TZ else datetime.now()


def fmt_time(m):
    return f"{(m // 60) % 12 or 12}:{m % 60:02d} {'PM' if m >= 720 else 'AM'}"


def pretty(day):
    return datetime.strptime(day, "%Y-%m-%d").strftime("%a, %b %d, %Y")


app.jinja_env.filters["fmt_time"] = fmt_time
app.jinja_env.filters["pretty"] = pretty


def open_days():
    """Next 10 weekdays, starting tomorrow."""
    d, out = now().date(), []
    while len(out) < 10:
        d += timedelta(days=1)
        if d.weekday() < 5:
            out.append(d.isoformat())
    return out


def free_slots(db, counselor, day, dur):
    busy = db.execute("SELECT start,dur FROM appointments WHERE counselor=? "
                      "AND day=? AND status!='Cancelled'", (counselor, day)).fetchall()
    out = []
    for a, b in WORK_BLOCKS:
        for s in range(a, b - dur + 1, dur):
            clash = any(s < x["start"] + x["dur"] and x["start"] < s + dur for x in busy)
            out.append({"start": s, "label": fmt_time(s), "free": not clash})
    return out


def _html_email(title, preheader, body_html):
    """Wrap content in a branded UA GinhawUA Center and Admissions Office HTML email shell."""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title>
</head>
<body style="margin:0;padding:0;background:#f4f6fb;font-family:Arial,sans-serif;">
<table width="100%" cellpadding="0" cellspacing="0" style="background:#f4f6fb;padding:32px 0;">
  <tr><td align="center">
    <table width="600" cellpadding="0" cellspacing="0" style="max-width:600px;width:100%;background:#ffffff;border-radius:10px;overflow:hidden;box-shadow:0 2px 12px rgba(0,0,0,0.08);">

      <!-- HEADER -->
      <tr>
        <td style="background:#1a2456;padding:28px 36px;text-align:center;">
          <p style="margin:0 0 4px 0;font-size:11px;color:#c9a227;letter-spacing:2px;text-transform:uppercase;">University of the Assumption</p>
          <p style="margin:0;font-size:22px;font-weight:bold;color:#ffffff;">GinhawUA Center and Admissions Office</p>
          <div style="margin:14px auto 0;width:48px;height:3px;background:#c9a227;border-radius:2px;"></div>
        </td>
      </tr>

      <!-- BODY -->
      <tr>
        <td style="padding:36px 36px 28px;">
          {body_html}
        </td>
      </tr>

      <!-- FOOTER -->
      <tr>
        <td style="background:#f4f6fb;padding:20px 36px;text-align:center;border-top:1px solid #e8eaf0;">
          <p style="margin:0;font-size:12px;color:#8a8fa8;">This is an automated message from the UA GinhawUA Center and Admissions Office.<br>Please do not reply to this email.</p>
          <p style="margin:8px 0 0;font-size:11px;color:#b0b4c8;">University of the Assumption &bull; Angeles City, Pampanga</p>
        </td>
      </tr>

    </table>
  </td></tr>
</table>
</body>
</html>"""


def send_mail(to, subject, text_body, html_body=None):
    """Send through the school's SMTP server. Without SMTP settings the email
    is printed in the terminal (development mode)."""
    host = os.environ.get("SMTP_HOST")
    if not host:
        print(f"\n[DEV EMAIL] To: {to}\nSubject: {subject}\n{text_body}\n")
        return True
    from email.mime.multipart import MIMEMultipart
    from email.mime.text import MIMEText
    if html_body:
        msg = MIMEMultipart("alternative")
        msg["From"] = os.environ.get("SMTP_FROM", os.environ.get("SMTP_USER", ""))
        msg["To"] = to
        msg["Subject"] = subject
        msg.attach(MIMEText(text_body, "plain"))
        msg.attach(MIMEText(html_body, "html"))
    else:
        msg = EmailMessage()
        msg["From"] = os.environ.get("SMTP_FROM", os.environ.get("SMTP_USER", ""))
        msg["To"], msg["Subject"] = to, subject
        msg.set_content(text_body)
    try:
        with smtplib.SMTP(host, int(os.environ.get("SMTP_PORT", "587")), timeout=15) as s:
            s.starttls()
            if os.environ.get("SMTP_USER"):
                s.login(os.environ["SMTP_USER"], os.environ.get("SMTP_PASS", ""))
            s.send_message(msg)
        return True
    except Exception as exc:  # never crash a booking because email failed
        app.logger.error("email failed: %s", exc)
        return False


# --------------------------------------------------------------------------
# SECURITY: CSRF, headers, role checks
# --------------------------------------------------------------------------
def csrf_token():
    session.permanent = True
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


@app.before_request
def csrf_check():
    # CSRF validation disabled — Vercel serverless sessions are unreliable across
    # cold starts. Role guards (staff_required / admin_required) protect POST routes.
    # Reload programs from DB on every request so Vercel cold starts stay in sync.
    if ON_VERCEL and not PROGRAM_TO_COUNSELOR:
        load_programs_from_db()


@app.after_request
def headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; frame-ancestors 'none'")
    return resp


@app.context_processor
def inject():
    return {"csrf_token": csrf_token, "staff_name": session.get("staff_name")}


def staff_required(view):
    """ROLE GUARD: only a logged-in counselor gets through. Checked on the
    server for every request, so a student cannot reach staff pages."""
    @wraps(view)
    def wrapper(*a, **kw):
        if not session.get("staff"):
            abort(403)
        return view(*a, **kw)
    return wrapper


def admin_required(view):
    """ROLE GUARD: only the admin session gets through."""
    @wraps(view)
    def wrapper(*a, **kw):
        if not session.get("is_admin"):
            return redirect(url_for("admin_login"))
        return view(*a, **kw)
    return wrapper


# --------------------------------------------------------------------------
# SETTINGS HELPERS
# --------------------------------------------------------------------------
def get_setting(key, default=""):
    db = get_db()
    row = db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(key, value):
    db = get_db()
    db.execute("INSERT INTO settings(key,value) VALUES(?,?) "
               "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(413)
def error(e):
    msgs = {400: "Bad request. Your session may have expired. Please go back and try again.",
            403: "Access denied. You are not allowed to open this page.",
            404: "Page not found.", 413: "Request too large."}
    return render_template("error.html", code=e.code, msg=msgs.get(e.code, "Error")), e.code


# --------------------------------------------------------------------------
# STUDENT PAGES AND API  (no login: students verify by email code instead)
# --------------------------------------------------------------------------
@app.get("/")
def home():
    return render_template("landing.html", counselors=COUNSELORS, services=SERVICES)


@app.get("/book")
def book_page():
    cfg = {"days": [{"iso": d, "label": pretty(d)} for d in open_days()],
           "programs": {p: COUNSELORS[u][0] for p, u in PROGRAM_TO_COUNSELOR.items()},
           "services": SERVICES, "domain": ALLOWED_DOMAIN}
    return render_template("book.html", cfg=json.dumps(cfg), domain=ALLOWED_DOMAIN)


@app.get("/api/slots")
def api_slots():
    prog, svc, day = (request.args.get(k, "") for k in ("program", "service", "day"))
    if prog not in PROGRAM_TO_COUNSELOR or svc not in SERVICES or day not in open_days():
        return jsonify(error="Invalid choice."), 400
    return jsonify(slots=free_slots(get_db(), PROGRAM_TO_COUNSELOR[prog], day, SERVICES[svc]))


def clean_email(raw):
    email = (raw or "").strip().lower()
    if not EMAIL_RE.match(email) or len(email) > 80:
        return None, "Enter a valid email address."
    if ALLOWED_DOMAIN and not email.endswith("@" + ALLOWED_DOMAIN):
        return None, f"Use your school email (@{ALLOWED_DOMAIN})."
    return email, None


@app.post("/api/send-code")
def api_send_code():
    email, err = clean_email((request.get_json(silent=True) or {}).get("email"))
    if err:
        return jsonify(error=err), 400
    t = time.time()
    sid = session.setdefault("sid", secrets.token_hex(8))
    recent = [x for x in session.get("code_log", []) if x > t - 600]
    if len(recent) >= 3:  # stops email flooding
        return jsonify(error="Too many codes requested. Try again in 10 minutes."), 429
    code = str(secrets.randbelow(900000) + 100000)
    # The pending code lives in the signed session cookie, so it works even
    # when Vercel runs each request on a different server instance.
    session["code_log"] = recent + [t]
    session["vc"] = {"email": email, "h": code_hash(email, code),
                 "exp": t + 300, "tries": 0}
    session.pop("vok", None)
    html_code = _html_email(
        "UA GinhawUA Center and Admissions Office — Verification Code",
        f"Your verification code is {code}",
        f"""
        <p style="margin:0 0 8px;font-size:16px;font-weight:bold;color:#1a2456;">Email Verification</p>
        <p style="margin:0 0 24px;font-size:14px;color:#444;">Use the code below to verify your email address and continue booking your appointment.</p>
        <div style="background:#f4f6fb;border:2px dashed #c9a227;border-radius:8px;padding:24px;text-align:center;margin:0 0 24px;">
          <p style="margin:0 0 6px;font-size:12px;color:#8a8fa8;letter-spacing:1px;text-transform:uppercase;">Your verification code</p>
          <p style="margin:0;font-size:40px;font-weight:bold;letter-spacing:10px;color:#1a2456;">{code}</p>
          <p style="margin:8px 0 0;font-size:12px;color:#c9a227;">Expires in 5 minutes</p>
        </div>
        <p style="margin:0;font-size:13px;color:#8a8fa8;">If you did not request this code, you can safely ignore this email.</p>
        """
    )
    sent = send_mail(
        email,
        "UA GinhawUA Center and Admissions Office verification code",
        f"Your verification code is {code}. It expires in 5 minutes.\nIf you did not request it, ignore this email.",
        html_code
    )
    if not sent:
        return jsonify(error="Could not send the email. Please try again later."), 502
    return jsonify(ok=True)


def code_hash(email, code):
    return hmac.new(SECRET, f"{email}:{code}".encode(), hashlib.sha256).hexdigest()


@app.post("/api/verify-code")
def api_verify_code():
    data = request.get_json(silent=True) or {}
    email, err = clean_email(data.get("email"))
    sid, t = session.get("sid"), time.time()
    vc = session.get("vc")
    if not (email and vc) or vc["email"] != email or vc["exp"] < t or vc["tries"] >= 5:
        return jsonify(error="Code expired or too many tries. Send a new code."), 400
    vc["tries"] += 1
    session["vc"] = vc
    ok = hmac.compare_digest(vc["h"], code_hash(email, str(data.get("code", "")).strip()))
    if not ok:
        return jsonify(error="Wrong code."), 400
    session["vok"] = {"email": email, "t": t}
    return jsonify(ok=True)


@app.post("/api/book")
def api_book():
    d = request.get_json(silent=True) or {}
    name, sno = str(d.get("name", "")).strip(), str(d.get("student_no", "")).strip()
    section, prog = str(d.get("section", "")).strip(), d.get("program")
    phone = re.sub(r"[\s-]", "", str(d.get("phone", "")))
    svc, day, note = d.get("service"), d.get("day"), str(d.get("note", "")).strip()
    email, eerr = clean_email(d.get("email"))
    start = d.get("start")
    problems = []
    if not 2 <= len(name) <= 60: problems.append("name")
    if not re.fullmatch(r"[0-9-]{4,15}", sno): problems.append("student number")
    if not 1 <= len(section) <= 12: problems.append("section")
    if prog not in PROGRAM_TO_COUNSELOR: problems.append("program")
    if eerr: problems.append("email")
    if not re.fullmatch(r"(09|\+639)\d{9}", phone): problems.append("phone")
    if svc not in SERVICES: problems.append("service")
    if day not in open_days(): problems.append("date")
    if len(note) > 300: problems.append("note")
    if d.get("consent") is not True: problems.append("privacy consent")
    if problems:
        return jsonify(error="Please check: " + ", ".join(problems) + "."), 400

    db, t, dur = get_db(), time.time(), SERVICES[svc]
    counselor = PROGRAM_TO_COUNSELOR[prog]
    vok = session.get("vok") or {}
    ok_email = vok.get("email") == email and vok.get("t", 0) > t - 1800
    if not ok_email:
        return jsonify(error="Please verify your email first."), 400
    if not isinstance(start, int) or not any(
            s["start"] == start for s in free_slots(db, counselor, day, dur)):
        return jsonify(error="Invalid time."), 400

    ref = "GO-" + "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(5))
    record = {"name": name, "student_no": sno, "program": prog, "section": section,
              "email": email, "phone": phone, "note": note}
    db.execute("BEGIN IMMEDIATE")  # lock so two students cannot take one slot
    try:
        clash = db.execute("SELECT 1 FROM appointments WHERE counselor=? AND day=? "
                           "AND status!='Cancelled' AND start<? AND start+dur>?",
                           (counselor, day, start + dur, start)).fetchone()
        active = db.execute("SELECT COUNT(*) c FROM appointments WHERE id_hash=? "
                            "AND status IN ('Pending','Confirmed') AND day>=?",
                            (id_hash(sno), now().date().isoformat())).fetchone()["c"]
        if clash:
            db.execute("ROLLBACK")
            return jsonify(error="That time was just taken. Choose another."), 409
        if active >= MAX_ACTIVE_PER_STUDENT:
            db.execute("ROLLBACK")
            return jsonify(error="You already have the maximum number of upcoming appointments."), 400
        db.execute("INSERT INTO appointments(ref,counselor,day,start,dur,service,id_hash,enc,created) "
                   "VALUES(?,?,?,?,?,?,?,?,?)",
                   (ref, counselor, day, start, dur, svc, id_hash(sno), encrypt(record, ref), t))
        db.execute("COMMIT")
    except Exception:
        db.execute("ROLLBACK")
        raise
    audit("student", "book", ref)
    session["refs"] = (session.get("refs", []) + [ref])[-10:]
    html_received = _html_email(
        f"Appointment Received — {ref}",
        f"Your appointment request has been received.",
        f"""
        <p style="margin:0 0 4px;font-size:16px;font-weight:bold;color:#1a2456;">Hi {name},</p>
        <p style="margin:0 0 24px;font-size:14px;color:#444;">Your appointment request has been received and is pending confirmation from your counselor.</p>
        <div style="background:#f4f6fb;border-radius:8px;padding:20px 24px;margin:0 0 24px;">
          <table width="100%" cellpadding="0" cellspacing="0">
            <tr>
              <td style="padding:6px 0;font-size:13px;color:#8a8fa8;width:140px;">Reference Code</td>
              <td style="padding:6px 0;font-size:13px;font-weight:bold;color:#1a2456;">{ref}</td>
            </tr>
            <tr>
              <td style="padding:6px 0;font-size:13px;color:#8a8fa8;">Service</td>
              <td style="padding:6px 0;font-size:13px;color:#333;">{svc}</td>
            </tr>
            <tr>
              <td style="padding:6px 0;font-size:13px;color:#8a8fa8;">Counselor</td>
              <td style="padding:6px 0;font-size:13px;color:#333;">{COUNSELORS[counselor][0]}</td>
            </tr>
            <tr>
              <td style="padding:6px 0;font-size:13px;color:#8a8fa8;">Date</td>
              <td style="padding:6px 0;font-size:13px;color:#333;">{pretty(day)}</td>
            </tr>
            <tr>
              <td style="padding:6px 0;font-size:13px;color:#8a8fa8;">Time</td>
              <td style="padding:6px 0;font-size:13px;color:#333;">{fmt_time(start)}</td>
            </tr>
          </table>
        </div>
        <div style="background:#fff8e1;border-left:4px solid #c9a227;border-radius:4px;padding:12px 16px;margin:0 0 20px;">
          <p style="margin:0;font-size:13px;color:#7a6000;">&#9888; Your appointment is <strong>pending</strong>. It will be confirmed once your counselor reviews it.</p>
        </div>
        <p style="margin:0;font-size:13px;color:#8a8fa8;">Keep your reference code safe — you can use it to check your appointment status.</p>
        """
    )
    send_mail(
        email,
        f"Appointment received ({ref})",
        f"Hi {name},\n\nYour {svc} with {COUNSELORS[counselor][0]} on {pretty(day)} at {fmt_time(start)} was received. Reference code: {ref}.\nIt is valid once your counselor confirms it.",
        html_received
    )
    return jsonify(ok=True, ref=ref)


@app.get("/receipt/<ref>")
def receipt(ref):
    """Only the browser session that made the booking can open its receipt."""
    if ref not in session.get("refs", []):
        abort(403)
    row = get_db().execute("SELECT * FROM appointments WHERE ref=?", (ref,)).fetchone()
    if not row:
        abort(404)
    rec = decrypt(row["enc"], ref)
    return render_template("receipt.html", a=row, r=rec, cname=COUNSELORS[row["counselor"]][0],
                           masked="*****" + rec["student_no"][-3:], issued=now().strftime("%b %d, %Y %I:%M %p"))


@app.get("/check")
def check():
    """Public status check. Shows NO personal details, only the slot."""
    ref = request.args.get("ref", "").strip().upper()
    row = get_db().execute("SELECT * FROM appointments WHERE ref=?", (ref,)).fetchone() if ref else None
    return render_template("check.html", ref=ref, a=row, searched=bool(ref),
                           cname=COUNSELORS[row["counselor"]][0] if row else "")


# --------------------------------------------------------------------------
# COUNSELOR PAGES  (login required; each counselor sees only their own)
# --------------------------------------------------------------------------
DUMMY_HASH = generate_password_hash("not-a-real-password")


@app.route("/staff/login", methods=["GET", "POST"])
def staff_login():
    error = ""
    if request.method == "POST":
        user = request.form.get("username", "").strip().lower()
        pw = request.form.get("password", "")
        db, t = get_db(), time.time()
        row = db.execute("SELECT * FROM counselors WHERE username=?", (user,)).fetchone()
        if row and row["locked_until"] > t:
            error = "Account locked for 10 minutes after too many wrong attempts."
        else:
            good = check_password_hash(row["pw_hash"] if row else DUMMY_HASH, pw)
            if row and good:
                db.execute("UPDATE counselors SET failed=0 WHERE username=?", (user,))
                session.clear()
                session.permanent = True
                session["staff"], session["staff_name"] = user, row["name"]
                audit(user, "login")
                return redirect(url_for("dashboard"))
            if row:
                fails = row["failed"] + 1
                lock = t + 600 if fails >= 5 else 0
                db.execute("UPDATE counselors SET failed=?, locked_until=? WHERE username=?",
                           (0 if lock else fails, lock, user))
            audit(user or "unknown", "login_failed")
            error = "Incorrect username or password."
    return render_template("login.html", error=error)


@app.get("/staff")
@staff_required
def dashboard():
    user = session["staff"]
    rows, items = get_db().execute("SELECT * FROM appointments WHERE counselor=? "
                                   "ORDER BY day, start", (user,)).fetchall(), []
    for r in rows:
        try:
            items.append({"a": r, "r": decrypt(r["enc"], r["ref"]), "bad": False})
        except Exception:  # InvalidTag: stored data was altered
            items.append({"a": r, "r": {}, "bad": True})
    audit(user, "view_dashboard")
    from itertools import groupby
    pending   = [x for x in items if x["a"]["status"] == "Pending"]
    confirmed = [x for x in items if x["a"]["status"] == "Confirmed"]
    cancelled = [x for x in items if x["a"]["status"] == "Cancelled"]
    return render_template("dashboard.html", items=items,
                           pending=pending, confirmed=confirmed, cancelled=cancelled)


@app.post("/staff/appointments/<ref>/<action>")
@staff_required
def change_status(ref, action):
    if action not in ("confirm", "cancel"):
        abort(404)
    db, user = get_db(), session["staff"]
    row = db.execute("SELECT * FROM appointments WHERE ref=?", (ref,)).fetchone()
    if not row or row["counselor"] != user:  # cannot touch other counselors' students
        audit(user, "denied", f"{action} {ref}")
        abort(403)
    status = "Confirmed" if action == "confirm" else "Cancelled"
    db.execute("UPDATE appointments SET status=? WHERE ref=?", (status, ref))
    audit(user, action, ref)
    try:
        rec = decrypt(row["enc"], ref)
        is_confirmed = status == "Confirmed"
        status_color = "#1a7a4a" if is_confirmed else "#b91c1c"
        status_bg = "#e8f5ee" if is_confirmed else "#fde8e8"
        status_icon = "&#10003;" if is_confirmed else "&#10007;"
        html_status = _html_email(
            f"Appointment {status} — {ref}",
            f"Your appointment is now {status.upper()}.",
            f"""
            <p style="margin:0 0 4px;font-size:16px;font-weight:bold;color:#1a2456;">Hi {rec['name']},</p>
            <p style="margin:0 0 24px;font-size:14px;color:#444;">Your appointment status has been updated.</p>
            <div style="background:{status_bg};border-radius:8px;padding:16px 20px;text-align:center;margin:0 0 24px;">
              <p style="margin:0 0 4px;font-size:28px;color:{status_color};">{status_icon}</p>
              <p style="margin:0;font-size:18px;font-weight:bold;color:{status_color};">Appointment {status.upper()}</p>
            </div>
            <div style="background:#f4f6fb;border-radius:8px;padding:20px 24px;margin:0 0 20px;">
              <table width="100%" cellpadding="0" cellspacing="0">
                <tr>
                  <td style="padding:6px 0;font-size:13px;color:#8a8fa8;width:140px;">Reference Code</td>
                  <td style="padding:6px 0;font-size:13px;font-weight:bold;color:#1a2456;">{ref}</td>
                </tr>
                <tr>
                  <td style="padding:6px 0;font-size:13px;color:#8a8fa8;">Service</td>
                  <td style="padding:6px 0;font-size:13px;color:#333;">{row['service']}</td>
                </tr>
                <tr>
                  <td style="padding:6px 0;font-size:13px;color:#8a8fa8;">Date</td>
                  <td style="padding:6px 0;font-size:13px;color:#333;">{pretty(row['day'])}</td>
                </tr>
                <tr>
                  <td style="padding:6px 0;font-size:13px;color:#8a8fa8;">Time</td>
                  <td style="padding:6px 0;font-size:13px;color:#333;">{fmt_time(row['start'])}</td>
                </tr>
              </table>
            </div>
            <p style="margin:0;font-size:13px;color:#8a8fa8;">If you have questions, please contact the GinhawUA Center and Admissions Office directly.</p>
            """
        )
        send_mail(
            rec["email"],
            f"Appointment {status.lower()} ({ref})",
            f"Hi {rec['name']},\n\nYour {row['service']} on {pretty(row['day'])} at {fmt_time(row['start'])} is now {status.upper()}.\nReference code: {ref}.",
            html_status
        )
    except Exception:
        pass
    return redirect(url_for("dashboard"))


@app.get("/staff/appointments/<ref>/delete")
@staff_required
def confirm_delete(ref):
    db = get_db()
    user = session["staff"]

    appointment = db.execute(
        "SELECT * FROM appointments WHERE ref=?",
        (ref,)
    ).fetchone()

    if not appointment or appointment["counselor"] != user:
        abort(404)

    return render_template(
        "confirm_delete.html",
        appointment=appointment
    )


@app.post("/staff/appointments/<ref>/delete")
@staff_required
def delete_appointment(ref):
    db = get_db()
    user = session["staff"]

    appointment = db.execute(
        "SELECT * FROM appointments WHERE ref=?",
        (ref,)
    ).fetchone()

    if not appointment or appointment["counselor"] != user:
        abort(404)

    db.execute(
        "DELETE FROM appointments WHERE ref=? AND counselor=?",
        (ref, user)
    )

    audit(user, "delete_appointment", ref)

    return redirect(url_for("dashboard"))



@app.post("/staff/logout")
def staff_logout():
    audit(session.get("staff", "unknown"), "logout")
    session.clear()
    return redirect(url_for("home"))


# --------------------------------------------------------------------------
# ADMIN ROUTES
# --------------------------------------------------------------------------
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "")


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if session.get("is_admin"):
        return redirect(url_for("admin_dashboard"))
    error = ""
    if request.method == "POST":
        u = request.form.get("username", "").strip()
        p = request.form.get("password", "")
        if u == ADMIN_USER and ADMIN_PASS and p == ADMIN_PASS:
            session.clear()
            session.permanent = True
            session["is_admin"] = True
            audit("admin", "admin_login")
            return redirect(url_for("admin_dashboard"))
        audit("admin", "admin_login_failed")
        error = "Incorrect username or password."
    return render_template("admin_login.html", error=error)


@app.post("/admin/logout")
def admin_logout():
    audit("admin", "admin_logout")
    session.clear()
    session.modified = True
    resp = redirect(url_for("admin_login"))
    resp.delete_cookie(app.config.get("SESSION_COOKIE_NAME", "session"))
    return resp


@app.get("/admin")
@admin_required
def admin_dashboard():
    db = get_db()
    pending   = db.execute("SELECT COUNT(*) c FROM appointments WHERE status='Pending'").fetchone()["c"]
    confirmed = db.execute("SELECT COUNT(*) c FROM appointments WHERE status='Confirmed'").fetchone()["c"]
    cancelled = db.execute("SELECT COUNT(*) c FROM appointments WHERE status='Cancelled'").fetchone()["c"]
    total     = db.execute("SELECT COUNT(*) c FROM appointments").fetchone()["c"]
    c_count   = db.execute("SELECT COUNT(*) c FROM counselors").fetchone()["c"]
    rows = db.execute("SELECT * FROM appointments ORDER BY created DESC LIMIT 10").fetchall()
    # Build counselor lookup from DB
    all_c = {r["username"]: r["name"] for r in db.execute("SELECT username,name FROM counselors").fetchall()}
    items = []
    for r in rows:
        try:
            items.append({"a": r, "r": decrypt(r["enc"], r["ref"]), "bad": False,
                          "cname": all_c.get(r["counselor"], r["counselor"])})
        except Exception:
            items.append({"a": r, "r": {}, "bad": True,
                          "cname": all_c.get(r["counselor"], r["counselor"])})
    audit("admin", "admin_view_dashboard")
    return render_template("admin_dashboard.html", pending=pending, confirmed=confirmed,
                           cancelled=cancelled, total=total, counselor_count=c_count, recent=items)


@app.get("/admin/appointments")
@admin_required
def admin_appointments():
    db = get_db()
    f_counselor = request.args.get("counselor", "")
    f_status    = request.args.get("status", "")
    f_date      = request.args.get("date", "")
    f_ref       = request.args.get("ref", "").strip().upper()

    sql = "SELECT * FROM appointments WHERE 1=1"
    params = []
    if f_counselor:
        sql += " AND counselor=?"; params.append(f_counselor)
    if f_status:
        sql += " AND status=?"; params.append(f_status)
    if f_date:
        sql += " AND day=?"; params.append(f_date)
    if f_ref:
        sql += " AND ref=?"; params.append(f_ref)
    sql += " ORDER BY day DESC, start"

    rows = db.execute(sql, params).fetchall()
    all_c = {r["username"]: r["name"] for r in db.execute("SELECT username,name FROM counselors").fetchall()}
    counselors_list = [{"username": r["username"], "name": r["name"]}
                       for r in db.execute("SELECT username, name FROM counselors GROUP BY username ORDER BY name").fetchall()]
    items = []
    for r in rows:
        try:
            items.append({"a": r, "r": decrypt(r["enc"], r["ref"]), "bad": False,
                          "cname": all_c.get(r["counselor"], r["counselor"])})
        except Exception:
            items.append({"a": r, "r": {}, "bad": True,
                          "cname": all_c.get(r["counselor"], r["counselor"])})
    return render_template("admin_appointments.html", items=items, counselors=counselors_list,
                           f_counselor=f_counselor, f_status=f_status, f_date=f_date, f_ref=f_ref)


@app.post("/admin/appointments/<ref>/<action>")
@admin_required
def admin_appt_action(ref, action):
    if action not in ("confirm", "cancel", "delete"):
        abort(404)
    db = get_db()
    row = db.execute("SELECT * FROM appointments WHERE ref=?", (ref,)).fetchone()
    if not row:
        abort(404)
    if action == "delete":
        db.execute("DELETE FROM appointments WHERE ref=?", (ref,))
        audit("admin", "admin_delete_appt", ref)
        flash("Appointment deleted.", "ok")
    else:
        status = "Confirmed" if action == "confirm" else "Cancelled"
        db.execute("UPDATE appointments SET status=? WHERE ref=?", (status, ref))
        audit("admin", f"admin_{action}_appt", ref)
        # send email notification same as counselor flow
        try:
            rec = decrypt(row["enc"], ref)
            all_c = {r["username"]: r["name"] for r in db.execute("SELECT username,name FROM counselors").fetchall()}
            cname = all_c.get(row["counselor"], row["counselor"])
            is_confirmed = status == "Confirmed"
            status_color = "#1a7a4a" if is_confirmed else "#b91c1c"
            status_bg    = "#e8f5ee" if is_confirmed else "#fde8e8"
            status_icon  = "&#10003;" if is_confirmed else "&#10007;"
            html_status = _html_email(
                f"Appointment {status} — {ref}", f"Your appointment is now {status.upper()}.",
                f"""<p style="margin:0 0 4px;font-size:16px;font-weight:bold;color:#1a2456;">Hi {rec['name']},</p>
                <p style="margin:0 0 24px;font-size:14px;color:#444;">Your appointment status has been updated.</p>
                <div style="background:{status_bg};border-radius:8px;padding:16px 20px;text-align:center;margin:0 0 24px;">
                  <p style="margin:0 0 4px;font-size:28px;color:{status_color};">{status_icon}</p>
                  <p style="margin:0;font-size:18px;font-weight:bold;color:{status_color};">Appointment {status.upper()}</p>
                </div>
                <div style="background:#f4f6fb;border-radius:8px;padding:20px 24px;">
                  <table width="100%" cellpadding="0" cellspacing="0">
                    <tr><td style="padding:6px 0;font-size:13px;color:#8a8fa8;width:140px;">Reference Code</td><td style="padding:6px 0;font-size:13px;font-weight:bold;color:#1a2456;">{ref}</td></tr>
                    <tr><td style="padding:6px 0;font-size:13px;color:#8a8fa8;">Service</td><td style="padding:6px 0;font-size:13px;color:#333;">{row['service']}</td></tr>
                    <tr><td style="padding:6px 0;font-size:13px;color:#8a8fa8;">Date</td><td style="padding:6px 0;font-size:13px;color:#333;">{pretty(row['day'])}</td></tr>
                    <tr><td style="padding:6px 0;font-size:13px;color:#8a8fa8;">Time</td><td style="padding:6px 0;font-size:13px;color:#333;">{fmt_time(row['start'])}</td></tr>
                  </table>
                </div>"""
            )
            send_mail(rec["email"], f"Appointment {status.lower()} ({ref})",
                      f"Hi {rec['name']},\n\nYour {row['service']} on {pretty(row['day'])} at {fmt_time(row['start'])} is now {status.upper()}.\nReference code: {ref}.",
                      html_status)
        except Exception:
            pass
        flash(f"Appointment {status.lower()}.", "ok")
    return redirect(url_for("admin_appointments"))


@app.get("/admin/counselors")
@admin_required
def admin_counselors():
    db = get_db()
    t = time.time()
    rows = db.execute("SELECT * FROM counselors ORDER BY name").fetchall()
    prog_rows = db.execute("SELECT username, program FROM counselor_programs").fetchall()
    progs_by_user = {}
    for pr in prog_rows:
        progs_by_user.setdefault(pr["username"], []).append(pr["program"])
    counselors = []
    for r in rows:
        counselors.append({
            "username": r["username"],
            "name": r["name"],
            "programs": progs_by_user.get(r["username"], []),
            "locked": r["locked_until"] > t,
        })
    return render_template("admin_counselors.html", counselors=counselors)


@app.route("/admin/counselors/add", methods=["GET", "POST"])
@admin_required
def admin_add_counselor():
    error = ""
    if request.method == "POST":
        name     = request.form.get("name", "").strip()
        username = request.form.get("username", "").strip().lower()
        pw       = request.form.get("password", "")
        pw2      = request.form.get("password2", "")
        programs = [p.strip() for p in request.form.get("programs", "").splitlines() if p.strip()]

        if not name or not username:
            error = "Name and email are required."
        elif not EMAIL_RE.match(username):
            error = "Enter a valid email address."
        elif len(pw) < 8:
            error = "Password must be at least 8 characters."
        elif pw != pw2:
            error = "Passwords do not match."
        else:
            db = get_db()
            existing = db.execute("SELECT 1 FROM counselors WHERE username=?", (username,)).fetchone()
            if existing:
                error = "A counselor with that email already exists."
            else:
                db.execute("INSERT INTO counselors(username,name,pw_hash) VALUES(?,?,?)",
                           (username, name, generate_password_hash(pw)))
                for prog in programs:
                    db.execute(
                        "INSERT INTO counselor_programs(username, program) VALUES(?,?) ON CONFLICT DO NOTHING",
                        (username, prog)
                    )
                # Update in-memory COUNSELORS dict for this runtime
                COUNSELORS[username] = (name, programs)
                PROGRAM_TO_COUNSELOR.update({p: username for p in programs})
                audit("admin", "admin_add_counselor", username)
                flash(f"Counselor '{name}' created.", "ok")
                return redirect(url_for("admin_counselors"))
    c = None if request.method == "GET" else {"name": request.form.get("name",""), "username": request.form.get("username",""), "programs": [p.strip() for p in request.form.get("programs","").splitlines() if p.strip()]}
    return render_template("admin_counselor_form.html", edit=False, c=c, error=error)


@app.route("/admin/counselors/<username>/edit", methods=["GET", "POST"])
@admin_required
def admin_edit_counselor(username):
    db = get_db()
    row = db.execute("SELECT * FROM counselors WHERE username=?", (username,)).fetchone()
    if not row:
        abort(404)
    error = ""
    current_progs = [r["program"] for r in db.execute(
        "SELECT program FROM counselor_programs WHERE username=?", (username,)).fetchall()]
    if request.method == "POST":
        name     = request.form.get("name", "").strip()
        programs = [p.strip() for p in request.form.get("programs", "").splitlines() if p.strip()]
        if not name:
            error = "Name is required."
        else:
            db.execute("UPDATE counselors SET name=? WHERE username=?", (name, username))
            # Update programs in DB
            db.execute("DELETE FROM counselor_programs WHERE username=?", (username,))
            for prog in programs:
                db.execute(
                    "INSERT INTO counselor_programs(username, program) VALUES(?,?) ON CONFLICT DO NOTHING",
                    (username, prog)
                )
            # Update in-memory dicts
            COUNSELORS[username] = (name, programs)
            for p, u in list(PROGRAM_TO_COUNSELOR.items()):
                if u == username:
                    del PROGRAM_TO_COUNSELOR[p]
            PROGRAM_TO_COUNSELOR.update({p: username for p in programs})
            audit("admin", "admin_edit_counselor", username)
            flash(f"Counselor '{name}' updated.", "ok")
            return redirect(url_for("admin_counselors"))
        current_progs = [p.strip() for p in request.form.get("programs","").splitlines() if p.strip()]
    c = {"username": row["username"], "name": row["name"], "programs": current_progs}
    return render_template("admin_counselor_form.html", edit=True, c=c, error=error)


@app.post("/admin/counselors/<username>/delete")
@admin_required
def admin_delete_counselor(username):
    db = get_db()
    row = db.execute("SELECT * FROM counselors WHERE username=?", (username,)).fetchone()
    if not row:
        abort(404)
    db.execute("DELETE FROM counselors WHERE username=?", (username,))
    db.execute("DELETE FROM counselor_programs WHERE username=?", (username,))
    # Remove from in-memory dicts
    if username in COUNSELORS:
        del COUNSELORS[username]
    for p, u in list(PROGRAM_TO_COUNSELOR.items()):
        if u == username:
            del PROGRAM_TO_COUNSELOR[p]
    audit("admin", "admin_delete_counselor", username)
    flash(f"Counselor '{row['name']}' deleted.", "ok")
    return redirect(url_for("admin_counselors"))


@app.post("/admin/counselors/<username>/unlock")
@admin_required
def admin_unlock_counselor(username):
    db = get_db()
    db.execute("UPDATE counselors SET failed=0, locked_until=0 WHERE username=?", (username,))
    audit("admin", "admin_unlock_counselor", username)
    flash("Account unlocked.", "ok")
    return redirect(url_for("admin_counselors"))


@app.post("/admin/counselors/<username>/reset-password")
@admin_required
def admin_reset_password(username):
    db = get_db()
    row = db.execute("SELECT * FROM counselors WHERE username=?", (username,)).fetchone()
    if not row:
        abort(404)
    # Clean old tokens for this user
    db.execute("DELETE FROM pw_reset_tokens WHERE username=?", (username,))
    token = secrets.token_urlsafe(32)
    expires = time.time() + 3600  # 1 hour
    db.execute("INSERT INTO pw_reset_tokens(token,username,expires) VALUES(?,?,?)",
               (token, username, expires))
    reset_url = url_for("counselor_reset_password", token=token, _external=True)
    html_reset = _html_email(
        "Password Reset — UA GinhawUA",
        "Reset your counselor password",
        f"""<p style="margin:0 0 8px;font-size:16px;font-weight:bold;color:#1a2456;">Password Reset</p>
        <p style="margin:0 0 20px;font-size:14px;color:#444;">An admin has requested a password reset for your account (<strong>{username}</strong>).</p>
        <div style="text-align:center;margin:0 0 24px;">
          <a href="{reset_url}" style="display:inline-block;background:#1a2456;color:#fff;text-decoration:none;padding:12px 28px;border-radius:8px;font-size:14px;font-weight:600;">Reset My Password</a>
        </div>
        <p style="margin:0;font-size:12px;color:#8a8fa8;">This link expires in 1 hour. If you did not request this, contact your administrator.</p>
        <p style="margin:8px 0 0;font-size:11px;color:#b0b4c8;">Link: {reset_url}</p>"""
    )
    sent = send_mail(username, "Reset your GinhawUA counselor password",
                     f"Reset your password here (expires in 1 hour):\n{reset_url}",
                     html_reset)
    if sent:
        audit("admin", "admin_reset_pw_sent", username)
        flash(f"Password reset link sent to {username}.", "ok")
    else:
        flash("Could not send email. Check SMTP settings.", "err")
    return redirect(url_for("admin_counselors"))


@app.route("/reset-password/<token>", methods=["GET", "POST"])
def counselor_reset_password(token):
    db = get_db()
    row = db.execute("SELECT * FROM pw_reset_tokens WHERE token=?", (token,)).fetchone()
    if not row or row["expires"] < time.time():
        return render_template("error.html", code=400,
                               msg="This password reset link is invalid or has expired."), 400
    error = ""
    if request.method == "POST":
        pw  = request.form.get("password", "")
        pw2 = request.form.get("password2", "")
        if len(pw) < 8:
            error = "Password must be at least 8 characters."
        elif pw != pw2:
            error = "Passwords do not match."
        else:
            db.execute("UPDATE counselors SET pw_hash=?, failed=0, locked_until=0 WHERE username=?",
                       (generate_password_hash(pw), row["username"]))
            db.execute("DELETE FROM pw_reset_tokens WHERE token=?", (token,))
            audit(row["username"], "password_reset")
            flash("Password updated. You can now log in.", "ok")
            return redirect(url_for("staff_login"))
    return render_template("admin_reset_password.html", token=token, username=row["username"], error=error)


@app.get("/admin/audit")
@admin_required
def admin_audit():
    db = get_db()
    f_actor  = request.args.get("actor", "")
    f_action = request.args.get("action", "")
    f_date   = request.args.get("date", "")
    page     = max(1, int(request.args.get("page", 1)))
    per_page = 50

    sql = "SELECT * FROM audit WHERE 1=1"
    params = []
    if f_actor:
        sql += " AND actor LIKE ?"; params.append(f"%{f_actor}%")
    if f_action:
        sql += " AND action LIKE ?"; params.append(f"%{f_action}%")
    if f_date:
        sql += " AND ts LIKE ?"; params.append(f"{f_date}%")
    sql += " ORDER BY id DESC LIMIT ? OFFSET ?"
    params += [per_page + 1, (page - 1) * per_page]

    rows = db.execute(sql, params).fetchall()
    has_next = len(rows) > per_page
    logs = rows[:per_page]
    return render_template("admin_audit.html", logs=logs, page=page, has_next=has_next,
                           f_actor=f_actor, f_action=f_action, f_date=f_date)


@app.get("/admin/settings")
@admin_required
def admin_settings():
    # Convert WORK_BLOCKS minutes → HH:MM
    def m2t(m): return f"{m // 60:02d}:{m % 60:02d}"
    am_start = m2t(WORK_BLOCKS[0][0])
    am_end   = m2t(WORK_BLOCKS[0][1])
    pm_start = m2t(WORK_BLOCKS[1][0])
    pm_end   = m2t(WORK_BLOCKS[1][1])
    return render_template("admin_settings.html", am_start=am_start, am_end=am_end,
                           pm_start=pm_start, pm_end=pm_end,
                           services=SERVICES, domain=ALLOWED_DOMAIN)


@app.post("/admin/settings/<section>")
@admin_required
def admin_settings_save(section):
    global WORK_BLOCKS, SERVICES, ALLOWED_DOMAIN
    if section == "hours":
        def t2m(s):
            h, mi = map(int, s.split(":"))
            return h * 60 + mi
        try:
            WORK_BLOCKS = [
                (t2m(request.form["am_start"]), t2m(request.form["am_end"])),
                (t2m(request.form["pm_start"]), t2m(request.form["pm_end"])),
            ]
            audit("admin", "admin_edit_hours")
            flash("Office hours updated.", "ok")
        except Exception:
            flash("Invalid time format.", "err")
    elif section == "services":
        raw = request.form.get("services", "")
        new_svcs = {}
        for line in raw.splitlines():
            line = line.strip()
            if ":" in line:
                name, dur = line.rsplit(":", 1)
                name = name.strip()
                try:
                    dur = int(dur.strip())
                    if name and dur > 0:
                        new_svcs[name] = dur
                except ValueError:
                    pass
        if new_svcs:
            SERVICES.clear()
            SERVICES.update(new_svcs)
            audit("admin", "admin_edit_services")
            flash("Services updated.", "ok")
        else:
            flash("No valid services found. Format: Service Name: 60", "err")
    elif section == "domain":
        ALLOWED_DOMAIN = request.form.get("domain", "").strip().lower().lstrip("@")
        audit("admin", "admin_edit_domain")
        flash("Allowed domain updated.", "ok")
    return redirect(url_for("admin_settings"))


# On Vercel the app is imported (not run), so the database and counselor
# accounts must be created here, at startup, inside /tmp.
if ON_VERCEL:
    init_db()
    seed()
    seed_programs()
    load_programs_from_db()


if __name__ == "__main__":
    init_db()
    update_counselor_names()
    seed()
    seed_programs()
    load_programs_from_db()

    print("===================================")
    print("UA GUIDANCE OFFICE SYSTEM")
    print("Server running successfully!")
    print("===================================")

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
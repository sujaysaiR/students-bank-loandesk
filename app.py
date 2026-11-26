"""
Loan Approval API — deliberately vulnerable teaching target, with a live
demonstration UI and three selectable modes.

PURPOSE
    Self-contained practice target for an authorised academic penetration-testing
    lab (UOWD Master of Applied Cybersecurity, Assessment Task 3). Built to be
    attacked by its own authors, in an isolated local lab, to study one flaw and
    then fix it two ways. Not production software; never deploy or expose it.

THE FLAW UNDER STUDY
    Broken workflow / state-machine authorisation. A loan should move through
    four steps in order:
        APPLIED -> RISK_CHECKED -> APPROVED -> FUNDED
    In vulnerable mode the step endpoints check only that the caller is
    authenticated, not that the loan is in the correct prior state. So /release
    can be called before /approve, jumping APPLIED -> FUNDED with no approval.

THREE MODES (STATE["mode"])
    vulnerable : no order check (the flaw).
    basic      : the server looks up the loan's saved status in the database and
                 refuses a step that is out of order (returns 403). This is the
                 textbook fix.
    ticket     : on top of the database check, each successful step hands back a
                 ticket naming the only next step allowed for that loan. The next
                 request must present that ticket. The ticket is encrypted with
                 AES-256-GCM using a server-side key, so its contents are hidden
                 and any forged or altered ticket fails to decrypt. This is the
                 "encrypted next-step ticket" design.

SAFETY / RULES OF ENGAGEMENT
    - Binds to 127.0.0.1 only. Not reachable off this machine.
    - Fake seed users and amounts. No real personal data, no real money.
    - "Releasing funds" only flips a status column in a local SQLite file.
    - Restarting the app, deleting loan_lab.db, or the reset control resets it.
"""

import base64
import hashlib
import json
import os
import sqlite3
import time
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, g, jsonify, request
from itsdangerous import BadSignature, URLSafeTimedSerializer

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

BASE_DIR = Path(__file__).parent
DB_PATH = BASE_DIR / "loan_lab.db"

# Lab-only keys. Fine to hardcode here because nothing real depends on them; in
# a real system these would be secrets loaded from the environment.
SECRET_KEY = "lab-only-not-a-real-secret"       # signs the login token
TOKEN_SALT = "loan-lab-auth"
# 32-byte (256-bit) key for the AES-256-GCM next-step ticket, derived from a
# lab-only secret. In a real system this would be a random key from a vault.
TICKET_KEY = hashlib.sha256(b"lab-only-ticket-encryption-secret").digest()

serializer = URLSafeTimedSerializer(SECRET_KEY, salt=TOKEN_SALT)
_aesgcm = AESGCM(TICKET_KEY)

app = Flask(__name__)

WORKFLOW = ["APPLIED", "RISK_CHECKED", "APPROVED", "FUNDED"]

# The prior status each step requires (used by the database check).
EXPECTED_PRIOR = {
    "risk-check": "APPLIED",
    "approve": "RISK_CHECKED",
    "release": "APPROVED",
}

# Given a loan's current status, the one step allowed next (used by the ticket).
NEXT_STEP = {
    "APPLIED": "risk-check",
    "RISK_CHECKED": "approve",
    "APPROVED": "release",
}

TICKET_MAX_AGE = 300  # seconds a ticket stays valid

# Runtime switch, flipped by the UI. Starts vulnerable so the attack is shown
# first, then a fix is turned on.
STATE = {"mode": "vulnerable"}   # "vulnerable" | "basic" | "ticket"

# Login rate limiting. The vulnerable build applies no limit; the fixed builds
# block after too many recent failures.
RATE_LIMIT = 5
RATE_WINDOW = 60  # seconds
FAILED_LOGINS = {}


def rate_limited(username):
    if STATE["mode"] == "vulnerable" or not username:
        return False
    now = time.time()
    recent = [t for t in FAILED_LOGINS.get(username, []) if now - t < RATE_WINDOW]
    FAILED_LOGINS[username] = recent
    return len(recent) >= RATE_LIMIT


def record_failure(username):
    # Only the fixed builds track attempts; the vulnerable build has no limiter,
    # so it also keeps the counter clean for the next demo run.
    if username and STATE["mode"] != "vulnerable":
        FAILED_LOGINS.setdefault(username, []).append(time.time())


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception):  # noqa: ARG001
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            username      TEXT PRIMARY KEY,
            password      TEXT NOT NULL,
            role          TEXT NOT NULL,
            age           INTEGER,
            income        INTEGER,
            credit_score  INTEGER,
            existing_debt INTEGER
        );
        CREATE TABLE IF NOT EXISTS loans (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            applicant   TEXT NOT NULL,
            amount      INTEGER NOT NULL,
            status      TEXT NOT NULL,
            risk_score  INTEGER,
            created_at  TEXT,
            income      INTEGER,
            age         INTEGER,
            has_assets  INTEGER,
            asset_value INTEGER
        );
        """
    )
    # add columns that an older lab database may be missing
    for table, col, decl in [
        ("loans", "risk_score", "INTEGER"), ("loans", "created_at", "TEXT"),
        ("loans", "income", "INTEGER"), ("loans", "age", "INTEGER"),
        ("loans", "has_assets", "INTEGER"), ("loans", "asset_value", "INTEGER"),
        ("users", "age", "INTEGER"), ("users", "income", "INTEGER"),
        ("users", "credit_score", "INTEGER"), ("users", "existing_debt", "INTEGER"),
    ]:
        try:
            db.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")
        except sqlite3.OperationalError:
            pass  # column already present

    # seed or refresh the fake accounts and their profiles (all made up)
    profiles = [
        # username, password, role, age, income, credit_score, existing_debt
        ("alice", "alice-lab-pw", "applicant", 29, None, 720, 15000),
        ("bob", "bob-lab-pw", "applicant", 44, None, 650, 30000),
        ("sujay", "sujay-lab-pw", "applicant", 24, None, 700, 5000),
        ("shambu", "shambu-lab-pw", "applicant", 26, None, 680, 8000),
        ("manager", "manager-lab-pw", "manager", None, None, None, None),
    ]
    for u in profiles:
        db.execute(
            """INSERT INTO users (username, password, role, age, income, credit_score, existing_debt)
               VALUES (?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(username) DO UPDATE SET
                 age=excluded.age, income=excluded.income,
                 credit_score=excluded.credit_score, existing_debt=excluded.existing_debt""",
            u,
        )
    # One pre-existing application from another applicant (bob), so the IDOR
    # demo always has a target that is not the logged-in user. It is id 1.
    if db.execute("SELECT COUNT(*) FROM loans").fetchone()[0] == 0:
        db.execute(
            "INSERT INTO loans (applicant, amount, status, created_at, income, age, has_assets, asset_value) "
            "VALUES ('bob', 12000, 'APPLIED', ?, 60000, 44, 0, 0)",
            (datetime.now().strftime("%Y-%m-%d"),),
        )
    db.commit()
    db.close()


# ---------------------------------------------------------------------------
# Authentication (works correctly; not the vulnerability)
# ---------------------------------------------------------------------------

def current_user():
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return None
    try:
        return serializer.loads(header[len("Bearer "):], max_age=3600)
    except BadSignature:
        return None


def require_auth():
    user = current_user()
    if user is None:
        return None, (jsonify(error="missing or invalid token"), 401)
    return user, None


def get_loan(loan_id):
    return get_db().execute("SELECT * FROM loans WHERE id = ?", (loan_id,)).fetchone()


def get_user(username):
    return get_db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()


def compute_risk(amount, age, income, has_assets, asset_value):
    """A transparent risk score from 0 to 99, where higher is riskier. It is
    built only from what the applicant declares on the form:
      - loan-to-income: the loan size against yearly income (bigger is riskier)
      - age band: under 25 or over 60 adds some risk
      - assets: declared assets act as collateral and lower the score
    It is a teaching model, not a real lender's model."""
    inc = income if income and income > 0 else 1
    lti = amount / inc
    lti_part = min(55, lti * 45)                  # loan-to-income, up to 55
    if age and age < 25:
        age_part = 15
    elif age and age > 60:
        age_part = 12
    else:
        age_part = 0
    collateral = 0
    if has_assets and asset_value and asset_value > 0:
        coverage = asset_value / amount if amount else 0
        collateral = min(30, coverage * 20)       # assets offset risk, up to 30
    return max(0, min(99, round(lti_part + age_part - collateral)))


# ---------------------------------------------------------------------------
# Signed next-step ticket (Option B) — HMAC-SHA256
# ---------------------------------------------------------------------------

def make_ticket(loan_id, next_step):
    """Issue a ticket that authorises exactly one next step for one loan.
    The ticket is encrypted with AES-256-GCM under the server's key, so its
    contents are hidden and tamper-proof: GCM's authentication tag means any
    change, or a forged ticket, fails to decrypt. A fresh random nonce is used
    every time, which GCM requires."""
    payload = json.dumps({"loan": loan_id, "next": next_step,
                          "ts": int(time.time())}).encode()
    nonce = os.urandom(12)  # 96-bit nonce, unique per ticket (never reused)
    ct = _aesgcm.encrypt(nonce, payload, None)  # ciphertext carries the GCM tag
    return base64.urlsafe_b64encode(nonce + ct).decode()


def verify_ticket(ticket, loan_id, step):
    """Return (ok, reason). Rejects a missing, tampered, forged, wrong-loan,
    wrong-step or expired ticket. A tampered or forged ticket fails the GCM
    authentication tag and will not decrypt."""
    if not ticket:
        return False, "no ticket presented"
    try:
        raw = base64.urlsafe_b64decode(ticket.encode())
        nonce, ct = raw[:12], raw[12:]
        payload = json.loads(_aesgcm.decrypt(nonce, ct, None))
    except Exception:
        return False, "bad ticket (forged, tampered or malformed)"
    if payload.get("loan") != loan_id:
        return False, "ticket is for a different loan"
    if payload.get("next") != step:
        return False, f"ticket authorises '{payload.get('next')}', not '{step}'"
    if int(time.time()) - int(payload.get("ts", 0)) > TICKET_MAX_AGE:
        return False, "ticket expired"
    return True, "ok"


MANAGER_STEPS = {"risk-check", "approve", "release"}


def enforce(loan, step, user):
    """Decide whether a step may proceed, based on the current mode.
    Returns a (response, code) tuple to block, or None to allow.
    In the fixed builds this checks three things in turn: the ticket (ticket
    build only), the stage order from the database, and the caller's role."""
    mode = STATE["mode"]
    if mode == "vulnerable":
        return None

    # Ticket build checks the encrypted ticket first, so its message is specific.
    if mode == "ticket":
        ok, reason = verify_ticket(
            request.headers.get("X-Workflow-Ticket", ""), loan["id"], step
        )
        if not ok:
            return jsonify(
                error=f"workflow ticket rejected: {reason}",
                blocked_by="encrypted next-step ticket (AES-256-GCM)",
            ), 403

    # Both fixed builds keep the database as the source of truth for the order.
    expected = EXPECTED_PRIOR[step]
    if loan["status"] != expected:
        return jsonify(
            error=f"forbidden: loan must be {expected} before '{step}', "
                  f"but it is {loan['status']}",
            blocked_by="database status check",
        ), 403

    # Role check: the processing steps are the manager's job.
    if step in MANAGER_STEPS and user["role"] != "manager":
        return jsonify(
            error=f"forbidden: role '{user['role']}' may not perform '{step}' "
                  f"(needs manager)",
            blocked_by="role check",
        ), 403
    return None


def advance(loan_id, new_status):
    """Move a loan to a new status and, in ticket mode, attach the ticket for
    the next allowed step."""
    get_db().execute("UPDATE loans SET status = ? WHERE id = ?", (new_status, loan_id))
    get_db().commit()
    resp = {"loan_id": loan_id, "status": new_status}
    if STATE["mode"] == "ticket":
        nxt = NEXT_STEP.get(new_status)
        if nxt:
            resp["ticket"] = make_ticket(loan_id, nxt)
    return resp


# ---------------------------------------------------------------------------
# UI and lab controls
# ---------------------------------------------------------------------------

@app.get("/")
def index():
    return (BASE_DIR / "templates" / "index.html").read_text(encoding="utf-8")


@app.get("/mode")
def get_mode():
    return jsonify(mode=STATE["mode"])


@app.post("/mode")
def set_mode():
    m = (request.get_json(silent=True) or {}).get("mode", "vulnerable")
    if m not in ("vulnerable", "basic", "ticket"):
        m = "vulnerable"
    STATE["mode"] = m
    return jsonify(mode=STATE["mode"])


@app.post("/reset")
def reset():
    db = get_db()
    db.execute("DELETE FROM loans")
    db.execute("DELETE FROM sqlite_sequence WHERE name = 'loans'")  # restart ids at 1
    db.execute(
        "INSERT INTO loans (applicant, amount, status, created_at, income, age, has_assets, asset_value) "
        "VALUES ('bob', 12000, 'APPLIED', ?, 60000, 44, 0, 0)",
        (datetime.now().strftime("%Y-%m-%d"),),
    )
    db.commit()
    FAILED_LOGINS.clear()  # fresh login counter for the next demo run
    return jsonify(ok=True)


@app.after_request
def security_headers(resp):
    """Finding: the vulnerable build omits standard security headers; the fixed
    builds add them."""
    if STATE["mode"] != "vulnerable":
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


@app.errorhandler(Exception)
def handle_error(e):
    """Finding: the vulnerable build returns verbose internal detail on an
    error; the fixed builds return a generic message."""
    from werkzeug.exceptions import HTTPException
    if isinstance(e, HTTPException):
        return e
    if STATE["mode"] == "vulnerable":
        return jsonify(error=str(e), type=type(e).__name__,
                       detail="verbose error (debug build leaks internals)"), 500
    return jsonify(error="internal server error"), 500


@app.get("/debug/boom")
def boom():
    """A deliberate failure, to show how errors are reported in each build."""
    user, err = require_auth()
    if err:
        return err
    raise ValueError("example internal failure: missing column 'xyz' on row 7")


# ---------------------------------------------------------------------------
# Workflow API
# ---------------------------------------------------------------------------

@app.post("/login")
def login():
    body = request.get_json(silent=True) or {}
    username = body.get("username")
    if rate_limited(username):
        return jsonify(error="too many failed attempts, please wait and try again",
                       blocked_by="login rate limiting"), 429
    row = get_db().execute(
        "SELECT * FROM users WHERE username = ? AND password = ?",
        (username, body.get("password")),
    ).fetchone()
    if row is None:
        record_failure(username)
        return jsonify(error="invalid credentials"), 401
    FAILED_LOGINS.pop(username, None)  # clear the counter on a successful login
    token = serializer.dumps({"username": row["username"], "role": row["role"]})
    return jsonify(token=token, role=row["role"], username=row["username"])


@app.post("/register")
def register():
    """Create a new applicant account. Public, like a real sign-up page.
    Two findings live here, both only in the vulnerable build:
      - mass assignment: the vulnerable build trusts a 'role' field from the
        request body, so anyone can sign themselves up as a manager.
      - username enumeration: the vulnerable build says exactly when a name is
        already taken, which lets an attacker confirm valid accounts.
    The fixed builds force the applicant role and return a generic message."""
    body = request.get_json(silent=True) or {}
    username = (body.get("username") or "").strip()
    password = body.get("password") or ""
    mode = STATE["mode"]
    if not username or not password:
        return jsonify(error="username and password are required"), 400
    if get_user(username) is not None:
        if mode == "vulnerable":
            return jsonify(error=f"username '{username}' is already taken",
                           finding="username enumeration"), 409
        return jsonify(error="could not register with those details"), 409
    if mode == "vulnerable":
        role = body.get("role", "applicant")   # trusts the client's role (the flaw)
    else:
        role = "applicant"                      # the server decides the role
    get_db().execute(
        "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
        (username, password, role),
    )
    get_db().commit()
    return jsonify(ok=True, username=username, role=role), 201


@app.post("/loans")
def apply_loan():
    """Step 1: apply. This starts the workflow, so it needs no ticket. In ticket
    mode it issues the first ticket (for the risk-check step)."""
    user, err = require_auth()
    if err:
        return err
    body = request.get_json(silent=True) or {}
    amount = int(body.get("amount", 0))
    income = int(body.get("income", 0))
    age = int(body.get("age", 0))
    has_assets = 1 if body.get("has_assets") else 0
    asset_value = int(body.get("asset_value", 0)) if has_assets else 0
    today = datetime.now().strftime("%Y-%m-%d")
    cur = get_db().execute(
        "INSERT INTO loans (applicant, amount, status, created_at, income, age, has_assets, asset_value) "
        "VALUES (?, ?, 'APPLIED', ?, ?, ?, ?, ?)",
        (user["username"], amount, today, income, age, has_assets, asset_value),
    )
    get_db().commit()
    loan_id = cur.lastrowid
    resp = {"loan_id": loan_id, "status": "APPLIED", "amount": amount}
    if STATE["mode"] == "ticket":
        resp["ticket"] = make_ticket(loan_id, "risk-check")
    return jsonify(resp), 201


@app.post("/loans/<int:loan_id>/risk-check")
def risk_check(loan_id):
    user, err = require_auth()
    if err:
        return err
    loan = get_loan(loan_id)
    if loan is None:
        return jsonify(error="loan not found"), 404
    blocked = enforce(loan, "risk-check", user)
    if blocked:
        return blocked
    score = compute_risk(loan["amount"], loan["age"], loan["income"],
                         loan["has_assets"], loan["asset_value"])
    get_db().execute("UPDATE loans SET risk_score = ? WHERE id = ?", (score, loan_id))
    get_db().commit()
    resp = advance(loan_id, "RISK_CHECKED")
    resp["risk_score"] = score
    return jsonify(resp)


@app.post("/loans/<int:loan_id>/approve")
def approve(loan_id):
    user, err = require_auth()
    if err:
        return err
    loan = get_loan(loan_id)
    if loan is None:
        return jsonify(error="loan not found"), 404
    blocked = enforce(loan, "approve", user)
    if blocked:
        return blocked
    return jsonify(advance(loan_id, "APPROVED"))


@app.post("/loans/<int:loan_id>/release")
def release(loan_id):
    user, err = require_auth()
    if err:
        return err
    loan = get_loan(loan_id)
    if loan is None:
        return jsonify(error="loan not found"), 404
    blocked = enforce(loan, "release", user)
    if blocked:
        return blocked
    resp = advance(loan_id, "FUNDED")
    resp["message"] = f"funds released for loan {loan_id} (lab status flip only)"
    return jsonify(resp)


@app.post("/loans/<int:loan_id>/deny")
def deny(loan_id):
    """Manager rejects an application and sets its status to DENIED. Deny is a
    manager action in every build, so an applicant cannot deny."""
    user, err = require_auth()
    if err:
        return err
    loan = get_loan(loan_id)
    if loan is None:
        return jsonify(error="loan not found"), 404
    if user["role"] != "manager":
        return jsonify(error=f"forbidden: role '{user['role']}' may not deny "
                             f"(needs manager)", blocked_by="role check"), 403
    if loan["status"] in ("FUNDED", "DENIED"):
        return jsonify(error=f"cannot deny a loan that is {loan['status']}"), 409
    get_db().execute("UPDATE loans SET status = 'DENIED' WHERE id = ?", (loan_id,))
    get_db().commit()
    return jsonify(loan_id=loan_id, status="DENIED")


@app.get("/loans")
def list_loans():
    """Role-aware list. A manager sees every application (the queue); an
    applicant sees only their own. In the ticket build each loan carries a fresh
    ticket for its next step, so the manager's queue can present it."""
    user, err = require_auth()
    if err:
        return err
    if user["role"] == "manager":
        rows = get_db().execute("SELECT * FROM loans ORDER BY id DESC").fetchall()
    else:
        rows = get_db().execute(
            "SELECT * FROM loans WHERE applicant = ? ORDER BY id DESC",
            (user["username"],),
        ).fetchall()
    loans = []
    for r in rows:
        item = {"loan_id": r["id"], "amount": r["amount"], "status": r["status"],
                "created_at": r["created_at"]}
        # Only the manager sees the applicant's identity, profile and risk score.
        if user["role"] == "manager":
            ap = get_user(r["applicant"])
            item["applicant"] = r["applicant"]
            item["applicant_age"] = r["age"]
            item["income"] = r["income"]
            item["has_assets"] = r["has_assets"]
            item["asset_value"] = r["asset_value"]
            item["credit_score"] = ap["credit_score"] if ap else None
            item["existing_debt"] = ap["existing_debt"] if ap else None
            item["risk_score"] = r["risk_score"]
            if STATE["mode"] == "ticket":
                nxt = NEXT_STEP.get(r["status"])
                if nxt:
                    item["ticket"] = make_ticket(r["id"], nxt)
        loans.append(item)
    return jsonify(loans=loans)


@app.get("/loans/<int:loan_id>")
def view_loan(loan_id):
    user, err = require_auth()
    if err:
        return err
    loan = get_loan(loan_id)
    if loan is None:
        return jsonify(error="loan not found"), 404

    if STATE["mode"] == "vulnerable":
        # Finding (IDOR): no ownership check, so any caller can read any loan.
        # Finding (excessive data exposure): returns the applicant's full
        # financial profile, far more than the caller needs.
        ap = get_user(loan["applicant"])
        return jsonify(
            loan_id=loan["id"], applicant=loan["applicant"], amount=loan["amount"],
            status=loan["status"], risk_score=loan["risk_score"], created_at=loan["created_at"],
            applicant_profile=({"age": loan["age"], "income": loan["income"],
                                "credit_score": ap["credit_score"],
                                "existing_debt": ap["existing_debt"]} if ap else None),
        )

    # Fixed builds: an applicant may only read their own application, and the
    # response carries only the fields the caller needs.
    if user["role"] != "manager" and loan["applicant"] != user["username"]:
        return jsonify(error="forbidden: not your application",
                       blocked_by="ownership check"), 403
    data = {"loan_id": loan["id"], "amount": loan["amount"],
            "status": loan["status"], "created_at": loan["created_at"]}
    if user["role"] == "manager":
        data["applicant"] = loan["applicant"]
        data["risk_score"] = loan["risk_score"]
    return jsonify(data)


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)

"""
BountyReplay Lab #001 — IDOR on User Profile API
Based on a $1,200 bug bounty disclosure (redacted target).
Original writeup: https://hackingfordummies.com/articles/bb-writeup-idor-to-account-takeover/

The vulnerability: the API verifies the caller is authenticated but never checks
that the token's user matches the user_id in the URL path.

Vulnerable endpoints (all 7 found during triage):
  GET/PUT   /api/v1/users/<id>/profile
  GET       /api/v1/users/<id>/orders
  GET       /api/v1/users/<id>/payment-methods
  GET/POST  /api/v1/users/<id>/support-tickets
  GET       /api/v1/users/<id>/referral-code
  GET/PUT   /api/v1/users/<id>/notification-settings
  GET/POST  /api/v1/users/<id>/api-keys          ← most critical

Flag is hidden in victim's profile. Full ATO path: read profile → rotate API key.
"""

from __future__ import annotations

import os
import secrets
import sqlite3
import threading
from functools import wraps

from flask import Flask, g, jsonify, render_template, request

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-secret-do-not-use")

FLAG = os.environ.get("FLAG", "FLAG{n0_0wn3rsh1p_ch3ck_1s_4ll_1t_t4k3s}")

# ── shared in-memory DB ───────────────────────────────────────────────────────

_db: sqlite3.Connection | None = None
_db_lock = threading.Lock()


def get_db() -> sqlite3.Connection:
    global _db
    with _db_lock:
        if _db is None:
            _db = sqlite3.connect(":memory:", check_same_thread=False)
            _db.row_factory = sqlite3.Row
            _init_db(_db)
    return _db


def _init_db(db: sqlite3.Connection) -> None:
    db.executescript("""
        CREATE TABLE users (
            id          INTEGER PRIMARY KEY,
            username    TEXT NOT NULL UNIQUE,
            email       TEXT NOT NULL,
            password    TEXT NOT NULL,
            name        TEXT NOT NULL,
            phone       TEXT NOT NULL,
            address     TEXT NOT NULL,
            account_tier TEXT NOT NULL DEFAULT 'free',
            created_at  TEXT NOT NULL DEFAULT '2026-09-01'
        );

        CREATE TABLE tokens (
            token   TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL
        );

        CREATE TABLE orders (
            id      INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL,
            item    TEXT NOT NULL,
            amount  REAL NOT NULL,
            status  TEXT NOT NULL
        );

        CREATE TABLE payment_methods (
            id          INTEGER PRIMARY KEY,
            user_id     INTEGER NOT NULL,
            type        TEXT NOT NULL,
            last4       TEXT NOT NULL,
            expiry      TEXT NOT NULL
        );

        CREATE TABLE support_tickets (
            id      INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL,
            subject TEXT NOT NULL,
            body    TEXT NOT NULL,
            status  TEXT NOT NULL DEFAULT 'open'
        );

        CREATE TABLE referral_codes (
            user_id INTEGER PRIMARY KEY,
            code    TEXT NOT NULL,
            uses    INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE notification_settings (
            user_id         INTEGER PRIMARY KEY,
            email_marketing INTEGER NOT NULL DEFAULT 1,
            email_orders    INTEGER NOT NULL DEFAULT 1,
            sms_alerts      INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE api_keys (
            id      INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL,
            key     TEXT NOT NULL,
            label   TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT '2026-09-01'
        );
    """)

    # seed users
    db.executemany(
        "INSERT INTO users (id,username,email,password,name,phone,address,account_tier) VALUES (?,?,?,?,?,?,?,?)",
        [
            (1, "attacker", "attacker@acmecorp.lab", "hack123",
             "You (Attacker)", "+1-555-0100", "1 Attacker Ave, Hackerville", "free"),
            (2, "victim",   "victim@acmecorp.lab",   "safe456",
             "Alex Victim", "+1-555-0199", "42 Target Street, Redactedville", "premium"),
        ],
    )

    # seed tokens
    db.executemany("INSERT INTO tokens VALUES (?,?)", [
        ("attacker-token-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 1),
        ("victim-token-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",   2),
    ])

    # seed orders
    db.executemany("INSERT INTO orders (user_id,item,amount,status) VALUES (?,?,?,?)", [
        (1, "Basic Plan",    9.99,  "paid"),
        (2, "Premium Plan", 49.99, "paid"),
        (2, "Pro Add-on",   19.99, "paid"),
    ])

    # seed payment methods
    db.executemany("INSERT INTO payment_methods (user_id,type,last4,expiry) VALUES (?,?,?,?)", [
        (1, "Visa",       "4242", "12/28"),
        (2, "Mastercard", "1337", "08/27"),
    ])

    # seed support tickets
    db.executemany("INSERT INTO support_tickets (user_id,subject,body) VALUES (?,?,?)", [
        (1, "How do I reset my password?", "I forgot my password."),
        (2, "Billing issue",               "I was charged twice this month."),
    ])

    # seed referral codes
    db.executemany("INSERT INTO referral_codes (user_id,code,uses) VALUES (?,?,?)", [
        (1, "ATK-REF-0001", 0),
        (2, "VIC-REF-9999", 12),
    ])

    # seed notification settings
    db.executemany(
        "INSERT INTO notification_settings (user_id,email_marketing,email_orders,sms_alerts) VALUES (?,?,?,?)",
        [(1, 1, 1, 0), (2, 0, 1, 1)],
    )

    # seed API keys
    db.executemany("INSERT INTO api_keys (user_id,key,label,created_at) VALUES (?,?,?,?)", [
        (1, "ak_live_attacker_000000000000000000000000", "My Key",         "2026-09-01"),
        (2, "ak_live_victim_secret_key_do_not_share_11", "Production Key", "2026-09-01"),
    ])

    db.commit()


# ── auth middleware ───────────────────────────────────────────────────────────

def require_auth(f):
    """Check that a valid Bearer token exists. Does NOT check ownership. 🐛"""
    @wraps(f)
    def wrapped(*args, **kwargs):
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return jsonify({"error": "Unauthorized"}), 401
        token = auth.removeprefix("Bearer ").strip()
        db = get_db()
        row = db.execute("SELECT user_id FROM tokens WHERE token = ?", (token,)).fetchone()
        if not row:
            return jsonify({"error": "Unauthorized"}), 401
        g.token_user_id = row["user_id"]
        return f(*args, **kwargs)
    return wrapped


def _user_or_404(user_id: int):
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        return None
    return dict(row)


# ── routes: static UI ─────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/docs")
def docs():
    return render_template("docs.html")


# ── API: profile ──────────────────────────────────────────────────────────────

@app.route("/api/v1/users/<int:uid>/profile", methods=["GET"])
@require_auth
def get_profile(uid: int):
    # 🐛 no ownership check — g.token_user_id never compared to uid
    user = _user_or_404(uid)
    if not user:
        return jsonify({"error": "Not found"}), 404
    payload = {
        "id":           user["id"],
        "username":     user["username"],
        "email":        user["email"],
        "name":         user["name"],
        "phone":        user["phone"],
        "address":      user["address"],
        "account_tier": user["account_tier"],
        "created_at":   user["created_at"],
    }
    if uid == 2:  # victim's profile contains the flag
        payload["internal_note"] = FLAG
    return jsonify(payload)


@app.route("/api/v1/users/<int:uid>/profile", methods=["PUT"])
@require_auth
def update_profile(uid: int):
    # 🐛 no ownership check
    user = _user_or_404(uid)
    if not user:
        return jsonify({"error": "Not found"}), 404

    data = request.get_json(silent=True) or {}
    allowed = {"name", "phone", "address"}
    updates = {k: v for k, v in data.items() if k in allowed}

    if not updates:
        return jsonify({"error": "No updatable fields provided."}), 400

    db = get_db()
    set_clause = ", ".join(f"{col} = ?" for col in updates)
    db.execute(f"UPDATE users SET {set_clause} WHERE id = ?", [*updates.values(), uid])  # noqa: S608
    db.commit()

    updated = _user_or_404(uid)
    return jsonify({"message": "Profile updated.", "user": {
        "id": updated["id"], "name": updated["name"],
        "phone": updated["phone"], "address": updated["address"],
    }})


# ── API: orders ───────────────────────────────────────────────────────────────

@app.route("/api/v1/users/<int:uid>/orders", methods=["GET"])
@require_auth
def get_orders(uid: int):
    # 🐛 no ownership check
    if not _user_or_404(uid):
        return jsonify({"error": "Not found"}), 404
    db = get_db()
    rows = db.execute("SELECT * FROM orders WHERE user_id = ?", (uid,)).fetchall()
    return jsonify([dict(r) for r in rows])


# ── API: payment methods ──────────────────────────────────────────────────────

@app.route("/api/v1/users/<int:uid>/payment-methods", methods=["GET"])
@require_auth
def get_payment_methods(uid: int):
    # 🐛 no ownership check
    if not _user_or_404(uid):
        return jsonify({"error": "Not found"}), 404
    db = get_db()
    rows = db.execute("SELECT * FROM payment_methods WHERE user_id = ?", (uid,)).fetchall()
    return jsonify([dict(r) for r in rows])


# ── API: support tickets ──────────────────────────────────────────────────────

@app.route("/api/v1/users/<int:uid>/support-tickets", methods=["GET"])
@require_auth
def get_support_tickets(uid: int):
    # 🐛 no ownership check
    if not _user_or_404(uid):
        return jsonify({"error": "Not found"}), 404
    db = get_db()
    rows = db.execute("SELECT * FROM support_tickets WHERE user_id = ?", (uid,)).fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/v1/users/<int:uid>/support-tickets", methods=["POST"])
@require_auth
def create_support_ticket(uid: int):
    # 🐛 no ownership check — attacker can file tickets as victim
    if not _user_or_404(uid):
        return jsonify({"error": "Not found"}), 404
    data = request.get_json(silent=True) or {}
    subject = data.get("subject", "")
    body    = data.get("body", "")
    if not subject or not body:
        return jsonify({"error": "subject and body required"}), 400
    db = get_db()
    db.execute("INSERT INTO support_tickets (user_id,subject,body) VALUES (?,?,?)", (uid, subject, body))
    db.commit()
    return jsonify({"message": "Ticket created."}), 201


# ── API: referral code ────────────────────────────────────────────────────────

@app.route("/api/v1/users/<int:uid>/referral-code", methods=["GET"])
@require_auth
def get_referral_code(uid: int):
    # 🐛 no ownership check
    if not _user_or_404(uid):
        return jsonify({"error": "Not found"}), 404
    db = get_db()
    row = db.execute("SELECT * FROM referral_codes WHERE user_id = ?", (uid,)).fetchone()
    return jsonify(dict(row) if row else {})


# ── API: notification settings ────────────────────────────────────────────────

@app.route("/api/v1/users/<int:uid>/notification-settings", methods=["GET"])
@require_auth
def get_notification_settings(uid: int):
    # 🐛 no ownership check
    if not _user_or_404(uid):
        return jsonify({"error": "Not found"}), 404
    db = get_db()
    row = db.execute("SELECT * FROM notification_settings WHERE user_id = ?", (uid,)).fetchone()
    return jsonify(dict(row) if row else {})


@app.route("/api/v1/users/<int:uid>/notification-settings", methods=["PUT"])
@require_auth
def update_notification_settings(uid: int):
    # 🐛 no ownership check
    if not _user_or_404(uid):
        return jsonify({"error": "Not found"}), 404
    data = request.get_json(silent=True) or {}
    allowed = {"email_marketing", "email_orders", "sms_alerts"}
    updates = {k: int(bool(v)) for k, v in data.items() if k in allowed}
    if not updates:
        return jsonify({"error": "No updatable fields."}), 400
    db = get_db()
    set_clause = ", ".join(f"{col} = ?" for col in updates)
    db.execute(f"UPDATE notification_settings SET {set_clause} WHERE user_id = ?", [*updates.values(), uid])  # noqa: S608
    db.commit()
    return jsonify({"message": "Settings updated."})


# ── API: API keys (most critical) ─────────────────────────────────────────────

@app.route("/api/v1/users/<int:uid>/api-keys", methods=["GET"])
@require_auth
def get_api_keys(uid: int):
    # 🐛 no ownership check — exposes victim's live API key
    if not _user_or_404(uid):
        return jsonify({"error": "Not found"}), 404
    db = get_db()
    rows = db.execute("SELECT * FROM api_keys WHERE user_id = ?", (uid,)).fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/v1/users/<int:uid>/api-keys", methods=["POST"])
@require_auth
def rotate_api_key(uid: int):
    # 🐛 no ownership check — attacker can rotate victim's key (true ATO)
    if not _user_or_404(uid):
        return jsonify({"error": "Not found"}), 404
    data = request.get_json(silent=True) or {}
    label = data.get("label", "New Key")
    new_key = "ak_live_" + secrets.token_hex(20)
    db = get_db()
    # delete old keys and issue new one
    db.execute("DELETE FROM api_keys WHERE user_id = ?", (uid,))
    db.execute(
        "INSERT INTO api_keys (user_id,key,label,created_at) VALUES (?,?,?,?)",
        (uid, new_key, label, "2026-12-02"),
    )
    db.commit()
    return jsonify({"message": "API key rotated.", "key": new_key, "label": label}), 201


# ── run ───────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5020, debug=False)

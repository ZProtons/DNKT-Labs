"""
BountyReplay Lab #002 — Password Reset Token Leaked in API Response
Based on a Critical finding from a pentest (onsecurity.io).
Source: https://onsecurity.io/article/pentest-files-account-takeover-via-password-reset-token-disclosure/

The vulnerability: POST /api/auth/request-password-reset returns the plaintext
reset token in the JSON response body instead of sending it only to the account
owner's email. Any attacker who knows a victim's email address can take over
their account with zero interaction required from the victim.

Side-finding: username enumeration — a token only appears for registered emails,
so the presence/absence of the token field reveals whether an email has an account.

Attack chain:
  1. POST /api/auth/request-password-reset   {"email": "victim@example.com"}
     → response contains {"reset_token": "..."}   🐛
  2. POST /api/auth/reset-password            {"email": "...", "token": "...", "new_password": "..."}
     → response contains {"session_token": "..."}
  3. GET  /api/auth/me  (Authorization: Bearer <session_token>)
     → flag is in the response
"""

from __future__ import annotations

import os
import secrets
import sqlite3
import threading

from flask import Flask, g, jsonify, render_template, request

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-secret-do-not-use")

FLAG = os.environ.get("FLAG", "FLAG{r3s3t_t0k3n_1n_r3sp0ns3_cr1t1c4l_4t0}")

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
            id           INTEGER PRIMARY KEY,
            email        TEXT NOT NULL UNIQUE,
            username     TEXT NOT NULL,
            password     TEXT NOT NULL,
            role         TEXT NOT NULL DEFAULT 'user',
            created_at   TEXT NOT NULL DEFAULT '2026-09-01'
        );

        CREATE TABLE reset_tokens (
            token    TEXT PRIMARY KEY,
            user_id  INTEGER NOT NULL,
            used     INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT '2026-12-03'
        );

        CREATE TABLE sessions (
            token    TEXT PRIMARY KEY,
            user_id  INTEGER NOT NULL
        );
    """)

    db.executemany(
        "INSERT INTO users (id,email,username,password,role) VALUES (?,?,?,?,?)",
        [
            (1, "attacker@acmecorp.lab", "attacker", "hack123",  "user"),
            (2, "victim@acmecorp.lab",   "alice",    "s3cur3!!!",  "user"),
            (3, "admin@acmecorp.lab",    "admin",    "adm1np4ss!", "admin"),
        ],
    )

    # seed a valid session for the attacker so they can call /api/auth/me
    db.execute(
        "INSERT INTO sessions VALUES (?,?)",
        ("attacker-session-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 1),
    )

    db.commit()


# ── auth helper ───────────────────────────────────────────────────────────────

def _get_session_user(token: str):
    db = get_db()
    row = db.execute(
        "SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ?",
        (token,),
    ).fetchone()
    return dict(row) if row else None


def _bearer() -> str | None:
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth.removeprefix("Bearer ").strip()
    return None


# ── routes: UI ────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/docs")
def docs():
    return render_template("docs.html")


# ── API: register (for context) ───────────────────────────────────────────────

@app.route("/api/auth/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}
    email    = data.get("email", "").strip().lower()
    username = data.get("username", "").strip()
    password = data.get("password", "")

    if not email or not username or not password:
        return jsonify({"error": "email, username and password required"}), 400

    db = get_db()
    existing = db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
    if existing:
        return jsonify({"error": "Email already registered."}), 409

    db.execute(
        "INSERT INTO users (email,username,password) VALUES (?,?,?)",
        (email, username, password),
    )
    db.commit()
    return jsonify({"message": "Account created."}), 201


# ── API: login ────────────────────────────────────────────────────────────────

@app.route("/api/auth/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    email    = data.get("email", "").strip().lower()
    password = data.get("password", "")

    db = get_db()
    user = db.execute(
        "SELECT * FROM users WHERE email = ? AND password = ?", (email, password)
    ).fetchone()

    if not user:
        return jsonify({"error": "Invalid credentials."}), 401

    token = secrets.token_hex(32)
    db.execute("INSERT INTO sessions VALUES (?,?)", (token, user["id"]))
    db.commit()
    return jsonify({"session_token": token, "username": user["username"]})


# ── API: request password reset ───────────────────────────────────────────────

@app.route("/api/auth/request-password-reset", methods=["POST"])
def request_password_reset():
    data  = request.get_json(silent=True) or {}
    email = data.get("email", "").strip().lower()

    if not email:
        return jsonify({"error": "email required"}), 400

    db   = get_db()
    user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()

    if not user:
        # generic message — but no token field → username enumeration possible
        return jsonify({"message": "If that email is registered, a reset link has been sent."})

    # 🐛 token returned in the response instead of only sent to email
    token = secrets.token_urlsafe(32)
    db.execute(
        "INSERT INTO reset_tokens (token, user_id) VALUES (?,?)",
        (token, user["id"]),
    )
    db.commit()

    return jsonify({
        "message": "If that email is registered, a reset link has been sent.",
        "reset_token": token,   # 🐛 should NEVER be in the response
    })


# ── API: reset password ───────────────────────────────────────────────────────

@app.route("/api/auth/reset-password", methods=["POST"])
def reset_password():
    data         = request.get_json(silent=True) or {}
    email        = data.get("email", "").strip().lower()
    token        = data.get("token", "")
    new_password = data.get("new_password", "")

    if not email or not token or not new_password:
        return jsonify({"error": "email, token and new_password required"}), 400

    db   = get_db()
    user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if not user:
        return jsonify({"error": "Invalid token."}), 400

    row = db.execute(
        "SELECT * FROM reset_tokens WHERE token = ? AND user_id = ? AND used = 0",
        (token, user["id"]),
    ).fetchone()
    if not row:
        return jsonify({"error": "Invalid or expired token."}), 400

    # update password, mark token used, issue session
    db.execute("UPDATE users SET password = ? WHERE id = ?", (new_password, user["id"]))
    db.execute("UPDATE reset_tokens SET used = 1 WHERE token = ?", (token,))
    session_token = secrets.token_hex(32)
    db.execute("INSERT INTO sessions VALUES (?,?)", (session_token, user["id"]))
    db.commit()

    return jsonify({
        "message": "Password updated. You are now logged in.",
        "session_token": session_token,
        "username": user["username"],
    })


# ── API: me ───────────────────────────────────────────────────────────────────

@app.route("/api/auth/me", methods=["GET"])
def me():
    token = _bearer()
    if not token:
        return jsonify({"error": "Unauthorized"}), 401

    user = _get_session_user(token)
    if not user:
        return jsonify({"error": "Unauthorized"}), 401

    payload = {
        "id":         user["id"],
        "email":      user["email"],
        "username":   user["username"],
        "role":       user["role"],
        "created_at": user["created_at"],
    }
    # flag appears when attacker is authenticated as the victim
    if user["email"] == "victim@acmecorp.lab":
        payload["flag"] = FLAG

    return jsonify(payload)


# ── run ───────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5021, debug=False)

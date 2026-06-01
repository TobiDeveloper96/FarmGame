import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("DATA_DIR", ROOT))
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "sunny_acres.db"
SESSIONS = {}


def connect():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.execute(
        """CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            salt TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            save_json TEXT NOT NULL,
            updated_at INTEGER NOT NULL
        )"""
    )
    db.commit()
    return db


def hash_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 120000).hex()


class FarmHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def send_json(self, data, status=HTTPStatus.OK):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        length = int(self.headers.get("Content-Length", 0))
        return json.loads(self.rfile.read(length) or b"{}")

    def current_user(self):
        auth = self.headers.get("Authorization", "")
        return SESSIONS.get(auth.removeprefix("Bearer "))

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/api/status":
            return self.send_json({"ok": True, "mode": "shared"})
        if path == "/api/leaderboard":
            with connect() as db:
                rows = db.execute("SELECT username, save_json FROM users").fetchall()
            result = []
            for row in rows:
                save = json.loads(row["save_json"])
                animals = sum(item.get("count", 0) for item in save.get("animals", {}).values())
                result.append({"username": row["username"], "coins": save.get("coins", 0), "animals": animals, "day": save.get("day", 1)})
            return self.send_json(sorted(result, key=lambda item: item["coins"], reverse=True))
        return super().do_GET()

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            data = self.read_json()
        except json.JSONDecodeError:
            return self.send_json({"error": "Neplatna data."}, HTTPStatus.BAD_REQUEST)

        if path == "/api/register":
            username = data.get("username", "").strip()
            password = data.get("password", "")
            if len(username) < 3 or len(password) < 4:
                return self.send_json({"error": "Jmeno nebo heslo je prilis kratke."}, HTTPStatus.BAD_REQUEST)
            salt = secrets.token_hex(16)
            try:
                with connect() as db:
                    db.execute("INSERT INTO users VALUES (?, ?, ?, ?, strftime('%s','now'))", (username, salt, hash_password(password, salt), json.dumps(data.get("save", {}))))
            except sqlite3.IntegrityError:
                return self.send_json({"error": "Tento ucet uz existuje."}, HTTPStatus.CONFLICT)
            return self.login(username)

        if path == "/api/login":
            username = data.get("username", "").strip()
            password = data.get("password", "")
            with connect() as db:
                row = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            if not row or not hmac.compare_digest(row["password_hash"], hash_password(password, row["salt"])):
                return self.send_json({"error": "Nespravne jmeno nebo heslo."}, HTTPStatus.UNAUTHORIZED)
            return self.login(username, json.loads(row["save_json"]))

        username = self.current_user()
        if not username:
            return self.send_json({"error": "Nejprve se prihlas."}, HTTPStatus.UNAUTHORIZED)

        if path == "/api/save":
            with connect() as db:
                db.execute("UPDATE users SET save_json=?, updated_at=strftime('%s','now') WHERE username=?", (json.dumps(data.get("save", {})), username))
            return self.send_json({"ok": True})

        if path == "/api/gift":
            target = data.get("target", "").strip()
            amount = int(data.get("amount", 0))
            if amount < 1 or target == username:
                return self.send_json({"error": "Neplatny dar."}, HTTPStatus.BAD_REQUEST)
            with connect() as db:
                sender = db.execute("SELECT save_json FROM users WHERE username=?", (username,)).fetchone()
                receiver = db.execute("SELECT save_json FROM users WHERE username=?", (target,)).fetchone()
                if not receiver:
                    return self.send_json({"error": "Hrac nebyl nalezen."}, HTTPStatus.NOT_FOUND)
                sender_save, receiver_save = json.loads(sender["save_json"]), json.loads(receiver["save_json"])
                if sender_save.get("coins", 0) < amount:
                    return self.send_json({"error": "Nemas dost minci."}, HTTPStatus.BAD_REQUEST)
                sender_save["coins"] -= amount
                receiver_save["coins"] = receiver_save.get("coins", 0) + amount
                db.execute("UPDATE users SET save_json=? WHERE username=?", (json.dumps(sender_save), username))
                db.execute("UPDATE users SET save_json=? WHERE username=?", (json.dumps(receiver_save), target))
            return self.send_json({"ok": True, "save": sender_save})

        return self.send_json({"error": "Neznama API cesta."}, HTTPStatus.NOT_FOUND)

    def login(self, username, save=None):
        token = secrets.token_urlsafe(32)
        SESSIONS[token] = username
        if save is None:
            with connect() as db:
                save = json.loads(db.execute("SELECT save_json FROM users WHERE username=?", (username,)).fetchone()["save_json"])
        return self.send_json({"ok": True, "username": username, "token": token, "save": save})


if __name__ == "__main__":
    connect().close()
    host, port = "0.0.0.0", int(os.environ.get("PORT", "8080"))
    print(f"Sunny Acres bezi na http://localhost:{port}")
    print("Pro hrani z mobilu otevri IP adresu tohoto pocitace ve stejne siti.")
    ThreadingHTTPServer((host, port), FarmHandler).serve_forever()

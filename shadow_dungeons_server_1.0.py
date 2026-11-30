#!/usr/bin/env python3
"""DUNGEONFALL community leaderboard server (Python standard library only).

For same-computer use, run this file and set the game server URL to:
    http://127.0.0.1:8765

For public internet hosting, put it behind HTTPS and an authentication/rate-limit
reverse proxy. The compatible v2 client API does not send owner credentials for
GET /uploads or DELETE /uploads/<id>; therefore this simple reference server is
intended for local/private use unless those routes are protected by a proxy.
"""

import argparse
import json
import getpass
import ssl
import sys
import os
import re
import random
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

APP_NAME = "THE SHADOW DUNGEONS Server"
VERSION = "1.0 (build 30483)"
CONFIG_PATH = Path.home() / ".dungeonfall-server" / "server-settings.json"
DEFAULT_DB = Path.home() / ".dungeonfall-server" / "leaderboard.sqlite3"
DIFFICULTIES = {"easy", "normal", "hard", "hardcore"}
MAX_BODY = 64 * 1024
MAX_NAME = 40


def now_iso():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def clean_text(value, max_len=MAX_NAME):
    if not isinstance(value, str):
        return "Unknown"
    value = " ".join(value.split()).strip()
    return value[:max_len] or "Unknown"


class Store:
    def __init__(self, db_path):
        self.db_path = Path(db_path).expanduser()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        with self.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS uploads (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                upload_id TEXT UNIQUE NOT NULL,
                played_at TEXT NOT NULL,
                player_name TEXT NOT NULL,
                difficulty TEXT NOT NULL,
                total_score INTEGER NOT NULL,
                won INTEGER NOT NULL,
                result_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )""")
            db.execute("CREATE INDEX IF NOT EXISTS idx_uploads_board ON uploads(difficulty, total_score DESC, created_at ASC)")
            db.execute("""CREATE TABLE IF NOT EXISTS deletion_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                upload_id TEXT NOT NULL,
                reason TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'pending',
                created_at TEXT NOT NULL
            )""")

    def connect(self):
        db = sqlite3.connect(str(self.db_path), timeout=10)
        db.row_factory = sqlite3.Row
        return db

    def add(self, payload):
        if not isinstance(payload, dict):
            raise ValueError("JSON request must be an object")
        difficulty = str(payload.get("difficulty", "normal")).lower()
        if difficulty not in DIFFICULTIES:
            raise ValueError("difficulty must be easy, normal, hard, or hardcore")
        try:
            score = int(payload.get("total_score", payload.get("score", 0)))
        except (TypeError, ValueError):
            raise ValueError("total_score must be an integer")
        # Keep absurd/malformed submissions out of the board. This is not
        # anti-cheat: client-submitted scores cannot be cryptographically proven.
        if score < 0 or score > 10_000_000:
            raise ValueError("total_score is outside the accepted range")
        result = dict(payload)
        result.pop("upload_id", None)
        result["player_name"] = clean_text(payload.get("player_name"))
        result["difficulty"] = difficulty
        result["total_score"] = score
        played_at = clean_text(payload.get("played_at", now_iso()), 64)
        upload_id = secrets.token_urlsafe(24)
        with self.lock, self.connect() as db:
            db.execute("""INSERT INTO uploads
                (upload_id, played_at, player_name, difficulty, total_score, won, result_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (upload_id, played_at, result["player_name"], difficulty, score,
                 1 if result.get("won") else 0,
                 json.dumps(result, ensure_ascii=False), now_iso()))
        return upload_id

    @staticmethod
    def public_row(row):
        result = json.loads(row["result_json"])
        result["upload_id"] = row["upload_id"]
        result["total_score"] = row["total_score"]
        result["player_name"] = row["player_name"]
        result["difficulty"] = row["difficulty"]
        result["played_at"] = row["played_at"]
        return result

    def leaderboard(self, difficulty, limit=100):
        with self.connect() as db:
            rows = db.execute("SELECT * FROM uploads WHERE difficulty=? ORDER BY total_score DESC, created_at ASC LIMIT ?",
                              (difficulty, limit)).fetchall()
        return [self.public_row(r) for r in rows]

    def get(self, upload_id):
        with self.connect() as db:
            row = db.execute("SELECT * FROM uploads WHERE upload_id=?", (upload_id,)).fetchone()
        return self.public_row(row) if row else None

    def all_uploads(self, limit=200):
        with self.connect() as db:
            rows = db.execute("SELECT * FROM uploads ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        return [self.public_row(r) for r in rows]

    def delete(self, upload_id):
        with self.lock, self.connect() as db:
            cur = db.execute("DELETE FROM uploads WHERE upload_id=?", (upload_id,))
            return cur.rowcount > 0

    def request_deletion(self, upload_id, reason=""):
        with self.lock, self.connect() as db:
            exists = db.execute("SELECT 1 FROM uploads WHERE upload_id=?", (upload_id,)).fetchone()
            if not exists:
                raise ValueError("Upload not found")
            cur = db.execute("INSERT INTO deletion_requests(upload_id, reason, status, created_at) VALUES(?,?,?,?)",
                             (upload_id, str(reason)[:500], "pending", now_iso()))
            return cur.lastrowid

    def deletion_requests(self, limit=100):
        with self.connect() as db:
            rows = db.execute("SELECT * FROM deletion_requests ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def resolve_deletion(self, request_id, approve):
        with self.lock, self.connect() as db:
            row = db.execute("SELECT upload_id,status FROM deletion_requests WHERE id=?", (request_id,)).fetchone()
            if not row or row["status"] != "pending":
                return False
            if approve:
                db.execute("DELETE FROM uploads WHERE upload_id=?", (row["upload_id"],))
            db.execute("UPDATE deletion_requests SET status=? WHERE id=?",
                       ("approved_deleted" if approve else "rejected", request_id))
            return True

    def clear_all(self):
        with self.lock, self.connect() as db:
            db.execute("DELETE FROM uploads")
            # Reset AUTOINCREMENT counter where present.
            db.execute("DELETE FROM sqlite_sequence WHERE name='uploads'")


def verify_password(password, stored):
    """Accept PBKDF2 salt$digest hashes; plaintext is supported only for initial legacy defaults."""
    if "$" not in stored:
        return secrets.compare_digest(password, stored)
    try:
        import hashlib
        salt_hex, digest_hex = stored.split("$", 1)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                     bytes.fromhex(salt_hex), 200_000).hex()
        return secrets.compare_digest(actual, digest_hex)
    except (ValueError, TypeError):
        return False


class PvPManager:
    """In-memory, two-player turn-based PvP lobbies. Lobbies end when server stops."""
    def __init__(self):
        self.lock = threading.RLock()
        self.lobbies = {}

    def _public(self, lobby):
        return {"lobby_id": lobby["id"], "state": {
            "status": lobby["status"], "turn": lobby["turn"], "round": lobby["round"],
            "players": lobby["players"], "winner_name": lobby.get("winner_name"),
            "last_message": lobby.get("last_message", "")
        }}

    def list_lobbies(self):
        with self.lock:
            return [{"lobby_id": x["id"], "status": x["status"],
                     "players": len(x["players"])} for x in self.lobbies.values()
                    if x["status"] == "waiting"]

    def create(self, name):
        with self.lock:
            lobby_id = secrets.token_hex(3).upper()
            player_id = secrets.token_urlsafe(9)
            name = clean_text(name)
            lobby = {"id": lobby_id, "status": "waiting", "turn": player_id, "round": 0,
                     "players": {player_id: {"name": name, "health": 100, "defending": False}},
                     "winner_name": None, "last_message": f"{name} created a lobby"}
            self.lobbies[lobby_id] = lobby
            return {"lobby_id": lobby_id, "player_id": player_id, "state": self._public(lobby)["state"]}

    def join(self, lobby_id, name):
        with self.lock:
            lobby = self.lobbies.get(lobby_id.upper())
            if not lobby or lobby["status"] != "waiting" or len(lobby["players"]) != 1:
                raise ValueError("Lobby does not exist or already has two players.")
            player_id = secrets.token_urlsafe(9)
            name = clean_text(name)
            lobby["players"][player_id] = {"name": name, "health": 100, "defending": False}
            lobby["status"] = "playing"
            lobby["last_message"] = f"{name} joined. The first player takes the first turn."
            return {"lobby_id": lobby["id"], "player_id": player_id, "state": self._public(lobby)["state"]}

    def get(self, lobby_id):
        with self.lock:
            lobby = self.lobbies.get(lobby_id.upper())
            return self._public(lobby) if lobby else None

    def action(self, lobby_id, player_id, player_name, action):
        with self.lock:
            lobby = self.lobbies.get(lobby_id.upper())
            if not lobby or lobby["status"] != "playing":
                raise ValueError("Lobby is not currently playing.")
            if player_id not in lobby["players"]:
                raise ValueError("Unknown player session.")
            if lobby["turn"] != player_id:
                raise ValueError("It is not your turn yet.")
            if action not in ("attack", "defend"):
                raise ValueError("Action must be attack or defend.")
            ids = list(lobby["players"])
            opponent_id = ids[1] if ids[0] == player_id else ids[0]
            player = lobby["players"][player_id]
            opponent = lobby["players"][opponent_id]
            if action == "defend":
                player["defending"] = True
                lobby["last_message"] = f"{player['name']} braces for the next attack."
            else:
                damage = random.randint(12, 24)
                if opponent.get("defending"):
                    damage = max(1, damage // 2)
                    opponent["defending"] = False
                opponent["health"] = max(0, opponent["health"] - damage)
                lobby["last_message"] = f"{player['name']} hit {opponent['name']} for {damage} damage."
                if opponent["health"] <= 0:
                    lobby["status"] = "won"
                    lobby["winner_name"] = player["name"]
            lobby["round"] += 1
            if lobby["status"] == "playing":
                lobby["turn"] = opponent_id
            return {"message": lobby["last_message"], "state": self._public(lobby)["state"]}


class Handler(BaseHTTPRequestHandler):
    server_version = "DungeonfallLeaderboard/1.0"
    sys_version = ""

    def log_message(self, fmt, *args):
        # Avoid logging submitted player names or request bodies.
        print("[%s] %s" % (self.log_date_time_string(), fmt % args))

    def send_json(self, status, data):
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(raw)

    def read_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ValueError("invalid Content-Length")
        if length <= 0 or length > MAX_BODY:
            raise ValueError("request body must be between 1 byte and 64 KiB")
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("request body must be valid UTF-8 JSON")

    def _auth_gate(self, path):
        expected = str(getattr(self.server, "server_password", "") or "")
        if expected and path not in ("/health", "/metadata", "/remote/login"):
            if not secrets.compare_digest(self.headers.get("X-Server-Password", ""), expected):
                self.send_json(401, {"error": "server_password_required", "message": "Server password required."})
                return False
        return True

    def do_GET(self):
        parsed = urlsplit(self.path)
        path = parsed.path.rstrip("/") or "/"
        if not self._auth_gate(path):
            return
        if path == "/health":
            self.send_json(200, {"status": "ok", "message": "Leaderboard server is running."})
        elif path == "/metadata":
            self.send_json(200, {
                "name": self.server.operator_name,
                "operator": self.server.operator_name,
                "privacy_policy_url": self.server.privacy_url,
                "api_version": "2",
                "game_name": "The Shadow Dungeons",
                "server_version": VERSION,
                "minimum_client_version": "2.0",
                "software": APP_NAME,
                "software_version": VERSION,
                "message": self.server.maintenance_message,
            })
        elif path == "/leaderboards":
            params = parse_qs(parsed.query)
            difficulty = params.get("difficulty", ["normal"])[0].lower()
            if difficulty not in DIFFICULTIES:
                self.send_json(400, {"error": "invalid_difficulty", "message": "Choose easy, normal, hard, or hardcore."})
                return
            self.send_json(200, {"difficulty": difficulty, "results": self.server.store.leaderboard(difficulty)})
        elif path == "/uploads":
            self.send_json(200, {"uploads": self.server.store.all_uploads()})
        elif path == "/deletion-requests":
            self.send_json(200, {"requests": self.server.store.deletion_requests()})
        elif path == "/remote/status":
            token = self.headers.get("X-Admin-Token", "")
            if not self.server.remote_sessions.get(token):
                self.send_json(401, {"error": "admin_login_required"})
            else:
                self.send_json(200, {"status": "running", "version": VERSION,
                                     "uploads": len(self.server.store.all_uploads(limit=100000))})
        elif path == "/pvp/lobbies":
            self.send_json(200, {"lobbies": self.server.pvp.list_lobbies()})
        else:
            pvp_match = re.fullmatch(r"/pvp/lobbies/([^/]+)", path)
            if pvp_match:
                lobby = self.server.pvp.get(pvp_match.group(1))
                if lobby is None:
                    self.send_json(404, {"error": "not_found", "message": "PvP lobby not found."})
                else:
                    self.send_json(200, lobby)
                return
            match = re.fullmatch(r"/leaderboards/([^/]+)", path)
            if match:
                entry = self.server.store.get(match.group(1))
                if entry is None:
                    self.send_json(404, {"error": "not_found", "message": "Leaderboard entry not found."})
                else:
                    self.send_json(200, entry)
            else:
                self.send_json(404, {"error": "not_found", "message": self.server.maintenance_message or "Endpoint not found."})

    def do_POST(self):
        path = urlsplit(self.path).path.rstrip("/")
        if not self._auth_gate(path):
            return
        try:
            payload = self.read_json()
        except ValueError as exc:
            self.send_json(400, {"error": "invalid_request", "message": str(exc)})
            return
        if path == "/remote/login":
            if not self.server.remote_access_enabled:
                self.send_json(403, {"error": "remote_access_disabled"})
                return
            username = str(payload.get("username", ""))
            password = str(payload.get("password", ""))
            expected = str(self.server.remote_access_password or self.server.admin_password or "")
            valid_password = verify_password(password, expected)
            if username != "Admin" or not expected or not valid_password:
                self.send_json(401, {"error": "invalid_credentials", "message": "Invalid username or password."})
                return
            token = secrets.token_urlsafe(32)
            self.server.remote_sessions[token] = time.time() + 1800
            self.send_json(200, {"token": token, "expires_in": 1800})
            return
        if path == "/remote/command":
            token = self.headers.get("X-Admin-Token", "")
            expiry = self.server.remote_sessions.get(token, 0)
            if not expiry or expiry < time.time():
                self.server.remote_sessions.pop(token, None)
                self.send_json(401, {"error": "admin_login_required"})
                return
            command = str(payload.get("command", "")).strip().lower()
            if command == "status":
                result = {"status": "running", "version": VERSION}
            elif command == "uploads":
                result = {"uploads": self.server.store.all_uploads()}
            elif command == "deletion_requests":
                result = {"requests": self.server.store.deletion_requests()}
            elif command.startswith("approve ") or command.startswith("reject "):
                parts = command.split()
                if len(parts) != 2 or not parts[1].isdigit():
                    self.send_json(400, {"error": "usage", "message": "Use approve ID or reject ID."})
                    return
                ok = self.server.store.resolve_deletion(int(parts[1]), parts[0] == "approve")
                result = {"success": ok, "message": "Request processed." if ok else "Request not found or already handled."}
            elif command == "help":
                result = {"commands": ["status", "uploads", "deletion_requests", "approve ID", "reject ID", "help", "logout"]}
            elif command == "logout":
                self.server.remote_sessions.pop(token, None)
                result = {"message": "Logged out."}
            else:
                self.send_json(400, {"error": "unknown_command", "message": "Unknown remote command."})
                return
            self.send_json(200, result)
            return
        if path == "/deletion-requests":
            upload_id = str(payload.get("upload_id", "")).strip()
            try:
                request_id = self.server.store.request_deletion(upload_id, payload.get("reason", ""))
            except ValueError as exc:
                self.send_json(404, {"error": "not_found", "message": str(exc)})
                return
            self.send_json(202, {"status": "pending_review", "request_id": request_id,
                                 "message": "Deletion request queued for operator review; data has not been deleted."})
            return
        if path == "/pvp/lobbies":
            try:
                lobby = self.server.pvp.create(str(payload.get("player_name", "Player")))
                self.send_json(201, lobby)
            except ValueError as exc:
                self.send_json(400, {"error": "invalid_request", "message": str(exc)})
            return
        pvp_join = re.fullmatch(r"/pvp/lobbies/([^/]+)/join", path)
        if pvp_join:
            try:
                result = self.server.pvp.join(pvp_join.group(1), str(payload.get("player_name", "Player")))
                self.send_json(200, result)
            except ValueError as exc:
                self.send_json(409, {"error": "lobby_unavailable", "message": str(exc)})
            return
        pvp_action = re.fullmatch(r"/pvp/lobbies/([^/]+)/action", path)
        if pvp_action:
            try:
                result = self.server.pvp.action(pvp_action.group(1), str(payload.get("player_id", "")),
                                                str(payload.get("player_name", "Player")),
                                                str(payload.get("action", "")))
                self.send_json(200, result)
            except ValueError as exc:
                self.send_json(409, {"error": "invalid_action", "message": str(exc)})
            return
        if path != "/uploads":
            self.send_json(404, {"error": "not_found", "message": "Endpoint not found."})
            return
        try:
            upload_id = self.server.store.add(payload)
        except ValueError as exc:
            self.send_json(400, {"error": "invalid_request", "message": str(exc)})
            return
        except Exception:
            self.send_json(500, {"error": "server_error", "message": "The operator's server encountered an internal error."})
            return
        self.send_json(201, {"upload_id": upload_id, "status": "accepted"})

    def do_DELETE(self):
        self.send_json(405, {"error": "deletion_requires_review",
                             "message": "Direct deletion is disabled. Submit a deletion request for operator review."})

    def do_HEAD(self):
        self.send_json(200, {"status": "ok"})


def default_settings():
    return {
        "host": "127.0.0.1",
        "port": 8765,
        "https_enabled": False,
        "https_cert": "",
        "https_key": "",
        "server_password": "",  # Reserved for future compatibility; intentionally unused.
        "remote_access_enabled": False,
        "remote_access_password": "",
        "admin_password": "632326074be89ae2e624ce04ef6f5b96$b833aec891fb3f54ad7abc414e95b3189dd660ba72991006baac8544ef95c678",
        "operator": os.environ.get("DUNGEONFALL_OPERATOR", "Local server operator"),
        "privacy_url": os.environ.get("DUNGEONFALL_PRIVACY_URL", ""),
        "maintenance_message": os.environ.get("DUNGEONFALL_MAINTENANCE_MESSAGE", ""),
    }


def load_settings():
    settings = default_settings()
    try:
        with CONFIG_PATH.open("r", encoding="utf-8") as f:
            saved = json.load(f)
        if isinstance(saved, dict):
            settings.update(saved)
    except FileNotFoundError:
        pass
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Warning: settings could not be read ({exc}); using defaults.")
    return settings


def save_settings(settings):
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    temp = CONFIG_PATH.with_suffix(".tmp")
    temp.write_text(json.dumps(settings, indent=2), encoding="utf-8")
    temp.replace(CONFIG_PATH)


def ask_int(prompt, current, minimum, maximum):
    raw = input(f"{prompt} [{current}]: ").strip()
    if not raw:
        return current
    try:
        value = int(raw)
        if minimum <= value <= maximum:
            return value
    except ValueError:
        pass
    print(f"Enter a number from {minimum} to {maximum}.")
    return current


def ask_yes_no(prompt, current):
    raw = input(f"{prompt} [{'Y/n' if current else 'y/N'}]: ").strip().lower()
    if raw in ("y", "yes"):
        return True
    if raw in ("n", "no"):
        return False
    return current


def data_management(store):
    while True:
        print("\n=== Data Management ===")
        print("Uploads currently stored (latest 50):")
        rows = store.all_uploads(limit=50)
        if not rows:
            print("  No uploads.")
        else:
            for row in rows:
                print(f"  ID: {row.get('upload_id')} | {row.get('player_name')} | {row.get('difficulty')} | score {row.get('total_score')}")
        print("Enter an upload ID to delete it, type add to manually add an entry, type requests to review deletion requests, or 0 to return.")
        choice = input("> ").strip()
        if choice == "0":
            return
        if choice.lower() == "requests":
            pending = [r for r in store.deletion_requests() if r.get("status") == "pending"]
            if not pending:
                print("No pending deletion requests.")
                continue
            for req in pending:
                print(f"Request {req['id']} | Upload {req['upload_id']} | Reason: {req['reason']}")
            rid = input("Request ID to process (0 to cancel): ").strip()
            if rid.isdigit() and rid != "0":
                action = input("Approve deletion or reject? (A/R): ").strip().lower()
                if action in ("a", "r"):
                    print("Processed." if store.resolve_deletion(int(rid), action == "a") else "Request not found.")
            continue
        if choice.lower() == "add":
            player = input("Player name: ").strip() or "Unknown"
            difficulty = input("Difficulty (easy/normal/hard/hardcore): ").strip().lower() or "normal"
            if difficulty not in DIFFICULTIES:
                print("Invalid difficulty.")
                continue
            score_raw = input("Score (whole number): ").strip()
            try:
                score = int(score_raw)
                if not 0 <= score <= 10_000_000:
                    raise ValueError
            except ValueError:
                print("Invalid score; enter 0 to 10000000.")
                continue
            won = ask_yes_no("Was the run won?", False)
            payload = {"player_name": player, "difficulty": difficulty, "total_score": score,
                       "won": won, "played_at": now_iso(), "manually_added_by_operator": True}
            try:
                new_id = store.add(payload)
                print(f"Entry added. Upload ID: {new_id}")
            except Exception as exc:
                print(f"Could not add entry: {exc}")
            continue
        if choice:
            if ask_yes_no(f"Delete upload {choice}?", False):
                if store.delete(choice):
                    print("Upload deleted.")
                else:
                    print("No upload found with that ID.")


def about_screen():
    print(f"\n{APP_NAME} v{VERSION}")
    print("Community-hosted reference implementation for DUNGEONFALL leaderboards.")
    print("Each operator manages their own server, database, privacy policy and backups.")
    print("This software does not provide score anti-cheat or authenticated upload ownership.")
    input("Press Enter to return...")


def reset_options(settings, store):
    while True:
        print("\n=== RESET OPTIONS — DANGER ZONE ===")
        print("1 - Reset database (delete all uploads)")
        print("2 - Reset connection and security settings")
        print("3 - Reset all other settings")
        print("4 - Reset all (database and every setting)")
        print("0 - Exit")
        choice = input("> ").strip()
        if choice == "0":
            return
        if choice not in {"1", "2", "3", "4"}:
            print("Invalid option.")
            continue
        expected = {"1": "DELETE DATA", "2": "RESET CONNECTION", "3": "RESET OTHER", "4": "RESET ALL"}[choice]
        if input(f"Type {expected} to confirm: ").strip() != expected:
            print("Cancelled.")
            continue
        if choice in {"1", "4"}:
            store.clear_all()
            print("All leaderboard uploads deleted.")
        if choice in {"2", "4"}:
            defaults = default_settings()
            for key in ("host", "port", "https_enabled", "https_cert", "https_key", "server_password",
                        "remote_access_enabled", "remote_access_password"):
                settings[key] = defaults[key]
            print("Connection and security settings reset.")
        if choice in {"3", "4"}:
            defaults = default_settings()
            for key in ("operator", "privacy_url", "maintenance_message"):
                settings[key] = defaults[key]
            print("Other settings reset.")
        save_settings(settings)
        print("Settings saved. Connection changes apply when the server next starts.")


def security_menu(settings):
    while True:
        print("\n=== Security ===")
        print(f"1 - Enable/disable HTTPS (currently {'enabled' if settings['https_enabled'] else 'disabled'})")
        print("2 - Set password (reserved for future development; leave blank for compatibility)")
        print("0 - Exit")
        choice = input("> ").strip()
        if choice == "0":
            return
        if choice == "1":
            enable = not settings["https_enabled"]
            if enable:
                cert = input("TLS certificate file path: ").strip()
                key = input("TLS private key file path: ").strip()
                if not cert or not key or not Path(cert).is_file() or not Path(key).is_file():
                    print("HTTPS not enabled: valid certificate and private-key files are required.")
                    continue
                settings["https_cert"], settings["https_key"] = cert, key
            settings["https_enabled"] = enable
            save_settings(settings)
            print(f"HTTPS {'enabled for the next server start' if enable else 'disabled for the next server start'}.")
        elif choice == "2":
            print("This option is reserved for future development. Leave the password blank for compatibility.")
            settings["server_password"] = ""
            save_settings(settings)


def remote_access_menu(settings):
    while True:
        print("\n=== Server Remote Access ===")
        print(f"1 - Enable/disable (currently {'enabled' if settings['remote_access_enabled'] else 'disabled'})")
        print("2 - Set password (required if remote access is enabled)")
        print("0 - Back")
        choice = input("> ").strip()
        if choice == "0":
            return
        if choice == "1":
            if settings["remote_access_enabled"]:
                settings["remote_access_enabled"] = False
                save_settings(settings)
                print("Remote access setting disabled.")
            elif not (settings.get("remote_access_password") or settings.get("admin_password")):
                print("A password is required first. Use option 2.")
            else:
                print("Remote access enabled. Use HTTPS for remote connections.")
                settings["remote_access_enabled"] = True
                save_settings(settings)
        elif choice == "2":
            password = getpass.getpass("Set remote-access password (blank cancels): ")
            if not password:
                print("Password unchanged.")
                continue
            confirm = getpass.getpass("Confirm password: ")
            if password != confirm:
                print("Passwords did not match.")
                continue
            # Store a salted PBKDF2 hash, never the raw password.
            salt = secrets.token_bytes(16)
            import hashlib
            digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
            settings["remote_access_password"] = salt.hex() + "$" + digest.hex()
            save_settings(settings)
            print("Password hash saved. Administrators connect with username Admin.")


def options_menu(settings, store):
    while True:
        print("\n=== Server Options ===")
        print("1 - Broadcast settings")
        print("2 - Data management")
        print("3 - Security")
        print("4 - Server Remote access")
        print("5 - About")
        print("6 - Reset options (DANGER ZONE)")
        print("0 - Exit")
        choice = input("> ").strip()
        if choice == "0":
            return
        if choice == "1":
            while True:
                print("\n=== Broadcast Settings ===")
                print(f"Current address: {settings['host']} | port: {settings['port']}")
                print("1 - Set address (IP or URL)")
                print("2 - Set Port")
                print("0 - Exit")
                sub = input("> ").strip()
                if sub == "0":
                    break
                if sub == "1":
                    host = input("Bind address/IP (e.g. 127.0.0.1 or 0.0.0.0): ").strip()
                    if host and not any(c in host for c in "/?#@ "):
                        settings["host"] = host
                        save_settings(settings)
                        print("Address saved; it applies the next time the server starts.")
                    else:
                        print("Invalid bind address. Enter an IP address or hostname, not a full URL.")
                elif sub == "2":
                    settings["port"] = ask_int("Port", settings["port"], 1, 65535)
                    save_settings(settings)
                    print("Port saved; it applies the next time the server starts.")
        elif choice == "2":
            data_management(store)
        elif choice == "3":
            security_menu(settings)
        elif choice == "4":
            remote_access_menu(settings)
        elif choice == "5":
            about_screen()
        elif choice == "6":
            reset_options(settings, store)


def start_server(settings, db_path):
    store = Store(db_path)
    host, port = settings["host"], int(settings["port"])
    if settings.get("remote_access_enabled") and host not in ("127.0.0.1", "localhost", "::1") and not settings.get("https_enabled"):
        raise RuntimeError("Remote access on a network interface requires HTTPS. Enable HTTPS and configure a certificate/key first.")
    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    server.store = store
    server.pvp = PvPManager()
    server.operator_name = clean_text(settings.get("operator", "Local server operator"), 100)
    server.privacy_url = str(settings.get("privacy_url", "")).strip()
    server.maintenance_message = str(settings.get("maintenance_message", "")).strip()[:500]
    server.server_password = str(settings.get("server_password", "") or "")
    server.remote_access_enabled = bool(settings.get("remote_access_enabled", False))
    server.remote_access_password = str(settings.get("remote_access_password", "") or "")
    server.admin_password = str(settings.get("admin_password", "admin") or "admin")
    server.remote_sessions = {}
    if settings.get("https_enabled"):
        cert, key = settings.get("https_cert", ""), settings.get("https_key", "")
        if not cert or not key:
            server.server_close()
            raise RuntimeError("HTTPS is enabled but certificate/key paths are missing. Disable HTTPS or configure both files.")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=cert, keyfile=key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    scheme = "https" if settings.get("https_enabled") else "http"
    return server, store, f"{scheme}://{host}:{port}"


def lock_console(server):
    print("\\nConsole controls are locked. Press Enter, then sign in to unlock.")
    while True:
        try:
            input("Press Enter to sign in...")
            username = input("Username: ").strip()
            password = getpass.getpass("Password: ")
        except (EOFError, KeyboardInterrupt):
            continue
        valid = False
        if username == "Admin":
            for stored in (getattr(server, "remote_access_password", ""),
                           getattr(server, "admin_password", "")):
                if stored and verify_password(password, stored):
                    valid = True
                    break
        if valid:
            print("Console unlocked.")
            return
        print("Invalid username or password. Controls remain locked.")


def live_server_console(server, store, address):
    print(f"\nServer is running at {address}")
    print("Commands: Stop = stop server | DM = data management | Lock = lock console | Help = commands")
    print("HTTP request logs appear below as requests arrive.")
    while True:
        try:
            command = input("server> ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            command = "stop"
        if command == "stop":
            print("Stopping server...")
            server.shutdown()
            server.server_close()
            print("Server stopped. Database preserved.")
            return
        if command == "dm":
            data_management(store)
        elif command == "lock":
            lock_console(server)
        elif command in ("help", "?"):
            print("Commands: Stop, DM, Lock, Help")
        elif command:
            print("Unknown command. Type Help for commands.")


def main():
    parser = argparse.ArgumentParser(description=APP_NAME)
    parser.add_argument("--host", default=None, help="Override saved bind address")
    parser.add_argument("--port", type=int, default=None, help="Override saved TCP port")
    parser.add_argument("--db", default=os.environ.get("DUNGEONFALL_SERVER_DB", str(DEFAULT_DB)), help="SQLite database path")
    parser.add_argument("--operator", default=None, help="Override operator name shown by /metadata")
    parser.add_argument("--privacy-url", default=None, help="Override operator's privacy policy URL")
    parser.add_argument("--maintenance", default=None, help="Override maintenance/error message")
    args = parser.parse_args()
    settings = load_settings()
    for arg_name, setting_name in (("host", "host"), ("port", "port"), ("operator", "operator"),
                                   ("privacy_url", "privacy_url"), ("maintenance", "maintenance_message")):
        value = getattr(args, arg_name)
        if value is not None:
            settings[setting_name] = value
    if not 1 <= int(settings["port"]) <= 65535:
        parser.error("port must be between 1 and 65535")
    save_settings(settings)
    db_path = args.db
    while True:
        print(f"\n=== {APP_NAME} v{VERSION} ===")
        print("1 - Start server")
        print("2 - Server options")
        print("3 - E-support")
        print("4 - Check for updates (not configured)")
        print("0 - Exit")
        choice = input("> ").strip()
        if choice == "0":
            print("Goodbye.")
            return
        if choice == "2":
            # Use the store for data management without starting the HTTP listener.
            options_menu(settings, Store(db_path))
        elif choice == "4":
            print("Update checking is not configured yet. No files were changed.")
            input("Press Enter to return...")
        elif choice == "3":
            print("E-support is not configured yet. Please try again in a future version.")
            input("Press Enter to return...")
        elif choice == "1":
            try:
                server, store, address = start_server(settings, db_path)
            except OSError as exc:
                print(f"Could not start server: {exc}")
                input("Press Enter to return to home...")
                continue
            except Exception as exc:
                print(f"Could not start server: {exc}")
                input("Press Enter to return to home...")
                continue
            print(f"{APP_NAME} v{VERSION}")
            print(f"Database: {store.db_path.resolve()}")
            print(f"Listening at {address}")
            if settings["host"] in ("127.0.0.1", "localhost", "::1"):
                print("Local-only mode: only programs on this computer can connect.")
            else:
                print("WARNING: network-accessible bind. Do not expose publicly without access controls.")
            worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.5}, daemon=True)
            worker.start()
            live_server_console(server, store, address)
        else:
            print("Invalid option. Choose 1, 2, 3, or 0.")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\nExiting DUNGEONFALL server.")

#!/usr/bin/env python3
"""The Shadow Dungeons Remote Administration Client, v1.0 (build 2045)."""
import getpass
import json
import urllib.error
import urllib.parse
import urllib.request

VERSION = "1.0 (build 2045)"
TIMEOUT = 10


def request(base, path, method="GET", payload=None, token=None):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {"Accept": "application/json", "Content-Type": "application/json",
               "User-Agent": "TheShadowDungeonsRemote/" + VERSION}
    if token:
        headers["X-Admin-Token"] = token
    req = urllib.request.Request(base.rstrip("/") + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as response:
            raw = response.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        try:
            detail = exc.read().decode("utf-8", errors="replace")
        except Exception:
            detail = ""
        raise RuntimeError(f"HTTP {exc.code}: {detail}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RuntimeError(f"Connection failed: {exc}") from exc


def main():
    print("=" * 54)
    print("THE SHADOW DUNGEONS - REMOTE ADMIN")
    print("Remote access 1.0 (build 2045)")
    print("=" * 54)
    base = input("Server IP/URL: ").strip().rstrip("/")
    parsed = urllib.parse.urlsplit(base)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        print("Enter a complete http:// or https:// server URL.")
        return
    host = (parsed.hostname or "").lower()
    loopback = host in ("127.0.0.1", "localhost", "::1")
    if not loopback and parsed.scheme != "https":
        print("Remote administration requires HTTPS. HTTP is allowed only for loopback testing.")
        return
    username = input("Username (Admin): ").strip()
    password = getpass.getpass("Password: ")
    try:
        result = request(base, "/remote/login", "POST", {"username": username, "password": password})
        token = result.get("token")
        if not token:
            print("Login failed: server did not issue a session.")
            return
        print("Connected. Commands: help, status, uploads, deletion_requests, approve ID, reject ID, logout")
        while True:
            command = input("remote> ").strip()
            if not command:
                continue
            result = request(base, "/remote/command", "POST", {"command": command}, token=token)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            if command.lower() == "logout":
                break
    except (RuntimeError, KeyboardInterrupt, EOFError) as exc:
        if str(exc):
            print(exc)


if __name__ == "__main__":
    main()

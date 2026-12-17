#!/usr/bin/env python3
"""Login Attempt Control System (single-user-at-a-time command line demo)."""
import argparse
import getpass
import hashlib
import hmac
import json
import math
import os
import sys
import time
from datetime import datetime
from pathlib import Path

ITERATIONS = 600_000
SALT_SIZE = 16
MAX_ATTEMPTS = 3
LOCK_SECONDS = 5 * 60

BAD_LOGIN = "Invalid username or password."


def hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITERATIONS)


def normalise(username: str) -> str:
    return username.strip().lower()


def format_duration(seconds: float) -> str:
    minutes, secs = divmod(math.ceil(seconds), 60)
    return f"{minutes} min {secs:02d} sec"


class LoginSystem:
    def __init__(self, folder=".", clock=time.time):
        folder = Path(folder)
        self.users_file = folder / "users.json"
        self.state_file = folder / "state.json"   # keeps locks across restarts
        self.log_file = folder / "login_attempts.log"
        self.clock = clock

    @staticmethod
    def _load(path: Path) -> dict:
        if not path.exists():
            return {}
        return json.loads(path.read_text(encoding="utf-8"))

    @staticmethod
    def _save(path: Path, data: dict) -> None:
        temp = path.with_suffix(".tmp")
        temp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.replace(temp, path)  # atomic: never leaves a half-written file

    def register(self, username: str, password: str) -> bool:
        username = normalise(username)
        users = self._load(self.users_file)
        if not username or not password or username in users:
            return False
        salt = os.urandom(SALT_SIZE)
        users[username] = {"salt": salt.hex(), "hash": hash_password(password, salt).hex()}
        self._save(self.users_file, users)
        return True

    def _log(self, username: str, success: bool, note: str = "") -> None:
        when = datetime.fromtimestamp(self.clock()).astimezone().isoformat(timespec="seconds")
        result = "SUCCESS" if success else "FAILURE"
        # repr() stops a username with newlines from forging extra log lines
        with self.log_file.open("a", encoding="utf-8") as log:
            log.write(f"{when} user={username!r} result={result} {note}".rstrip() + "\n")

    def login(self, username: str, password: str):
        """Return (success, message)."""
        username = normalise(username)
        state = self._load(self.state_file)
        entry = state.get(username, {"failures": 0, "locked_until": 0})
        now = self.clock()

        if now < entry["locked_until"]:
            self._log(username, False, "(locked)")
            left = format_duration(entry["locked_until"] - now)
            return False, f"Account locked. Try again in {left}."
        if entry["locked_until"]:  # lock has expired: start again
            entry = {"failures": 0, "locked_until": 0}

        user = self._load(self.users_file).get(username)
        # Unknown users get a dummy salt and hash, so they take the same work
        salt = bytes.fromhex(user["salt"]) if user else bytes(SALT_SIZE)
        expected = bytes.fromhex(user["hash"]) if user else bytes(32)
        matches = hmac.compare_digest(hash_password(password, salt), expected)

        if user and matches:
            state.pop(username, None)  # reset the counter
            self._save(self.state_file, state)
            self._log(username, True)
            return True, "Login successful."

        # Unknown usernames are counted and locked exactly like real ones
        entry["failures"] += 1
        message = BAD_LOGIN
        note = f"(attempt {entry['failures']}/{MAX_ATTEMPTS})"
        if entry["failures"] >= MAX_ATTEMPTS:
            entry["locked_until"] = now + LOCK_SECONDS
            message = (f"{BAD_LOGIN} Account locked for "
                       f"{format_duration(LOCK_SECONDS)}.")
            note += " (lock started)"
        state[username] = entry
        self._save(self.state_file, state)
        self._log(username, False, note)
        return False, message


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Login Attempt Control System")
    parser.add_argument("command", choices=["register", "login"])
    command = parser.parse_args(argv).command

    system = LoginSystem()
    username = input("Username: ")
    password = getpass.getpass("Password: ")

    if command == "register":
        if getpass.getpass("Confirm password: ") != password:
            print("Passwords do not match.")
            return 1
        if not system.register(username, password):
            print("Could not register. Check the username and password, or try another name.")
            return 1
        print("User registered.")
        return 0

    success, message = system.login(username, password)
    print(message)
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())

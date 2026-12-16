"""WIR - create (or reset) a dashboard user.

Run: python create_user.py
"""
import getpass

from werkzeug.security import generate_password_hash

import db

db.init()
username = input("Username: ").strip()
password = getpass.getpass("Password (typing is hidden): ")
if len(username) < 3 or len(password) < 8:
    raise SystemExit("Username needs 3+ characters and password 8+ characters.")
with db.connect() as conn:
    conn.execute("INSERT INTO users (username, password_hash) VALUES (?, ?) "
                 "ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash",
                 (username, generate_password_hash(password)))
print(f"User '{username}' saved.")

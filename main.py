import hashlib
import hmac #Hash-based Message Authentication Code
import os
import duckdb

DB_FILE = "users.db"


def get_connection() -> duckdb.DuckDBPyConnection:
    con = duckdb.connect(DB_FILE)
    con.execute("""
        CREATE TABLE IF NOT EXISTS users (
            user_id       TEXT PRIMARY KEY,
            salt          BLOB NOT NULL,
            password_hash BLOB NOT NULL
        )
    """)
    return con


def hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac(
        hash_name="sha256",
        password=password.encode("utf-8"),
        salt=salt,
        iterations=600_000,
    )


def add_user(con: duckdb.DuckDBPyConnection) -> None:
    user_id  = input("  Enter user ID   : ").strip()
    password = input("  Enter password  : ").strip()

    if not user_id or not password:
        print("  [!] User ID and password cannot be empty.\n")
        return

    existing = con.execute(
        "SELECT user_id FROM users WHERE user_id = ?", [user_id]
    ).fetchone()

    if existing:
        print(f"  [!] User '{user_id}' already exists.\n")
        return

    salt          = os.urandom(32)
    password_hash = hash_password(password, salt)

    con.execute(
        "INSERT INTO users (user_id, salt, password_hash) VALUES (?, ?, ?)",
        [user_id, salt, password_hash],
    )
    print(f"  [+] User '{user_id}' added successfully.\n")
    print(f"  salt is  '{salt}'...")
    print(f"  hash is  '{password_hash}'...")


def login(con: duckdb.DuckDBPyConnection) -> None:
    user_id  = input("  Enter user ID   : ").strip()
    password = input("  Enter password  : ").strip()

    row = con.execute(
        "SELECT salt, password_hash FROM users WHERE user_id = ?", [user_id]
    ).fetchone()
    print(f"  row is  '{row}'...")

    if row is None:
        print("  denied\n")
        return

    stored_salt, stored_hash = bytes(row[0]), bytes(row[1])
    attempt_hash = hash_password(password, stored_salt)

    if hmac.compare_digest(attempt_hash, stored_hash):
        print("  successful login\n")
    else:
        print("  denied\n")


def main() -> None:
    con = get_connection()

    while True:
        print("----------------------------------------")
        print("  1  Add user")
        print("  2  Log in")
        print("  q  Quit")
        print("----------------------------------------")
        choice = input("  Select option: ").strip().lower()

        if choice == "1":
            add_user(con)
        elif choice == "2":
            login(con)
        elif choice == "q":
            print("  Goodbye.")
            break
        else:
            print("  [!] Invalid option. Enter 1, 2, or q.\n")

    con.close()


if __name__ == "__main__":
    main()

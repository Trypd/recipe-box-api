import sqlite3

from security import hash_password

DB_PATH = "recipes.db"


def main():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    username = "alice"
    email = "alice@example.com"
    plain_password = "not-a-real-password"

    password_hash = hash_password(plain_password)

    cur.execute(
        """
        INSERT INTO users (username, email, password_hash)
        VALUES (?, ?, ?)
        """,
        (username, email, password_hash),
    )

    conn.commit()
    conn.close()


if __name__ == "__main__":
    main()

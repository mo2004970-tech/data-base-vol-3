import sys

from database import DB_PATH, TABLES, DatabaseError, fetch_all, init_database


def main():
    try:
        init_database()
        rows = fetch_all("SELECT name FROM sqlite_master WHERE type = ?", ("table",))
    except DatabaseError as exc:
        print(f"Initialization failed: {exc}")
        return 1

    existing = {row["name"] for row in rows}
    for table in TABLES:
        print(f"{'OK     ' if table in existing else 'MISSING'}  {table}")

    print(f"\nDatabase: {DB_PATH}")
    return 0 if set(TABLES) <= existing else 1


if __name__ == "__main__":
    sys.exit(main())

import sys
import database as db
from security_utils import hash_password


USERS = [
    ("admin", "18gghbcd", "Ahmed Ali", "admin@example.com", "Admin"),
    ("employee1", "99jjmmcd", "Mona Hassan", "mona@example.com", "Employee"),
    ("employee2", "77mmllcd", "Omar Samy", "omar@example.com", "Employee"),
    ("employee3", "nn88ppcd", "Sara Khaled", "sara@example.com", "Employee"),
]


def main():
    try:
        db.init_database()
    except db.DatabaseError as exc:
        print(f"Database error: {exc}")
        return 1

    for username, password, full_name, email, role in USERS:
        try:
            user_id = db.create_user(username, hash_password(password),
                                     full_name, email.lower(), role)
            print(f"OK {username:<12} {role:<9} user_id={user_id}")
        except (ValueError, db.DatabaseError) as exc:
            print(f"SKIPPED {username:<12} {exc}")
    return 0


if __name__ == "__main__":
    sys.exit(main())


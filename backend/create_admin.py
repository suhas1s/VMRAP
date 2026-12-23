import getpass
import os

from app import app, create_user, initialize_database


def main():
    initialize_database(app)
    with app.app_context():
        username = os.getenv("ADMIN_USERNAME") or input("Admin username [admin]: ").strip() or "admin"
        password = os.getenv("ADMIN_PASSWORD") or getpass.getpass("Admin password: ")
        if len(password) < 12:
            raise SystemExit("Password must be at least 12 characters long.")
        create_user(username=username, password=password, role="admin")


if __name__ == "__main__":
    main()

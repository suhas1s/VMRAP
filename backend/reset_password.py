import getpass
import re

from sqlalchemy import func
from werkzeug.security import generate_password_hash

from app import User, app, db, initialize_database


def main():
    initialize_database(app)
    username = input("Username [admin]: ").strip() or "admin"
    password = getpass.getpass("New password: ")
    confirmation = getpass.getpass("Confirm new password: ")

    if password != confirmation:
        raise SystemExit("Passwords do not match.")
    if not (
        len(password) >= 12
        and re.search(r"[a-z]", password)
        and re.search(r"[A-Z]", password)
        and re.search(r"\d", password)
        and re.search(r"[^A-Za-z0-9]", password)
    ):
        raise SystemExit(
            "Use 12+ characters with uppercase, lowercase, a number, and a symbol."
        )

    with app.app_context():
        user = User.query.filter(
            func.lower(User.username) == username.lower()
        ).first()
        if user is None:
            raise SystemExit(f"User '{username}' was not found.")

        user.password_hash = generate_password_hash(password)
        user.auth_version += 1
        db.session.commit()

    print("Password reset. Sign in with the new password.")


if __name__ == "__main__":
    main()

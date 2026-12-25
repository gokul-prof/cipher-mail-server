
import sys
from pathlib import Path
from getpass import getpass

# Add backend folder to Python path
PROJECT_ROOT = Path(__file__).resolve().parent
BACKEND_DIR = PROJECT_ROOT / "backend"
sys.path.insert(0, str(BACKEND_DIR))

from sqlalchemy import select

from app.database import SessionLocal
from app.models import User
from app.security.passwords import hash_secret, verify_secret


ADMIN_EMAIL = "admin@example.com"


def main():
    print("\n=== Cipher Mail Server Admin Password Reset ===")

    email = input("Confirm Admin Email: ").strip().lower()

    if email != ADMIN_EMAIL:
        print("Error: Admin email does not match.")
        return

    password = getpass("Enter New Admin Password: ")
    confirm_password = getpass("Confirm New Admin Password: ")

    if len(password) < 8:
        print("Error: Password must contain at least 8 characters.")
        return

    if password != confirm_password:
        print("Error: Passwords do not match.")
        return

    db = SessionLocal()

    try:
        user = db.execute(
            select(User).where(User.email == ADMIN_EMAIL)
        ).scalar_one_or_none()

        if not user:
            print("Error: Admin account not found.")
            return

        if user.status != "active":
            print("Error: Admin account is not active.")
            return

        new_hash = hash_secret(password)

        user.password_hash = new_hash
        user.failed_attempts = 0
        user.locked_until = None

        db.commit()

        if not verify_secret(user.password_hash, password):
            print("Error: Password verification failed.")
            return

        print("\nSUCCESS: Admin password reset completed.")
        print("Email:", ADMIN_EMAIL)
        print("Account status:", user.status)

    except Exception as error:
        db.rollback()
        print("Reset failed:", str(error))

    finally:
        db.close()


if __name__ == "__main__":
    main()

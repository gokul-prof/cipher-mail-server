
import sys
from pathlib import Path
from getpass import getpass

PROJECT_ROOT = Path(__file__).resolve().parent
BACKEND_DIR = PROJECT_ROOT / "backend"
sys.path.insert(0, str(BACKEND_DIR))

from sqlalchemy import select
from app.database import SessionLocal
from app.models import Organization
from app.config import settings
from app.security.passwords import hash_secret, verify_secret
from app.services.audit_service import append_audit


def main():
    print("\n=== Organization Access Code Update ===")

    new_code = getpass("Enter new Organization Access Code: ")
    confirm_code = getpass("Confirm Organization Access Code: ")

    if len(new_code) < 8:
        print("ERROR: Access Code must contain at least 8 characters.")
        return

    if new_code != confirm_code:
        print("ERROR: Access codes do not match.")
        return

    db = SessionLocal()

    try:
        org = db.execute(
            select(Organization).where(
                Organization.code == settings.seed_org_code
            )
        ).scalar_one_or_none()

        if not org:
            print("ERROR: Organization not found.")
            return

        org.access_code_hash = hash_secret(new_code)

        append_audit(
            db,
            "organization.access_code_updated",
            organization_id=org.id,
            details={"organization_code": org.code},
        )

        db.commit()

        if verify_secret(org.access_code_hash, new_code):
            print("\nSUCCESS: Organization Access Code updated.")
            print("Organization:", org.name)
            print("Verification: Passed")
        else:
            print("ERROR: Verification failed.")

    except Exception as error:
        db.rollback()
        print("Update failed:", str(error))

    finally:
        db.close()


if __name__ == "__main__":
    main()

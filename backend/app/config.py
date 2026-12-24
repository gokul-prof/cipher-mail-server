
"""Application settings."""
import os
import secrets
from pathlib import Path
from dotenv import load_dotenv

# Resolve project root correctly for local and Vercel environments.
if os.getenv("VERCEL") == "1":
    PROJECT_ROOT = Path(__file__).resolve().parents[1]
else:
    PROJECT_ROOT = Path(__file__).resolve().parents[2]

# Load .env from project root (local development).
load_dotenv(PROJECT_ROOT / ".env")


class Settings:
    def __init__(self):
        self.project_root = PROJECT_ROOT

        # Vercel has a read-only filesystem except /tmp.
        default_storage = (
            "/tmp/cipher-mail-storage"
            if os.getenv("VERCEL") == "1"
            else str(PROJECT_ROOT / "storage")
        )

        self.storage_dir = Path(
            os.getenv("CIPHER_STORAGE_DIR", default_storage)
        ).resolve()

        self.attachments_dir = self.storage_dir / "attachments"

        # Frontend directory
        self.frontend_dir = PROJECT_ROOT / "frontend"

        self.storage_dir.mkdir(parents=True, exist_ok=True)
        self.attachments_dir.mkdir(parents=True, exist_ok=True)

        # Database configuration
        self.database_url = os.getenv(
            "CIPHER_DATABASE_URL",
            f"sqlite:///{(self.storage_dir / 'cipher_mail.db').as_posix()}"
        )

        # TiDB SSL CA certificate absolute path
        self.db_ssl_ca = os.getenv("CIPHER_DB_SSL_CA")

        if self.db_ssl_ca:
            ca_path = Path(self.db_ssl_ca)

            if not ca_path.is_absolute():
                ca_path = PROJECT_ROOT / ca_path

            self.db_ssl_ca = str(ca_path.resolve())

        self.host = os.getenv("CIPHER_HOST", "127.0.0.1")
        self.port = int(os.getenv("CIPHER_PORT", "8000"))
        self.enable_docs = os.getenv("CIPHER_ENABLE_DOCS", "0") == "1"

        # Organization configuration
        self.seed_org_name = os.getenv(
            "CIPHER_SEED_ORG_NAME", "Demo Organization"
        )
        self.seed_org_code = os.getenv(
            "CIPHER_SEED_ORG_CODE", "DEMO"
        )
        self.seed_org_access_code = os.getenv(
            "CIPHER_SEED_ORG_ACCESS_CODE"
        )

        # Admin configuration
        self.seed_admin_email = os.getenv(
            "CIPHER_SEED_ADMIN_EMAIL", "admin@demo.local"
        )
        self.seed_admin_password = os.getenv(
            "CIPHER_SEED_ADMIN_PASSWORD"
        )

        # Session and security settings
        self.session_ttl_hours = int(
            os.getenv("CIPHER_SESSION_TTL_HOURS", "12")
        )
        self.vault_unlock_minutes = int(
            os.getenv("CIPHER_VAULT_UNLOCK_MINUTES", "15")
        )
        self.max_failed_login_attempts = int(
            os.getenv("CIPHER_MAX_FAILED_LOGINS", "5")
        )
        self.lockout_minutes = int(
            os.getenv("CIPHER_LOCKOUT_MINUTES", "15")
        )

        # Attachment settings
        self.max_attachment_bytes = 10 * 1024 * 1024

        self.allowed_attachment_extensions = {
            ".txt", ".md", ".csv", ".json", ".pdf",
            ".png", ".jpg", ".jpeg", ".gif", ".webp",
            ".doc", ".docx", ".xls", ".xlsx",
            ".ppt", ".pptx", ".zip",
        }

        self.blocked_attachment_extensions = {
            ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
            ".js", ".jse", ".msi", ".dll", ".scr", ".hta",
            ".com", ".pif", ".sh", ".jar",
        }

        # Application secret key
        self.secret_key = self._load_secret_key()

    def _load_secret_key(self):
        env = os.getenv("CIPHER_SECRET_KEY")

        if env:
            return env

        path = self.storage_dir / ".dev_secret"

        if path.exists():
            return path.read_text(encoding="utf-8").strip()

        key = secrets.token_hex(32)
        path.write_text(key, encoding="utf-8")
        return key


settings = Settings()

"""Application settings. Safe local-development defaults; override with environment variables."""
import os
import secrets
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class Settings:
    def __init__(self) -> None:
        self.project_root = PROJECT_ROOT
        self.storage_dir = Path(os.getenv("CIPHER_STORAGE_DIR", PROJECT_ROOT / "storage")).resolve()
        self.attachments_dir = self.storage_dir / "attachments"
        self.frontend_dir = PROJECT_ROOT / "frontend"
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        self.attachments_dir.mkdir(parents=True, exist_ok=True)

        self.database_url = os.getenv(
            "CIPHER_DATABASE_URL", f"sqlite:///{(self.storage_dir / 'cipher_mail.db').as_posix()}"
        )
        self.host = "127.0.0.1"  # localhost only - never bind to 0.0.0.0
        self.port = int(os.getenv("CIPHER_PORT", "8000"))
        self.enable_docs = os.getenv("CIPHER_ENABLE_DOCS", "0") == "1"

        # Demo organization seeded on first run
        self.seed_org_name = os.getenv("CIPHER_SEED_ORG_NAME", "Demo Organization")
        self.seed_org_code = os.getenv("CIPHER_SEED_ORG_CODE", "DEMO")
        self.seed_org_access_code = os.getenv("CIPHER_SEED_ORG_ACCESS_CODE")  # random if unset
        self.seed_admin_email = os.getenv("CIPHER_SEED_ADMIN_EMAIL", "admin@demo.local")
        self.seed_admin_password = os.getenv("CIPHER_SEED_ADMIN_PASSWORD")  # random if unset

        self.session_ttl_hours = int(os.getenv("CIPHER_SESSION_TTL_HOURS", "12"))
        self.vault_unlock_minutes = int(os.getenv("CIPHER_VAULT_UNLOCK_MINUTES", "15"))
        self.max_failed_login_attempts = int(os.getenv("CIPHER_MAX_FAILED_LOGINS", "5"))
        self.lockout_minutes = int(os.getenv("CIPHER_LOCKOUT_MINUTES", "15"))

        self.max_attachment_bytes = 10 * 1024 * 1024
        self.allowed_attachment_extensions = {
            ".txt", ".md", ".csv", ".json", ".pdf",
            ".png", ".jpg", ".jpeg", ".gif", ".webp",
            ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".zip",
        }
        self.blocked_attachment_extensions = {
            ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
            ".msi", ".dll", ".scr", ".hta", ".com", ".pif", ".sh", ".jar",
        }
        self.secret_key = self._load_secret_key()

    def _load_secret_key(self) -> str:
        """Env var wins; otherwise a random key is generated once and kept in storage/ (never in source)."""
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

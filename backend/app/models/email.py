from datetime import datetime

from sqlalchemy import Boolean, CheckConstraint, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.utils.time import utcnow


class Email(Base):
    """Server stores ONLY ciphertext. Subject + body live inside the encrypted envelope."""

    __tablename__ = "emails"
    __table_args__ = (
        CheckConstraint("priority IN ('critical','important','normal')", name="ck_email_priority"),
        CheckConstraint("status IN ('draft','sent')", name="ck_email_status"),
        CheckConstraint("burn_mode IN ('none','one_time','expiry')", name="ck_email_burn_mode"),
        CheckConstraint("sender_folder IN ('sent','drafts','archived','trash')", name="ck_email_sender_folder"),
        Index("ix_emails_org_sender", "organization_id", "sender_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="RESTRICT"), index=True)
    sender_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"), index=True)
    ciphertext: Mapped[str] = mapped_column(Text)  # base64 AES-256-GCM output
    nonce: Mapped[str] = mapped_column(String(64))  # base64 96-bit IV
    ciphertext_sha256: Mapped[str] = mapped_column(String(64))
    sender_wrapped_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    sender_ephemeral_public_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    sender_wrap_nonce: Mapped[str | None] = mapped_column(String(64), nullable=True)
    priority: Mapped[str] = mapped_column(String(20), default="normal")
    is_confidential: Mapped[bool] = mapped_column(Boolean, default=False)
    burn_mode: Mapped[str] = mapped_column(String(20), default="none")
    burn_expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    burn_revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(20), default="draft")
    sender_folder: Mapped[str] = mapped_column(String(20), default="drafts")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    sent_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class Recipient(Base):
    __tablename__ = "recipients"
    __table_args__ = (
        UniqueConstraint("email_id", "recipient_id", name="uq_recipient_email_user"),
        CheckConstraint("folder IN ('inbox','archived','trash')", name="ck_recipient_folder"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    email_id: Mapped[int] = mapped_column(ForeignKey("emails.id", ondelete="CASCADE"), index=True)
    recipient_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"), index=True)
    wrapped_key: Mapped[str] = mapped_column(Text)  # content key wrapped for this recipient (client-side)
    ephemeral_public_key: Mapped[str] = mapped_column(Text)  # sender's ephemeral X25519 public key
    wrap_nonce: Mapped[str] = mapped_column(String(64))
    folder: Mapped[str] = mapped_column(String(20), default="inbox")
    burn_consumed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Attachment(Base):
    __tablename__ = "attachments"

    id: Mapped[int] = mapped_column(primary_key=True)
    email_id: Mapped[int] = mapped_column(ForeignKey("emails.id", ondelete="CASCADE"), index=True)
    safe_filename: Mapped[str] = mapped_column(String(255))
    content_type: Mapped[str] = mapped_column(String(100))
    size_bytes: Mapped[int] = mapped_column(Integer)
    nonce: Mapped[str | None] = mapped_column(String(64), nullable=True)  # base64 AES-256-GCM IV
    storage_name: Mapped[str] = mapped_column(String(64), unique=True)  # random name inside storage/attachments
    sha256: Mapped[str] = mapped_column(String(64))  # hash of the stored (encrypted) blob
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class EmailSignature(Base):
    __tablename__ = "email_signatures"

    id: Mapped[int] = mapped_column(primary_key=True)
    email_id: Mapped[int] = mapped_column(ForeignKey("emails.id", ondelete="CASCADE"), unique=True)
    signer_key_id: Mapped[int] = mapped_column(ForeignKey("user_keys.id", ondelete="RESTRICT"))
    signature: Mapped[str] = mapped_column(Text)  # base64 Ed25519 signature
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class DeliveryTracking(Base):
    __tablename__ = "delivery_tracking"
    __table_args__ = (
        UniqueConstraint("email_id", "recipient_id", name="uq_delivery_email_user"),
        CheckConstraint("status IN ('queued','delivered','failed')", name="ck_delivery_status"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    email_id: Mapped[int] = mapped_column(ForeignKey("emails.id", ondelete="CASCADE"), index=True)
    recipient_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    status: Mapped[str] = mapped_column(String(20), default="queued")
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class ReadTracking(Base):
    __tablename__ = "read_tracking"
    __table_args__ = (UniqueConstraint("email_id", "recipient_id", name="uq_read_email_user"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    email_id: Mapped[int] = mapped_column(ForeignKey("emails.id", ondelete="CASCADE"), index=True)
    recipient_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    first_read_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    read_count: Mapped[int] = mapped_column(Integer, default=1)


class Acknowledgement(Base):
    __tablename__ = "acknowledgements"
    __table_args__ = (UniqueConstraint("email_id", "recipient_id", name="uq_ack_email_user"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    email_id: Mapped[int] = mapped_column(ForeignKey("emails.id", ondelete="CASCADE"), index=True)
    recipient_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    acknowledged_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

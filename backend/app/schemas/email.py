from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class RecipientEnvelope(BaseModel):
    recipient_id: int
    wrapped_key: str = Field(min_length=8, max_length=4096)
    ephemeral_public_key: str = Field(min_length=16, max_length=512)
    wrap_nonce: str = Field(min_length=8, max_length=64)


class EmailCreateRequest(BaseModel):
    status: Literal["draft", "sent"] = "sent"
    ciphertext: str = Field(min_length=1, max_length=4_000_000)
    nonce: str = Field(min_length=8, max_length=64)
    ciphertext_sha256: str = Field(min_length=64, max_length=64)
    sender_wrapped_key: str | None = Field(default=None, max_length=4096)
    sender_ephemeral_public_key: str | None = Field(default=None, max_length=512)
    sender_wrap_nonce: str | None = Field(default=None, max_length=64)
    priority: Literal["critical", "important", "normal"] = "normal"
    is_confidential: bool = False
    sensitive_detected: bool = False
    sensitive_acknowledged: bool = False
    burn_mode: Literal["none", "one_time", "expiry"] = "none"
    burn_expires_at: datetime | None = None
    recipients: list[RecipientEnvelope] = Field(default_factory=list)
    signature: str | None = Field(default=None, max_length=1024)
    signer_key_id: int | None = None


class EmailUpdateRequest(EmailCreateRequest):
    pass


class EmailFolderRequest(BaseModel):
    folder: Literal["inbox", "sent", "drafts", "archived", "trash"]

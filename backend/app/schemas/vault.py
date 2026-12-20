from typing import Literal

from pydantic import BaseModel, Field


class VaultPassphraseSetupRequest(BaseModel):
    passphrase: str = Field(min_length=8, max_length=128)


class VaultUnlockRequest(BaseModel):
    passphrase: str = Field(min_length=1, max_length=128)


class VaultItemCreateRequest(BaseModel):
    item_type: Literal["email", "attachment", "note"] = "note"
    ciphertext: str = Field(min_length=1, max_length=4_000_000)
    nonce: str = Field(min_length=8, max_length=64)
    sha256: str = Field(min_length=64, max_length=64)


class VaultEmergencyLockRequest(BaseModel):
    reason: str = Field(min_length=3, max_length=255)


class VaultEmergencyUnlockRequest(BaseModel):
    admin_password: str = Field(min_length=1, max_length=128)
    reason: str = Field(min_length=3, max_length=255)

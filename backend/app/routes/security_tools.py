"""Security analysis endpoints including Shannon entropy measurement."""
import base64
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from app.security.dependencies import AuthContext, get_auth_context
from app.security.entropy import calculate_shannon_entropy

router = APIRouter(prefix="/api/security", tags=["security"])


class EntropyRequest(BaseModel):
    encoding: Literal["base64", "hex", "utf8"] = "base64"
    sample: str = Field(min_length=1, max_length=200000)


@router.post("/entropy")
def analyze_entropy(payload: EntropyRequest, _ctx: AuthContext = Depends(get_auth_context)):
    try:
        if payload.encoding == "base64":
            raw = base64.b64decode(payload.sample.strip(), validate=True)
        elif payload.encoding == "hex":
            raw = bytes.fromhex(payload.sample.strip())
        else:
            raw = payload.sample.encode("utf-8")
    except Exception:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid encoded sample")

    return calculate_shannon_entropy(raw)

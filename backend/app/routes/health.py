from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.database import get_db

router = APIRouter(prefix="/api", tags=["system"])


@router.get("/health")
def health(db: Session = Depends(get_db)):
    """Public liveness probe. Reveals nothing about organizations, users or audit state."""
    db.execute(text("SELECT 1"))
    return {"status": "ok", "database": "connected"}

from typing import Literal

from pydantic import BaseModel, Field


class AdminUserUpdateRequest(BaseModel):
    department_code: str | None = Field(default=None, min_length=2, max_length=32)
    role_name: Literal["super_admin", "org_admin", "dept_admin", "employee"] | None = None
    status: Literal["pending", "approved", "active", "rejected", "suspended", "disabled"] | None = None


class AlertResolveRequest(BaseModel):
    status: Literal["acknowledged", "resolved"] = "resolved"


class OrgCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    code: str = Field(min_length=2, max_length=32)
    access_code: str | None = Field(default=None, min_length=6, max_length=64)

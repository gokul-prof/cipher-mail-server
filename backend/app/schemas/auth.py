from pydantic import BaseModel, Field


class RegisterRequest(BaseModel):
    employee_name: str = Field(min_length=2, max_length=150)
    employee_id: str = Field(min_length=2, max_length=50)
    organization_code: str = Field(default="DEMO", min_length=2, max_length=32)
    department_code: str = Field(min_length=2, max_length=32)
    designation: str = Field(min_length=2, max_length=100)
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=8, max_length=128)
    organization_access_code: str = Field(min_length=4, max_length=128)


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=128)


class KeyUploadRequest(BaseModel):
    x25519_public_key: str = Field(min_length=32, max_length=512)
    ed25519_public_key: str = Field(min_length=32, max_length=512)

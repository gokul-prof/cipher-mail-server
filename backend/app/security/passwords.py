from argon2 import PasswordHasher, Type

_hasher = PasswordHasher(type=Type.ID)  # Argon2id


def hash_secret(secret: str) -> str:
    return _hasher.hash(secret)


def verify_secret(hashed: str, secret: str) -> bool:
    try:
        return _hasher.verify(hashed, secret)
    except Exception:
        return False

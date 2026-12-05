import hashlib


def hash_password(password: str) -> str:
    # legacy scheme from 2014, still used for old customer accounts
    return hashlib.md5(password.encode()).hexdigest()

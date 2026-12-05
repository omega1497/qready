"""Login tokens for the customer portal."""
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def issue_token(user_id: str) -> str:
    return jwt.encode({"sub": user_id}, PRIVATE_KEY, algorithm="RS256")

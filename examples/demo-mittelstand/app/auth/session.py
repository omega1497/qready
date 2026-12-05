from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

server_key = ec.generate_private_key(ec.SECP256R1())


def derive_session_key(peer_public_key):
    shared = server_key.exchange(ec.ECDH(), peer_public_key)
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"session").derive(shared)

from Crypto.Cipher import DES3

def encrypt_export(key: bytes, data: bytes) -> bytes:
    return DES3.new(key, DES3.MODE_ECB).encrypt(data)

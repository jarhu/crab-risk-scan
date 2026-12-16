import hashlib


def derive_key(password):
    return hashlib.pbkdf2_hmac("sha256", password, b"static-salt", 600_000)

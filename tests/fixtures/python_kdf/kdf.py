import hashlib
import hashlib as hl
import os
from hashlib import pbkdf2_hmac as derive
from hashlib import scrypt

import bcrypt
import bcrypt as bc
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf import pbkdf2
from cryptography.hazmat.primitives.kdf import scrypt as kdf_scrypt
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MODULE_SALT = b"module-salt"


def fixed(password):
    hashlib.pbkdf2_hmac("sha256", password, b"static-salt", 600_000)
    hashlib.pbkdf2_hmac("sha256", password, salt=b"static-salt", iterations=600_000)
    hl.pbkdf2_hmac("sha256", password, "text-salt".encode(), 600_000)
    derive("sha256", password, rb"raw-salt", 600_000)
    hashlib.pbkdf2_hmac(
        "sha256",
        password,
        (b"split-"
         b"salt"),
        600_000,
    )
    scrypt(password, salt=b"static-salt", n=2**14, r=8, p=1)
    bcrypt.hashpw(password, b"$2b$12$abcdefghijklmnopqrstuu")
    bc.hashpw(password, salt=b"$2b$12$abcdefghijklmnopqrstuu")
    PBKDF2HMAC(hashes.SHA256(), 32, b"static-salt", 600_000)
    pbkdf2.PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=b"static-salt", iterations=600_000)
    Scrypt(b"static-salt", 32, 2**14, 8, 1)
    kdf_scrypt.Scrypt(length=32, salt=b"static-salt", n=2**14, r=8, p=1)
    hashlib.pbkdf2_hmac("sha256", password, 'text-salt', 600_000)


def generated_or_supplied(password, salt, settings):
    hashlib.pbkdf2_hmac("sha256", password, os.urandom(16), 600_000)
    hashlib.pbkdf2_hmac("sha256", password, salt, 600_000)
    hashlib.pbkdf2_hmac("sha256", password, MODULE_SALT, 600_000)
    hashlib.pbkdf2_hmac("sha256", password, settings["salt"], 600_000)
    hashlib.pbkdf2_hmac("sha256", password, f"user-{salt}".encode(), 600_000)
    hashlib.pbkdf2_hmac("sha256", password, salt + b"pepper", 600_000)
    hashlib.pbkdf2_hmac(salt=salt, password=password, hash_name="sha256", iterations=600_000)
    hashlib.scrypt(b"literal-password", salt=salt, n=2**14, r=8, p=1)
    bcrypt.hashpw(password, bcrypt.gensalt())
    bcrypt.hashpw(salt=salt, password=b"literal-password")
    bcrypt.checkpw(password, b"$2b$12$abcdefghijklmnopqrstuu")
    PBKDF2HMAC(hashes.SHA256(), 32, os.urandom(16), 600_000)
    Scrypt(salt=salt, length=32, n=2**14, r=8, p=1)


def lookalike(password, store):
    store.pbkdf2_hmac("sha256", password, b"static-salt", 600_000)
    store.hashpw(password, b"static-salt")

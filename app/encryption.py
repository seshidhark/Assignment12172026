import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"SFSD1"      # format/version marker, also used as authenticated data
SALT_LEN = 16
NONCE_LEN = 12
TAG_LEN = 16


class DecryptionError(Exception):
    """Wrong password, or the stored file was damaged / tampered with."""


def _derive_key(password: str, salt: bytes) -> bytes:
    # scrypt is deliberately slow + memory hard: makes password guessing expensive
    return Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1).derive(password.encode("utf-8"))


def encrypt_bytes(data: bytes, password: str) -> bytes:
    salt, nonce = os.urandom(SALT_LEN), os.urandom(NONCE_LEN)
    ciphertext = AESGCM(_derive_key(password, salt)).encrypt(nonce, data, MAGIC)
    return MAGIC + salt + nonce + ciphertext


def unlock(blob: bytes, password: str):
    key = _derive_key(password, blob[len(MAGIC):len(MAGIC) + SALT_LEN])
    return decrypt_with_key(blob, key), key


def decrypt_bytes(blob: bytes, password: str) -> bytes:
    return unlock(blob, password)[0]


def decrypt_with_key(blob: bytes, key: bytes) -> bytes:
    header = len(MAGIC) + SALT_LEN + NONCE_LEN
    if not blob.startswith(MAGIC) or len(blob) < header + TAG_LEN:
        raise DecryptionError("Not a valid encrypted file")
    nonce = blob[len(MAGIC) + SALT_LEN:header]
    try:
        return AESGCM(key).decrypt(nonce, blob[header:], MAGIC)
    except InvalidTag as exc:
        raise DecryptionError("Wrong password or the file was modified") from exc

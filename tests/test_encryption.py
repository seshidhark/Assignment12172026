import pytest

from app.encryption import DecryptionError, decrypt_bytes, encrypt_bytes


def test_roundtrip():
    assert decrypt_bytes(encrypt_bytes(b"data", "password1"), "password1") == b"data"


def test_wrong_password_rejected():
    with pytest.raises(DecryptionError):
        decrypt_bytes(encrypt_bytes(b"data", "password1"), "password2")


def test_tampering_detected():
    blob = bytearray(encrypt_bytes(b"data", "password1"))
    blob[-1] ^= 1
    with pytest.raises(DecryptionError):
        decrypt_bytes(bytes(blob), "password1")


def test_same_input_gives_different_ciphertext():
    assert encrypt_bytes(b"data", "password1") != encrypt_bytes(b"data", "password1")

"""Гібридне шифрування: AES-256-GCM + RSA-OAEP-SHA256."""
import json, os
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .asymmetric import rsa_encrypt_bytes, rsa_decrypt_bytes

MAGIC = b'PR34HYB1'


def encrypt_file(public_key_path: str, source: str, destination: str) -> None:
    data = Path(source).read_bytes()
    aes_key, nonce = AESGCM.generate_key(bit_length=256), os.urandom(12)
    wrapped_key = rsa_encrypt_bytes(public_key_path, aes_key)
    aad = MAGIC
    ciphertext = AESGCM(aes_key).encrypt(nonce, data, aad)
    header = MAGIC + len(wrapped_key).to_bytes(2, 'big') + nonce + wrapped_key
    Path(destination).parent.mkdir(parents=True, exist_ok=True)
    Path(destination).write_bytes(header + ciphertext)


def decrypt_file(private_key_path: str, password: str, source: str, destination: str) -> None:
    blob = Path(source).read_bytes()
    if len(blob) < len(MAGIC) + 2 + 12 + 16 or not blob.startswith(MAGIC):
        raise ValueError('Неправильний формат гібридного файлу.')
    offset = len(MAGIC)
    key_len = int.from_bytes(blob[offset:offset+2], 'big'); offset += 2
    nonce = blob[offset:offset+12]; offset += 12
    if key_len <= 0 or len(blob) < offset + key_len + 16:
        raise ValueError('Заголовок гібридного файлу пошкоджений.')
    wrapped_key = blob[offset:offset+key_len]; offset += key_len
    aes_key = rsa_decrypt_bytes(private_key_path, password, wrapped_key)
    if len(aes_key) != 32:
        raise ValueError('Відновлений AES-ключ має неправильну довжину.')
    try:
        plaintext = AESGCM(aes_key).decrypt(nonce, blob[offset:], MAGIC)
    except Exception as exc:
        raise ValueError('Перевірка AES-GCM не пройдена: файл пошкоджений або ключ неправильний.') from exc
    Path(destination).parent.mkdir(parents=True, exist_ok=True)
    Path(destination).write_bytes(plaintext)

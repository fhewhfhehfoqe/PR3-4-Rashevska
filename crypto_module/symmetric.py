"""Симетричне шифрування AES-GCM та AES-CBC + HMAC-SHA256."""
from __future__ import annotations
import json, os, struct
from pathlib import Path
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.exceptions import InvalidSignature, InvalidTag

MAGIC = b'PR34'
VERSION = 1


def generate_key() -> bytes:
    """Генерує випадковий 256-бітний AES-ключ криптографічно стійким RNG."""
    return os.urandom(32)


def derive_cbc_keys(master_key: bytes, salt: bytes) -> tuple[bytes, bytes]:
    if len(master_key) < 32:
        raise ValueError('Ключ має містити щонайменше 32 байти.')
    material = HKDF(algorithm=hashes.SHA256(), length=64, salt=salt,
                    info=b'PR3-4 AES-CBC-HMAC key derivation').derive(master_key)
    return material[:32], material[32:]


def encrypt_bytes(data: bytes, key: bytes, mode: str = 'gcm') -> bytes:
    mode = mode.lower()
    if len(key) != 32:
        raise ValueError('Для цього модуля потрібен 256-бітний ключ (32 байти).')
    if mode == 'gcm':
        nonce = os.urandom(12)
        encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
        ciphertext = encryptor.update(data) + encryptor.finalize()
        header = MAGIC + bytes([VERSION, 1]) + nonce
        return header + ciphertext + encryptor.tag
    if mode == 'cbc':
        salt, iv = os.urandom(16), os.urandom(16)
        enc_key, mac_key = derive_cbc_keys(key, salt)
        pad_len = 16 - (len(data) % 16)
        padded = data + bytes([pad_len]) * pad_len
        encryptor = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor()
        ciphertext = encryptor.update(padded) + encryptor.finalize()
        header = MAGIC + bytes([VERSION, 2]) + salt + iv
        h = hmac.HMAC(mac_key, hashes.SHA256())
        h.update(header + ciphertext)
        return header + ciphertext + h.finalize()
    raise ValueError('Невідомий режим. Доступні: gcm, cbc.')


def decrypt_bytes(blob: bytes, key: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError('Для цього модуля потрібен 256-бітний ключ (32 байти).')
    if len(blob) < 6 or blob[:4] != MAGIC or blob[4] != VERSION:
        raise ValueError('Неправильний формат зашифрованого файлу.')
    mode_id = blob[5]
    try:
        if mode_id == 1:
            if len(blob) < 6 + 12 + 16:
                raise ValueError('Зашифровані дані неповні.')
            nonce, body = blob[6:18], blob[18:]
            ciphertext, tag = body[:-16], body[-16:]
            decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()
            return decryptor.update(ciphertext) + decryptor.finalize()
        if mode_id == 2:
            if len(blob) < 6 + 16 + 16 + 16 + 32:
                raise ValueError('Зашифровані дані неповні.')
            salt, iv = blob[6:22], blob[22:38]
            ciphertext, tag = blob[38:-32], blob[-32:]
            if not ciphertext or len(ciphertext) % 16:
                raise ValueError('Неправильна довжина AES-CBC ciphertext.')
            enc_key, mac_key = derive_cbc_keys(key, salt)
            h = hmac.HMAC(mac_key, hashes.SHA256())
            h.update(blob[:-32])
            h.verify(tag)  # автентифікувати ДО розшифрування
            decryptor = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).decryptor()
            padded = decryptor.update(ciphertext) + decryptor.finalize()
            pad_len = padded[-1]
            if not 1 <= pad_len <= 16 or padded[-pad_len:] != bytes([pad_len]) * pad_len:
                raise ValueError('Помилка заповнення AES-CBC.')
            return padded[:-pad_len]
        raise ValueError('Невідомий режим у заголовку файлу.')
    except (InvalidTag, InvalidSignature) as exc:
        raise ValueError('Перевірка цілісності не пройдена: ключ неправильний або дані пошкоджені.') from exc


def encrypt_file(source: str, destination: str, key: bytes, mode: str = 'gcm') -> None:
    data = Path(source).read_bytes()
    blob = encrypt_bytes(data, key, mode)
    Path(destination).parent.mkdir(parents=True, exist_ok=True)
    Path(destination).write_bytes(blob)


def decrypt_file(source: str, destination: str, key: bytes) -> None:
    data = decrypt_bytes(Path(source).read_bytes(), key)
    Path(destination).parent.mkdir(parents=True, exist_ok=True)
    Path(destination).write_bytes(data)

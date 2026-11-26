"""RSA: генерація ключів, PEM, OAEP для невеликих повідомлень і PSS-підпис."""
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature


def generate_keys(private_path: str, public_path: str, password: str, bits: int = 3072) -> None:
    if bits not in (2048, 3072, 4096):
        raise ValueError('Розмір RSA має бути 2048, 3072 або 4096 біт.')
    if not password:
        raise ValueError('Пароль приватного ключа не може бути порожнім.')
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    encryption = serialization.BestAvailableEncryption(password.encode('utf-8'))
    priv = private_key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, encryption)
    pub = private_key.public_key().public_bytes(serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    ppriv, ppub = Path(private_path), Path(public_path)
    ppriv.parent.mkdir(parents=True, exist_ok=True); ppub.parent.mkdir(parents=True, exist_ok=True)
    ppriv.write_bytes(priv); ppub.write_bytes(pub)
    try: ppriv.chmod(0o600)
    except OSError: pass


def load_private(path: str, password: str):
    try:
        return serialization.load_pem_private_key(Path(path).read_bytes(), password=password.encode('utf-8'))
    except (TypeError, ValueError) as exc:
        raise ValueError('Не вдалося прочитати приватний ключ: перевірте PEM і пароль.') from exc


def load_public(path: str):
    try:
        key = serialization.load_pem_public_key(Path(path).read_bytes())
        if not isinstance(key, rsa.RSAPublicKey): raise ValueError('Очікується RSA public key.')
        return key
    except (TypeError, ValueError) as exc:
        raise ValueError('Неправильний формат публічного ключа PEM.') from exc


def sign_file(private_path: str, password: str, source: str, signature_path: str) -> None:
    key = load_private(private_path, password)
    signature = key.sign(Path(source).read_bytes(), padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
    Path(signature_path).parent.mkdir(parents=True, exist_ok=True)
    Path(signature_path).write_bytes(signature)


def verify_file(public_path: str, source: str, signature_path: str) -> bool:
    key = load_public(public_path)
    try:
        key.verify(Path(signature_path).read_bytes(), Path(source).read_bytes(), padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
        return True
    except InvalidSignature:
        return False


def rsa_encrypt_bytes(public_path: str, data: bytes) -> bytes:
    key = load_public(public_path)
    return key.encrypt(data, padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(), label=None))


def rsa_decrypt_bytes(private_path: str, password: str, ciphertext: bytes) -> bytes:
    key = load_private(private_path, password)
    try:
        return key.decrypt(ciphertext, padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(), label=None))
    except ValueError as exc:
        raise ValueError('RSA-OAEP дешифрування не вдалося: неправильний ключ або пошкоджені дані.') from exc

"""Прості повторювані бенчмарки AES та RSA. Результати залежать від обладнання."""
import csv, os, time
from pathlib import Path
from .symmetric import encrypt_bytes, decrypt_bytes, generate_key
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes


def run_benchmarks(output='reports/benchmark_results.csv', sizes_mb=(1, 10), modes=('gcm', 'cbc'), rsa_bits=(2048, 3072, 4096), repeats=3):
    rows = []
    for size_mb in sizes_mb:
        data = os.urandom(size_mb * 1024 * 1024); key = generate_key()
        for mode in modes:
            enc_times, dec_times = [], []
            for _ in range(repeats):
                t0 = time.perf_counter(); blob = encrypt_bytes(data, key, mode); enc_times.append(time.perf_counter()-t0)
                t0 = time.perf_counter(); result = decrypt_bytes(blob, key); dec_times.append(time.perf_counter()-t0)
                if result != data: raise RuntimeError('Помилка перевірки результату бенчмарку.')
            rows.append({'category':'AES','mode':mode,'data_mb':size_mb,'key_bits':256,
                'encrypt_ms':round(sum(enc_times)/repeats*1000, 3),'decrypt_ms':round(sum(dec_times)/repeats*1000, 3),'repeats':repeats})
    # RSA вимірює шифрування/дешифрування короткого 32-байтового ключа, не великих файлів.
    payload = os.urandom(32)
    for bits in rsa_bits:
        priv = rsa.generate_private_key(public_exponent=65537, key_size=bits); pub = priv.public_key()
        enc_times, dec_times = [], []
        for _ in range(repeats):
            t0=time.perf_counter(); ct=pub.encrypt(payload, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)); enc_times.append(time.perf_counter()-t0)
            t0=time.perf_counter(); pt=priv.decrypt(ct, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)); dec_times.append(time.perf_counter()-t0)
            if pt != payload: raise RuntimeError('Помилка RSA benchmark.')
        rows.append({'category':'RSA-OAEP','mode':'OAEP-SHA256','data_mb':0,'key_bits':bits,
            'encrypt_ms':round(sum(enc_times)/repeats*1000, 3),'decrypt_ms':round(sum(dec_times)/repeats*1000, 3),'repeats':repeats})
    Path(output).parent.mkdir(parents=True, exist_ok=True)
    with open(output,'w',newline='',encoding='utf-8') as f:
        writer=csv.DictWriter(f,fieldnames=['category','mode','data_mb','key_bits','encrypt_ms','decrypt_ms','repeats']); writer.writeheader(); writer.writerows(rows)
    return rows

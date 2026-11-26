#!/usr/bin/env python3
"""Консольний інтерфейс ПР №3–4."""
import argparse, json, logging, os, sys, time
from pathlib import Path
from crypto_module import symmetric, asymmetric, hybrid
from crypto_module.benchmark import run_benchmarks

logging.basicConfig(filename='crypto.log', level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')

def timed(label, func, *args):
    start=time.perf_counter()
    try:
        result=func(*args); elapsed=(time.perf_counter()-start)*1000
        logging.info('%s success elapsed_ms=%.3f',label,elapsed)
        print(f'Операція: {label} | Час: {elapsed:.3f} мс')
        return result
    except Exception as exc:
        logging.warning('%s failed error_type=%s',label,type(exc).__name__)
        raise

def main():
    p=argparse.ArgumentParser(description='ПР №3–4: симетричне, асиметричне та гібридне шифрування')
    sub=p.add_subparsers(dest='group',required=True)
    s=sub.add_parser('sym',help='AES симетричне шифрування'); ss=s.add_subparsers(dest='action',required=True)
    x=ss.add_parser('new'); x.add_argument('--label',default='default')
    x=ss.add_parser('enc'); x.add_argument('--label',default='default'); x.add_argument('--in',dest='src',required=True); x.add_argument('--out',required=True); x.add_argument('--mode',choices=['gcm','cbc'],default='gcm')
    x=ss.add_parser('dec'); x.add_argument('--label',default='default'); x.add_argument('--in',dest='src',required=True); x.add_argument('--out',required=True)
    r=sub.add_parser('rsa',help='RSA ключі, підпис та демонстраційне шифрування'); rs=r.add_subparsers(dest='action',required=True)
    x=rs.add_parser('gen'); x.add_argument('--priv',required=True); x.add_argument('--pub',required=True); x.add_argument('--password',required=True); x.add_argument('--bits',type=int,choices=[2048,3072,4096],default=3072)
    x=rs.add_parser('sign'); x.add_argument('--priv',required=True); x.add_argument('--password',required=True); x.add_argument('--in',dest='src',required=True); x.add_argument('--sig',required=True)
    x=rs.add_parser('verify'); x.add_argument('--pub',required=True); x.add_argument('--in',dest='src',required=True); x.add_argument('--sig',required=True)
    x=rs.add_parser('enc'); x.add_argument('--pub',required=True); x.add_argument('--in',dest='src',required=True); x.add_argument('--out',required=True)
    x=rs.add_parser('dec'); x.add_argument('--priv',required=True); x.add_argument('--password',required=True); x.add_argument('--in',dest='src',required=True); x.add_argument('--out',required=True)
    h=sub.add_parser('hybrid',help='Гібридне AES-GCM + RSA-OAEP'); hs=h.add_subparsers(dest='action',required=True)
    x=hs.add_parser('enc'); x.add_argument('--pub',required=True); x.add_argument('--in',dest='src',required=True); x.add_argument('--out',required=True)
    x=hs.add_parser('dec'); x.add_argument('--priv',required=True); x.add_argument('--password',required=True); x.add_argument('--in',dest='src',required=True); x.add_argument('--out',required=True)
    b=sub.add_parser('bench',help='Запустити бенчмарки'); b.add_argument('--sizes',nargs='+',default=['1MB','10MB']); b.add_argument('--modes',nargs='+',choices=['gcm','cbc'],default=['gcm','cbc']); b.add_argument('--rsa-bits',nargs='+',type=int,choices=[2048,3072,4096],default=[2048,3072,4096]); b.add_argument('--repeats',type=int,default=3); b.add_argument('--out',default='reports/benchmark_results.csv')
    a=p.parse_args()
    try:
        if a.group=='sym':
            kp=Path('keys')/f'{a.label}.key'
            if a.action=='new':
                kp.parent.mkdir(parents=True,exist_ok=True); kp.write_bytes(symmetric.generate_key()); kp.chmod(0o600); print(f'Створено AES-256 ключ: {kp} (не завантажуйте його до GitHub)')
            else:
                key=kp.read_bytes()
                if a.action=='enc': timed('AES-'+a.mode.upper(),symmetric.encrypt_file,a.src,a.out,key,a.mode)
                else: timed('AES decrypt',symmetric.decrypt_file,a.src,a.out,key)
        elif a.group=='rsa':
            if a.action=='gen': timed('RSA keygen',asymmetric.generate_keys,a.priv,a.pub,a.password,a.bits); print(f'Згенеровано RSA-{a.bits}; приватний ключ зашифровано паролем.')
            elif a.action=='sign': timed('RSA-PSS sign',asymmetric.sign_file,a.priv,a.password,a.src,a.sig); print('Підпис створено.')
            elif a.action=='verify':
                ok=timed('RSA-PSS verify',asymmetric.verify_file,a.pub,a.src,a.sig); print('ПІДПИС ДІЙСНИЙ' if ok else 'ПІДПИС НЕДІЙСНИЙ'); sys.exit(0 if ok else 2)
            elif a.action=='enc':
                data=Path(a.src).read_bytes(); ct=timed('RSA-OAEP encrypt',asymmetric.rsa_encrypt_bytes,a.pub,data); Path(a.out).parent.mkdir(parents=True,exist_ok=True); Path(a.out).write_bytes(ct)
            else:
                pt=timed('RSA-OAEP decrypt',asymmetric.rsa_decrypt_bytes,a.priv,a.password,Path(a.src).read_bytes()); Path(a.out).parent.mkdir(parents=True,exist_ok=True); Path(a.out).write_bytes(pt)
        elif a.group=='hybrid':
            if a.action=='enc': timed('Hybrid AES-GCM + RSA-OAEP',hybrid.encrypt_file,a.pub,a.src,a.out)
            else: timed('Hybrid decrypt',hybrid.decrypt_file,a.priv,a.password,a.src,a.out)
        elif a.group=='bench':
            sizes=[]
            for value in a.sizes:
                sizes.append(int(value[:-2]) if value.lower().endswith('mb') else int(value))
            if a.repeats < 1: raise ValueError('--repeats має бути >= 1')
            rows=timed('Benchmarks',run_benchmarks,a.out,tuple(sizes),tuple(a.modes),tuple(a.rsa_bits),a.repeats)
            print(f'Збережено {len(rows)} рядків: {a.out}')
            print(f"{'Тип':<12} {'Режим':<14} {'MB':>4} {'Ключ':>6} {'Шифр., мс':>12} {'Дешифр., мс':>13}")
            for row in rows: print(f"{row['category']:<12} {row['mode']:<14} {row['data_mb']:>4} {row['key_bits']:>6} {row['encrypt_ms']:>12} {row['decrypt_ms']:>13}")
    except (OSError, ValueError, TypeError) as exc:
        print(f'ПОМИЛКА: {exc}',file=sys.stderr); sys.exit(1)

if __name__=='__main__': main()

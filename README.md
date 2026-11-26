# ПР №3–4 — симетричне, асиметричне та гібридне шифрування

Навчальний CLI-проєкт на Python 3.10+ із бібліотекою `cryptography`.

## Встановлення

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

## Швидкий старт

```bash
# Створити AES-256 ключ; файл зберігається локально в keys/default.key
python cli.py sym new --label default
python cli.py sym enc --label default --in data/sample.txt --out outputs/sample.gcm --mode gcm
python cli.py sym dec --label default --in outputs/sample.gcm --out outputs/sample.dec

# RSA: зашифрований паролем приватний PEM, публічний PEM та цифровий підпис
python cli.py rsa gen --priv keys/priv.pem --pub keys/pub.pem --password 'change-this-password' --bits 3072
python cli.py rsa sign --priv keys/priv.pem --password 'change-this-password' --in data/sample.txt --sig outputs/sample.sig
python cli.py rsa verify --pub keys/pub.pem --in data/sample.txt --sig outputs/sample.sig

# Гібрид: AES-GCM для вмісту та RSA-OAEP-SHA256 для AES-ключа
python cli.py hybrid enc --pub keys/pub.pem --in data/sample.txt --out outputs/sample.hybr
python cli.py hybrid dec --priv keys/priv.pem --password 'change-this-password' --in outputs/sample.hybr --out outputs/sample.hybr.dec

# Бенчмарки: 1 MB і 10 MB, AES-GCM/CBC-HMAC та RSA 2048/3072/4096
python cli.py bench --sizes 1MB 10MB --modes gcm cbc --rsa-bits 2048 3072 4096 --repeats 3

# Тести
python -m unittest discover -s tests -v
```

## Криптографічні рішення

- **AES-GCM:** AES-256, випадковий 96-бітний nonce, вбудований тег автентифікації. Не можна повторно використовувати nonce з тим самим ключем.
- **AES-CBC + HMAC:** випадкові salt та IV, окремі ключі шифрування й MAC отримуються через HKDF-SHA256; HMAC перевіряється перед дешифруванням. CBC сам по собі не забезпечує цілісність.
- **RSA:** генерація ключів із експонентою 65537; приватний ключ зберігається у PEM із шифруванням паролем. Підпис — RSA-PSS/SHA-256; шифрування ключа — RSA-OAEP/SHA-256.
- **Гібрид:** випадковий AES-256 ключ шифрує дані через AES-GCM; RSA-OAEP шифрує тільки AES-ключ. RSA не призначений для шифрування великих файлів безпосередньо.
- **Журналювання:** `crypto.log` записує тип події, успіх/помилку та час виконання, але не записує ключі, паролі або вміст файлів.

## Ключі, salt і ротація

AES-ключ генерується через `os.urandom(32)`. Для GCM кожне шифрування генерує новий nonce; для CBC генерується випадковий salt і IV. Salt не є секретом і сам по собі не замінює ключ. У цьому навчальному CLI AES-ключ зберігається у файлі `keys/` з правами доступу користувача; для production слід використовувати системне сховище секретів або KMS. Приватний RSA-ключ захищений паролем і має обмежені права доступу.

Рекомендована політика: вести ідентифікатор та дату створення ключа, планово створювати новий ключ, негайно замінювати ключ у разі компрометації, підтримувати перехідний період для дешифрування старих даних і безпечно знищувати старі ключі після перевірки резервних копій. Для GCM у production слід контролювати кількість операцій на ключ і ніколи не повторювати nonce під тим самим ключем. Ротація залежить від моделі загроз і політик організації.

## Обмеження та безпека

Це навчальний прототип, а не аудитований production-продукт. Не комітьте приватні ключі, паролі чи файли з конфіденційними даними до Git. RSA-OAEP у команді `rsa enc` придатний лише для коротких повідомлень у межах допустимого розміру RSA-OAEP; для файлів використовуйте `hybrid`. Зберігайте паролі поза історією shell у реальному середовищі. Не використовуйте CBC без HMAC.

## Бенчмарки

Команда `bench` створює `reports/benchmark_results.csv`. AES вимірюється для заданих розмірів даних; RSA вимірює операції над 32-байтовим ключем, а не над великим файлом. Час залежить від CPU, версії Python/OpenSSL, навантаження та кількості повторів. У звіті потрібно навести фактичні результати, отримані на вашій VM, а не підставляти вигадані числа.

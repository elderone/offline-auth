# offline-auth: офлайн-авторизация действий ИИ-агента

JWT-разрешения с локальным УЦ для изолированной сети без доступа в интернет.
Приватный ключ УЦ живёт на аппаратном носителе (PKCS#11) и не выгружается;
агент проверяет токены предустановленным публичным ключом УЦ. Отзыв —
локальный подписанный список `crl.jws` плюс короткий TTL. Конфиденциальность:
разрешение оборачивается в JWE (RSA-OAEP-256 + A256GCM), содержимое читает
только модель-получатель.

- Схема, потоки, модель угроз: [docs/architecture.md](docs/architecture.md)
- Носители, PIN, ротация, диагностика: [docs/hsm-integration.md](docs/hsm-integration.md)

## Состав

```
offline-auth/
├── ca/
│   ├── ca-init.sh          # инициализация УЦ: ключ на HSM, сертификат УЦ
│   └── openssl-ca.cnf      # расширения X.509 для сертификата УЦ
├── tokens/
│   ├── jwtutil.py          # примитивы: JWT, DER/PEM, RSA RS256, PKCS#11
│   ├── jwe.py              # JWE: RSA-OAEP-256 + A256GCM (чистая stdlib)
│   ├── issue_token.py      # выпуск разрешения (--recipient-key → JWE)
│   ├── verify_token.py     # проверка у агента: JWT и JWE (только stdlib)
│   ├── revoke.py           # локальный список отзыва crl.jws
│   └── model-keygen.py     # ключевая пара модели-получателя
└── docs/
    ├── architecture.md
    └── hsm-integration.md
```

## Зависимости

| Станция | ПО |
|---|---|
| УЦ / выпуск | Linux, bash, opensc (`pkcs11-tool`), openssl + engine pkcs11, Python 3.8+, PyKCS11 |
| Хост агента | Python 3.8+ (только стандартная библиотека) |

Код верификации намеренно без внешних пакетов: установка на офлайн-хосты
не требует pip.

## Быстрый старт

1. Инициализация УЦ (станция УЦ, носитель вставлен):
   ```bash
   export PKCS11_MODULE=/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so
   cd ca && ./ca-init.sh          # CA_PIN можно не задавать — спросит
   ```
2. Установка якоря на хост агента: перенести `ca-out/ca-pub.pem`,
   сверить отпечаток (печатается скриптом).
3. Выпуск разрешения (плоский JWT):
   ```bash
   CA_PIN=<PIN> python issue_token.py \
       --pkcs11-lib $PKCS11_MODULE \
       --tgt db.local,10.0.0.5 --mth GET,POST --sub agent-01 --out permit.jwt
   ```
4. Проверка действия агентом:
   ```bash
   python verify_token.py --token permit.jwt --ca ca-pub.pem \
       --crl /share/auth/crl.jws --require-crl \
       --target db.local --method POST && execute_action
   ```
   Одноразовые разрешения: добавь `--jti-cache used-jti.sqlite` —
   повторное использование токена внутри TTL отклоняется
   (`--jti-cache-strict` — недоступность кэша = явный отказ, код 1).
5. Конфиденциальный режим (JWE) — содержимое видит только модель:
   ```bash
   python model-keygen.py --pem --out-dir model-keys   # на хосте модели
   # model-keys/model-key-pub.pem → на станцию выпуска (сверить отпечаток)

   CA_PIN=<PIN> python issue_token.py --pkcs11-lib $PKCS11_MODULE \
       --tgt db.local --mth GET --recipient-key model-key-pub.pem \
       --out permit.jwe

   python verify_token.py --token permit.jwe --ca ca-pub.pem \
       --model-pem model-keys/model-key-priv.pem \
       --target db.local --method GET && execute_action
   ```
6. Отзыв:
   ```bash
   CA_PIN=<PIN> python revoke.py --jti <jti> --crl /share/auth/crl.jws \
       --pkcs11-lib $PKCS11_MODULE
   ```

Коды возврата `verify_token.py`: `0` — разрешено, `1` — запрещено
(причина в JSON на stdout и в stderr), `2` — ошибка конфигурации
(нет файла УЦ/CRL). Интеграция с агентом — по коду возврата либо по
полю `decision` JSON-вердикта.

## Проверка без HSM (стенд/CI)

`issue_token.py --pem <файл>` и `revoke.py --pem <файл>` подписывают
программным PEM-ключом (PKCS#1/PKCS#8) — только для стендов и CI;
в эксплуатации используется носитель.

## Проведённая проверка

Матрица из 60 автотестов (репозиторий тестов не входит в поставку).
Базовый слой (40): выпуск/проверка положительные, форматы якоря
PKCS#1/PKCS#8/SPKI/X.509, stdin; негативные — чужая цель/метод,
подделанный payload, `alg=none`, `alg=HS256`, истёкший TTL, подпись
чужим ключом, TTL выше максимума, отсутствие `tgt`, чужой `iss`,
лишние байты и мусорные теги DER; CRL — отзыв, подделка, старение,
`--require-crl`, идемпотентность; кэш jti — replay, планг, strict;
`--pin-file`. Слой JWE (20): выпуск/расшифровка, CRL и replay внутри
JWE, чужой ключ модели, битые `encrypted_key`/`tag`/`ciphertext`,
неверные `alg`/`enc`/`typ`, 4 части, отсутствие ключа (код 2),
уникальность IV, повтор IV/CEK, RFC 7516 A.1 (A256GCM побайтно),
OAEP-SHA256 кросс с .NET в обе стороны, `model-keygen` раундтрип,
`--plain`. Криптография кросс-проверена с независимой реализацией:
подписи .NET ↔ python (RS256 с blinding, OAEP-SHA256), вектор RFC.
`mypy --strict` на новых модулях (`jwe.py`, `model-keygen.py`) — без
ошибок; генерация случайных величин только через `secrets`.

Путь PKCS#11 (`PyKCS11`, `ca-init.sh`) требует аппаратного носителя
и на безносительном стенде не исполняется; софтверная криптография
того же стека покрыта тестами выше.

# Интеграция с аппаратными ключами (HSM / USB-токены)

## 1. Поддерживаемые носители

Носитель должен предоставлять модуль PKCS#11 и операцию
`C_Sign` с механизмом `CKM_SHA256_RSA_PKCS`.

| Носитель | Модуль PKCS#11 | Примечание |
|---|---|---|
| Рутокен ЭЦП | `rtpkcs11ecp.dll` / `librtpkcs11ecp.so` | см. каталог установки Рутокен |
| JaCarta | `jcPKCS11.dll` / `jcPKCS11.so` | |
| Любой PKCS#11 + OpenSC | `opensc-pkcs11.so` / `opensc-pkcs11.dll` | универсальный путь |
| YubiKey (PIV, через OpenSC) | `opensc-pkcs11.so` | PIV-слоты |
| YubiHSM2 | `yubihsm_pkcs11.so` | объекты с ID, схема — как в OpenSC |
| SoftHSM2 | `softhsm2.so` | только стенды и CI |

## 2. Состав ПО станций

**Станция УЦ/выпуска** (Linux, офлайн):
- `opensc` (утилита `pkcs11-tool`);
- `openssl` + engine pkcs11 (Debian/Ubuntu: `libengine-pkcs11-openssl`;
  RHEL/CentOS: `engine_pkcs11` из EPEL);
- Python 3.8+;
- `PyKCS11` (обёртка PKCS#11 для `issue_token.py`/`revoke.py`).
  В офлайн-сети ставится из wheel: пакет чистый (ctypes), без компиляции;
  wheel переносится вместе с носителем ПО.

**Хост агента**: только Python 3.8+ (стандартная библиотека).
PKCS#11, токены и PyKCS11 на хостах агентов не нужны.

## 3. Инициализация УЦ

```bash
export PKCS11_MODULE=/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so
export CA_TOKEN_LABEL=LOCAL-CA
export CA_PIN=<PIN токена>          # или не задавать — будет интерактивный ввод
cd offline-auth/ca
./ca-init.sh
```

Результат: `ca-out/ca-cert.pem`, `ca-out/ca-pub.pem`,
`ca-out/ca-cert.der`. Хостам агентов нужен только `ca-pub.pem`
(или `ca-cert.pem`); отпечаток для контроля при установке печатается
в конце работы скрипта.

До инициализации носитель должен быть отформатирован/инициализирован
средствами его ПО (например, «Панель управления Рутокен») с меткой
токена `LOCAL-CA` и PIN согласно парольной политике организации.

## 4. Обнаружение токена и ключа (диагностика)

```bash
PKCS11_MODULE=/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so

pkcs11-tool --module "$PKCS11_MODULE" --list-slots        # токены в слотах
pkcs11-tool --module "$PKCS11_MODULE" --list-mechanisms   # поддержка CKM_SHA256_RSA_PKCS
pkcs11-tool --module "$PKCS11_MODULE" --login --pin "$CA_PIN" \
    --token-label LOCAL-CA --list-objects                 # объекты Private Key/Public Key
```

Ключ УЦ ищется по метке `ca-sign` (или hex-ID `01`); эти значения
совпадают с ключами `--key-label`/`--key-id` скриптов выпуска.

## 5. Выпуск и отзыв с носителя

```bash
CA_PIN=<PIN> python issue_token.py \
    --pkcs11-lib /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so \
    --tgt db.local,10.0.0.5 --mth GET,POST --sub agent-01 \
    --out permit.jwt

CA_PIN=<PIN> python revoke.py --jti <jti-токена> --crl /share/auth/crl.jws \
    --pkcs11-lib /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so
```

PIN: скрипты читают переменную `CA_PIN` (имя меняется ключом
`--pin-env`); если переменная не задана — ввод с терминала без эха.
Для автоматизации: `--pin-file /secure/ca.pin` — файл с правами 0600;
при более широких правах выводится предупреждение и чтение продолжается
(совместимость с CI), в эксплуатации всегда используйте 0600.
PIN не передаётся в командной строке и не попадает в список процессов.

Порядок работы в рамках одной PKCS#11-сессии:
`C_OpenSession` → `C_Login` → `C_FindObjects` (метка/ID приватного
ключа) → `C_Sign(CKM_SHA256_RSA_PKCS)`. Закрытый ключ читается
только внутри носителя: выгрузка в ОЗУ процесса отсутствует.

## 6. Обработка PIN

- Рекомендация: носители с защищённым вводом PIN (pinpad/биометрия,
  флаг `CKF_PROTECTED_AUTHENTICATION_PATH`) — тогда PIN не проходит
  через хост вообще. При таком носителе подпись сертификата в
  `ca-init.sh` выполняйте без `CA_PIN` — ввод происходит на устройстве.
- PIN в PKCS#11-URI (`pin-value`) виден в списке процессов на время
  вызова openssl: допустимо только на выделенной однопользовательской
  станции УЦ; в скрипте это единственное место его использования.
- Ограничение числа попыток PIN и разблокировка — свойства носителя
  (для Рутокен/JaCarta — утилиты администратора токена).

## 7. Резервирование и ротация

- Закрытый ключ неизвлекаем (`CKA_EXTRACTABLE=false`): резервной копии
  ключа не существует по построению.
- Стратегия отказа носителя: выпустить новый УЦ (новый носитель,
  `ca-init.sh` с `OUT_DIR=ca-out-v2`), распространить новый якорь
  на хосты агентов и отозвать старые токены перевыпуском. Поэтому
  все токены короткоживущие: масштаб аварии ограничен TTL.
- Плановая ротация: та же процедура; старый `ca-cert.pem` удаляется
  с хостов после истечения последнего токена, подписанного им.
- При двух носителях одинакового класса допускается горячий запас:
  второй экземпляр не клонируется, а инициализируется как УЦ v2 и
  держится в опечатанном хранилище до ввода.

## 8. Диагностика

| Симптом | Причина и действие |
|---|---|
| `PKCS#11: токены не найдены` | носитель не вставлен/драйвер не установлен; проверить `--list-slots` |
| `PKCS#11: токен 'LOCAL-CA' не найден` | другая метка токена; задать `--token-label` или `PKCS11_TOKEN_LABEL` |
| `PKCS#11: приватный ключ не найден` | ключ не создан или другая метка; `--list-objects`, сверить `--key-label` |
| `CKR_PIN_INCORRECT` / блокировка | счётчик попыток носителя; разблокировка администратором токена |
| openssl: `engine "pkcs11" not found` | не установлен `libengine-pkcs11-openssl`; либо OpenSSL ≥ 3 без engine — использовать provider `pkcs11-provider` (см. ниже) |
| Подпись сертификата падает, токен с pinpad | модуль ожидает ввод на устройстве — подтвердить на токене |

## 9. OpenSSL 3.x: engine или provider

Скрипт `ca-init.sh` использует классический engine (`-engine pkcs11`),
который работает во всех поддерживаемых версиях OpenSSL, включая 3.x
(с предупреждением о deprecated). На новых дистрибутивах с
`pkcs11-provider` выпуск сертификата УЦ альтернативно выполняется так:

```bash
openssl req -provider pkcs11 -provider default \
    -keyform engine -key "pkcs11:token=LOCAL-CA;object=ca-sign;type=private" \
    -new -x509 -sha256 -days 3650 -subj "/CN=Offline Authorization CA" \
    -config openssl-ca.cnf -extensions v3_ca -out ca-cert.pem
```

Выпуск и отзыв токенов этой зависимостью не связаны: они идут через
PyKCS11 напрямую.

## 10. Ключ модели-получателя JWE

Генерация на носителе (производственный путь, аналогично УЦ):

```bash
CA_PIN=<PIN> python model-keygen.py \
    --pkcs11-lib /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so \
    --token-label MODEL-CA --key-label model-key --key-id 02
```

Публичный ключ экспортируется в `model-keys/model-key-pub.pem` (PEM/DER)
и переносится на станцию выпуска; отпечаток SHA-256 печатается для
ручной сверки. Расшифровка на хосте модели: `verify_token.py --model-key
<модуль> --model-token-label MODEL-CA --model-key-label model-key`
(PIN — переменная `MODEL_PIN`); стенд — `--model-pem <PEM 0600>`.

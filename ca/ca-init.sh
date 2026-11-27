#!/usr/bin/env bash
# Инициализация локального офлайн-УЦ для авторизации действий ИИ-агента.
# Ключевая пара RSA создаётся на аппаратном носителе через PKCS#11
# (флаги по умолчанию: ключ неизвлекаем, не копируется, не оборачивается).
# Приватный ключ не покидает токен: сертификат подписывается на носителе.
#
# Требования на станции УЦ (Linux, без сети):
#   opensc (pkcs11-tool), openssl, engine pkcs11
#   (пакет libengine-pkcs11-openssl в Debian/Ubuntu).
#
# Переменные окружения:
#   PKCS11_MODULE    путь к модулю PKCS#11 токена (обязателен)
#   CA_TOKEN_LABEL   метка токена            (по умолчанию LOCAL-CA)
#   CA_KEY_LABEL     метка ключевой пары     (по умолчанию ca-sign)
#   CA_KEY_ID        hex-идентификатор ключа (по умолчанию 01)
#   RSA_BITS         размер ключа            (по умолчанию 3072)
#   CA_DAYS          срок сертификата, дней  (по умолчанию 3650)
#   CA_CN            CN сертификата           (по умолчанию Offline Authorization CA)
#   CA_ORG           O сертификата            (по умолчанию Offline Network)
#   CA_PIN           PIN токена; не задан — pkcs11-tool спросит интерактивно
#   OUT_DIR          каталог результатов     (по умолчанию ./ca-out)
#
# Результат:
#   $OUT_DIR/ca-cert.pem  — сертификат УЦ: якорь доверия для хостов агентов
#   $OUT_DIR/ca-pub.pem   — публичный ключ (SubjectPublicKeyInfo)
#   $OUT_DIR/ca-cert.der  — сертификат в DER

set -euo pipefail

MODULE="${PKCS11_MODULE:?не задан PKCS11_MODULE — путь к модулю PKCS#11}"
TOKEN="${CA_TOKEN_LABEL:-LOCAL-CA}"
KEY_LABEL="${CA_KEY_LABEL:-ca-sign}"
KEY_ID="${CA_KEY_ID:-01}"
BITS="${RSA_BITS:-3072}"
DAYS="${CA_DAYS:-3650}"
OUT="${OUT_DIR:-./ca-out}"

command -v pkcs11-tool >/dev/null 2>&1 || {
    echo "ошибка: pkcs11-tool не найден (пакет opensc)" >&2; exit 1; }
command -v openssl >/dev/null 2>&1 || {
    echo "ошибка: openssl не найден" >&2; exit 1; }

if ! openssl engine -t pkcs11 >/dev/null 2>&1; then
    echo "внимание: engine pkcs11 недоступен (libengine-pkcs11-openssl);" \
         "на OpenSSL >= 3 проверьте сборку с поддержкой engine" >&2
fi

if [[ -n "${CA_PIN:-}" ]]; then
    PIN_ARGS=(--pin "$CA_PIN")
else
    PIN_ARGS=()
fi

echo "1/4: генерация ключевой пары RSA-${BITS} на токене '${TOKEN}'"
if [[ ${#PIN_ARGS[@]} -gt 0 ]]; then
    pkcs11-tool --module "$MODULE" --token-label "$TOKEN" --login \
        "${PIN_ARGS[@]}" --keypairgen --key-type "RSA:${BITS}" \
        --label "$KEY_LABEL" --id "$KEY_ID"
else
    pkcs11-tool --module "$MODULE" --token-label "$TOKEN" --login \
        --keypairgen --key-type "RSA:${BITS}" \
        --label "$KEY_LABEL" --id "$KEY_ID"
fi

echo "2/4: объекты на токене"
if [[ ${#PIN_ARGS[@]} -gt 0 ]]; then
    pkcs11-tool --module "$MODULE" --token-label "$TOKEN" --login \
        "${PIN_ARGS[@]}" --list-objects
else
    pkcs11-tool --module "$MODULE" --token-label "$TOKEN" --login \
        --list-objects
fi

URI="pkcs11:token=${TOKEN};object=${KEY_LABEL};type=private"
if [[ -n "${CA_PIN:-}" ]]; then
    # PIN в URI виден в списке процессов на время вызова openssl:
    # допустимо только на выделенной однопользовательской станции УЦ.
    URI="${URI};pin-value=${CA_PIN}"
fi

mkdir -p "$OUT"

echo "3/4: самоподписанный сертификат УЦ (подпись на токене)"
openssl req -engine pkcs11 -keyform engine -key "$URI" \
    -new -x509 -sha256 -days "$DAYS" \
    -subj "/CN=${CA_CN:-Offline Authorization CA}/O=${CA_ORG:-Offline Network}" \
    -config "$(cd "$(dirname "$0")" && pwd)/openssl-ca.cnf" -extensions v3_ca \
    -out "$OUT/ca-cert.pem"

echo "4/4: экспорт публичной части"
openssl x509 -in "$OUT/ca-cert.pem" -pubkey -noout  > "$OUT/ca-pub.pem"
openssl x509 -in "$OUT/ca-cert.pem" -outform DER -out "$OUT/ca-cert.der"
chmod 644 "$OUT"/ca-*

echo
echo "Готово. Якорь доверия для агентов: $OUT/ca-cert.pem"
echo "Контрольная сумма при установке на хосты агентов:"
openssl x509 -in "$OUT/ca-cert.pem" -noout -fingerprint -sha256

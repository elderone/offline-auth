# -*- coding: utf-8 -*-
"""Выпуск токена офлайн-авторизации (JWT RS256), опционально в JWE.

Токен содержит перечень целей (IP/домены), допустимые методы и срок жизни.
Подпись выполняется приватным ключом локального УЦ на аппаратном носителе
через PKCS#11 (режим по умолчанию). Режим --pem использует программный
PEM-ключ и предназначен только для стенда и CI.

Конфиденциальность: с флагом --recipient-key подписанный JWT дополнительно
оборачивается в JWE (RSA-OAEP-256 + A256GCM) под публичный ключ
модели-получателя; содержимое читает только эта модель. Флаг --plain
(только вместе с --recipient-key) отключает обёртку.

Пример (HSM):
  CA_PIN=... python issue_token.py --pkcs11-lib /usr/lib/opensc-pkcs11.so \
      --tgt db.local,10.0.0.5 --mth GET,POST --sub agent-01 \
      --recipient-key model-pub.pem --out permit.jwe

Пример (стенд):
  python issue_token.py --pem test-ca-pkcs1.pem \
      --tgt db.local --mth GET --out permit.jwt
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from jwtutil import (ALG, TokenError, jwt_encode, load_pkcs11_signer,
                     load_private_key, load_public_key, normalize_method,
                     normalize_target, resolve_pin, rsa_sign)
from jwe import jwe_encrypt

DEFAULT_TTL = 600
MAX_TTL = 3600
ISSUER = "offline-ca"


def parse_list(raw: str, normalizer):
    items = []
    seen = set()
    for chunk in raw.split(","):
        value = normalizer(chunk)
        if value and value not in seen:
            seen.add(value)
            items.append(value)
    return items


def build_parser():
    parser = argparse.ArgumentParser(
        description="Выпуск JWT-разрешения офлайн-авторизации"
    )
    parser.add_argument("--tgt", required=True,
                        help="цели: IP/домены через запятую")
    parser.add_argument("--mth", required=True,
                        help="допустимые методы через запятую")
    parser.add_argument("--sub", default="agent", help="субъект (по умолчанию agent)")
    parser.add_argument("--ttl", type=int, default=DEFAULT_TTL,
                        help="время жизни, сек (по умолчанию {})".format(DEFAULT_TTL))
    parser.add_argument("--iss", default=ISSUER, help="издатель токена")
    parser.add_argument("--recipient-key", metavar="FILE",
                        help="публичный ключ модели (PEM/DER): обернуть JWT в JWE")
    parser.add_argument("--plain", action="store_true",
                        help="не оборачивать в JWE (только с --recipient-key)")
    parser.add_argument("--out", help="файл результата (по умолчанию stdout)")

    group = parser.add_mutually_exclusive_group()
    group.add_argument("--pem", metavar="FILE",
                       help="программный приватный ключ PEM (стенд/CI)")
    group.add_argument("--pkcs11-lib", metavar="MODULE",
                       default=os.environ.get("PKCS11_MODULE"),
                       help="путь к модулю PKCS#11 (или переменная PKCS11_MODULE)")
    parser.add_argument("--slot", type=int, help="номер слота PKCS#11")
    parser.add_argument("--token-label",
                        default=os.environ.get("PKCS11_TOKEN_LABEL", "LOCAL-CA"),
                        help="метка токена (по умолчанию LOCAL-CA)")
    parser.add_argument("--key-label", default="ca-sign",
                        help="метка приватного ключа (по умолчанию ca-sign)")
    parser.add_argument("--key-id", help="hex-идентификатор ключа")
    parser.add_argument("--pin-env", default="CA_PIN",
                        help="имя переменной окружения с PIN (по умолчанию CA_PIN)")
    parser.add_argument("--pin-file", metavar="FILE",
                        help="файл с PIN (права 0600); приоритетнее переменной")
    return parser


def make_signer(args):
    if args.pem:
        with open(args.pem, "rb") as handle:
            priv = load_private_key(handle.read())
        return lambda data: rsa_sign(priv, data)
    if not args.pkcs11_lib:
        raise TokenError("укажите --pkcs11-lib или переменную PKCS11_MODULE")
    pin = resolve_pin(args.pin_env, args.pin_file)
    return load_pkcs11_signer(
        args.pkcs11_lib, slot=args.slot, token_label=args.token_label,
        key_label=args.key_label, key_id=args.key_id, pin=pin,
    )


def main(argv=None):
    args = build_parser().parse_args(argv)
    if not 1 <= args.ttl <= MAX_TTL:
        print("ошибка: ttl должен быть в диапазоне 1..{}".format(MAX_TTL),
              file=sys.stderr)
        return 2
    targets = parse_list(args.tgt, normalize_target)
    methods = parse_list(args.mth, normalize_method)
    if not targets or not methods:
        print("ошибка: списки целей и методов не должны быть пустыми",
              file=sys.stderr)
        return 2
    try:
        signer = make_signer(args)
    except TokenError as exc:
        print("ошибка подписи: {}".format(exc), file=sys.stderr)
        return 2
    now = int(time.time())
    claims = {
        "iss": args.iss,
        "sub": args.sub,
        "iat": now,
        "nbf": now,
        "exp": now + args.ttl,
        "jti": uuid.uuid4().hex,
        "tgt": targets,
        "mth": methods,
    }
    token = jwt_encode({"alg": ALG, "typ": "JWT"}, claims, signer)
    wrapped = False
    if args.recipient_key:
        if not args.plain:
            try:
                with open(args.recipient_key, "rb") as handle:
                    recipient_pub = load_public_key(handle.read())
            except OSError as exc:
                print("ошибка: файл ключа получателя не читается: {}".format(
                    exc), file=sys.stderr)
                return 2
            except TokenError as exc:
                print("ошибка: ключ получателя некорректен: {}".format(
                    exc), file=sys.stderr)
                return 2
            token = jwe_encrypt(token, recipient_pub)
            wrapped = True
    elif args.plain:
        print("ошибка: --plain имеет смысл только вместе с --recipient-key",
              file=sys.stderr)
        return 2
    if args.out:
        with open(args.out, "w", encoding="ascii", newline="\n") as handle:
            handle.write(token + "\n")
    else:
        sys.stdout.write(token + "\n")
    print(json.dumps({
        "event": "issue", "jti": claims["jti"], "sub": claims["sub"],
        "tgt": targets, "mth": methods, "ttl": args.ttl, "iat": now,
        "jwe": wrapped,
    }), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

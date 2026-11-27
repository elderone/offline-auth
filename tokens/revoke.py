# -*- coding: utf-8 -*-
"""Ведение локального списка отзыва токенов (подписанный JWS 'CRL').

Добавляет идентификаторы отзываемых токенов (jti) в список и подписывает
его приватным ключом УЦ. Подпись — через PKCS#11 (носитель) либо программный
PEM-ключ (--pem, стенд/CI). Файл crl.jws распространяется на хосты агентов
файловым обменом; verify_token.py проверяет подпись и свежесть списка.

Пример:
  CA_PIN=... python revoke.py --jti <hex> --crl /share/auth/crl.jws \
      --pkcs11-lib /usr/lib/opensc-pkcs11.so
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from jwtutil import (ALG, CRL_TYP, TokenError, jwt_decode, jwt_encode,
                     load_pkcs11_signer, load_private_key, resolve_pin,
                     rsa_sign)


def load_existing(path: str):
    if not os.path.exists(path):
        return []
    with open(path, "rb") as handle:
        data = handle.read()
    if not data.strip():
        return []
    header, payload, _, _ = jwt_decode(data.decode("utf-8"))
    if header.get("typ") != CRL_TYP or header.get("alg") != ALG:
        raise TokenError("существующий файл не является списком отзыва")
    revoked = payload.get("revoked")
    if not isinstance(revoked, list):
        raise TokenError("существующий список отзыва некорректен")
    out = []
    for entry in revoked:
        if isinstance(entry, dict) and isinstance(entry.get("jti"), str):
            out.append({"jti": entry["jti"],
                        "revoked_at": entry.get("revoked_at", 0)})
    return out


def build_parser():
    parser = argparse.ArgumentParser(
        description="Отзыв JWT-токенов (локальный список отзыва)"
    )
    parser.add_argument("--jti", nargs="+", required=True,
                        help="идентификаторы отзываемых токенов")
    parser.add_argument("--crl", default="crl.jws",
                        help="файл списка отзыва (по умолчанию crl.jws)")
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
    now = int(time.time())
    try:
        existing = load_existing(args.crl)
        signer = make_signer(args)
    except TokenError as exc:
        print("ошибка: {}".format(exc), file=sys.stderr)
        return 2
    known = {entry["jti"] for entry in existing}
    for jti in args.jti:
        if not isinstance(jti, str) or not jti:
            print("ошибка: пустой jti", file=sys.stderr)
            return 2
        if jti not in known:
            existing.append({"jti": jti, "revoked_at": now})
    payload = {"gen": now, "revoked": existing}
    token = jwt_encode({"alg": ALG, "typ": CRL_TYP}, payload, signer)
    with open(args.crl, "w", encoding="ascii", newline="\n") as handle:
        handle.write(token + "\n")
    print(json.dumps({
        "event": "revoke", "crl": args.crl, "added": args.jti,
        "total": len(existing), "gen": now,
    }), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

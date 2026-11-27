# -*- coding: utf-8 -*-
"""Генерация ключевой пары модели-получателя JWE.

Два режима:
- --pem: программная генерация (стенд/CI). Приватный ключ записывается
  в PEM (PKCS#1), права 0600. Производственный путь — носитель.
- --pkcs11-lib: генерация на аппаратном носителе через pkcs11-tool
  (аналогично ca-init.sh УЦ); наружу экспортируется только публичный ключ.

Печатает SHA-256-отпечаток публичного ключа (SubjectPublicKeyInfo DER)
для ручной сверки при переносе на станцию выпуска.

Пример (стенд):
  python model-keygen.py --pem --out-dir model-keys

Пример (HSM):
  python model-keygen.py --pkcs11-lib /usr/lib/opensc-pkcs11.so \
      --token-label MODEL-1 --key-label model-key --pin-env CA_PIN
"""

from __future__ import annotations

import argparse
import hashlib
import os
import secrets
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from jwtutil import (TokenError, pem_wrap, pkcs1_private_der, spki_der)

from typing import List, Optional, Tuple

E = 65537


def _is_probable_prime(candidate: int, rounds: int = 40) -> bool:
    if candidate < 3 or candidate % 2 == 0:
        return False
    d = candidate - 1
    shift = 0
    while d % 2 == 0:
        d //= 2
        shift += 1
    for _ in range(rounds):
        a = secrets.randbelow(candidate - 3) + 2
        x = pow(a, d, candidate)
        if x in (1, candidate - 1):
            continue
        for _ in range(shift - 1):
            x = pow(x, 2, candidate)
            if x == candidate - 1:
                break
        else:
            return False
    return True


def _gen_prime(bits: int) -> int:
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(candidate):
            return candidate


def generate_software(bits: int) -> Tuple[int, int, int, int, int, int, int, int]:
    if bits < 2048:
        raise TokenError("минимальный размер ключа модели — 2048 бит")
    while True:
        p = _gen_prime(bits // 2)
        q = _gen_prime(bits // 2)
        n = p * q
        if n.bit_length() != bits or p == q:
            continue
        phi = (p - 1) * (q - 1)
        if phi % E == 0:
            continue
        d = pow(E, -1, phi)
        dp = d % (p - 1)
        dq = d % (q - 1)
        qinv = pow(q, -1, p)
        return n, E, d, p, q, dp, dq, qinv


def fingerprint_pub(spki: bytes) -> str:
    return hashlib.sha256(spki).hexdigest()


def write_pem(out_dir: str, label: str, n: int, e: int, d: int,
              p: int, q: int, dp: int, dq: int, qinv: int) -> None:
    os.makedirs(out_dir, exist_ok=True)
    priv_path = os.path.join(out_dir, "{}-priv.pem".format(label))
    pub_path = os.path.join(out_dir, "{}-pub.pem".format(label))
    priv_der = pkcs1_private_der(n, e, d, p, q, dp, dq, qinv)
    pub_der = spki_der(n, e)
    with open(priv_path, "w", encoding="ascii", newline="\n") as handle:
        handle.write(pem_wrap("RSA PRIVATE KEY", priv_der))
    with open(pub_path, "w", encoding="ascii", newline="\n") as handle:
        handle.write(pem_wrap("PUBLIC KEY", pub_der))
    if hasattr(os, "geteuid"):
        os.chmod(priv_path, 0o600)
    print("приватный ключ: {} (0600)".format(priv_path))
    print("публичный ключ: {}".format(pub_path))
    print("отпечаток SPKI SHA-256: {}".format(fingerprint_pub(pub_der)))


def run_pkcs11(args: argparse.Namespace) -> int:
    command = [
        "pkcs11-tool", "--module", args.pkcs11_lib,
        "--token-label", args.token_label, "--login",
        "--keypairgen", "--key-type", "RSA:{}".format(args.bits),
        "--label", args.key_label, "--id", args.key_id,
    ]
    if args.pin_env:
        pin = os.environ.get(args.pin_env, "")
        if not pin:
            print("ошибка: переменная {} не задана".format(args.pin_env),
                  file=sys.stderr)
            return 2
        command += ["--pin", pin]
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        print("pkcs11-tool: {}".format(result.stderr.strip()),
              file=sys.stderr)
        return 2
    export = [
        "pkcs11-tool", "--module", args.pkcs11_lib,
        "--token-label", args.token_label, "--login",
        "--read-object", "--type", "pubkey", "--label", args.key_label,
        "--id", args.key_id, "-o", os.path.join(
            args.out_dir, "{}-pub.der".format(args.key_label)),
    ]
    if args.pin_env:
        export += ["--pin", os.environ.get(args.pin_env, "")]
    result = subprocess.run(export, capture_output=True, text=True)
    if result.returncode != 0:
        print("экспорт публичного ключа: {}".format(result.stderr.strip()),
              file=sys.stderr)
        return 2
    pub_path = os.path.join(args.out_dir, "{}-pub.der".format(args.key_label))
    with open(pub_path, "rb") as handle:
        pub_der = handle.read()
    with open(os.path.join(args.out_dir,
                           "{}-pub.pem".format(args.key_label)),
              "w", encoding="ascii", newline="\n") as handle:
        handle.write(pem_wrap("PUBLIC KEY", pub_der))
    print("публичный ключ: {} (PEM), {} (DER)".format(
        os.path.join(args.out_dir, "{}-pub.pem".format(args.key_label)),
        pub_path))
    print("отпечаток SPKI SHA-256: {}".format(fingerprint_pub(pub_der)))
    print("приватный ключ остался на носителе: token={!r} label={!r}".format(
        args.token_label, args.key_label))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Генерация ключевой пары модели-получателя JWE"
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--pem", action="store_true",
                       help="программная генерация (стенд/CI)")
    group.add_argument("--pkcs11-lib", metavar="MODULE",
                       help="модуль PKCS#11: генерация на носителе")
    parser.add_argument("--bits", type=int, default=2048,
                        help="размер ключа (по умолчанию 2048)")
    parser.add_argument("--out-dir", default="model-keys",
                        help="каталог результата (по умолчанию model-keys)")
    parser.add_argument("--label", default="model-key",
                        help="метка ключа (по умолчанию model-key)")
    parser.add_argument("--token-label", default="MODEL-CA",
                        help="метка токена для PKCS#11")
    parser.add_argument("--key-id", default="02",
                        help="hex-идентификатор ключа PKCS#11")
    parser.add_argument("--pin-env", default="CA_PIN",
                        help="имя переменной окружения с PIN (CA_PIN)")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.pkcs11_lib:
        return run_pkcs11(args)
    try:
        n, e, d, p, q, dp, dq, qinv = generate_software(args.bits)
    except TokenError as exc:
        print("ошибка: {}".format(exc), file=sys.stderr)
        return 2
    write_pem(args.out_dir, args.label, n, e, d, p, q, dp, dq, qinv)
    return 0


if __name__ == "__main__":
    sys.exit(main())

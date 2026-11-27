# -*- coding: utf-8 -*-
"""Проверка JWT-разрешения перед выполнением действия ИИ-агентом.

Поддерживаются два входных формата (определяется автоматически):
- JWT (3 части): обычная проверка;
- JWE (5 частей, RSA-OAEP-256 + A256GCM): расшифровка приватным ключом
  модели (--model-pem / --model-key), затем проверка внутреннего JWT.

Порядок проверок (fail-closed):
1. формат: 3 части (JWT) или 5 (JWE), alg/enc/typ строго;
2. для JWE — расшифровка (OAEP-unwrap + GCM-тег, единое сообщение об ошибке)
   и, при --jti-cache, отказ при повторном использовании (CEK, IV);
3. подпись внутреннего JWT якорным публичным ключом локального УЦ;
4. срок жизни (exp/nbf/iat) с допуском рассинхронизации часов;
5. издатель (iss) и уникальный идентификатор (jti);
6. локальный список отзыва (crl.jws): подпись, свежесть, отсутствие jti;
7. цель и метод действия внутри заявленных 'tgt'/'mth';
8. опциональный кэш одноразовых jti (--jti-cache): повторное использование
   токена внутри его TTL отклоняется; --jti-cache-strict превращает
   недоступность кэша в явный отказ (код 1), без флага — ошибка
   конфигурации (код 2); действие блокируется в обоих случаях.

Коды возврата: 0 — действие разрешено; 1 — запрещено; 2 — ошибка
конфигурации (нет ключа УЦ/CRL/модели, битый файл ключа).
Итоговое решение печатается в stdout в формате JSON.

Пример (JWE):
  python verify_token.py --token permit.jwe --ca ca-pub.pem \
      --model-pem model-priv.pem \
      --crl crl.jws --require-crl --target db.local --method POST \
      --jti-cache /var/lib/agent-auth/used-jti.sqlite --jti-cache-strict
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from jwe import JweError, jwe_decrypt, make_pem_unwrap
from jwtutil import (ALG, CRL_TYP, ConfigError, TokenError, jwt_decode,
                     load_pkcs11_session, load_private_key, load_public_key,
                     normalize_method, normalize_target, numeric_date,
                     resolve_pin, rsa_verify)

EXIT_ALLOW = 0
EXIT_DENY = 1
EXIT_ERROR = 2


def read_bytes(path: str) -> bytes:
    if path == "-":
        return sys.stdin.read().encode("utf-8")
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except FileNotFoundError:
        raise ConfigError("файл не найден: {}".format(path))


def check_string_list(payload: dict, claim: str):
    value = payload.get(claim)
    if not isinstance(value, list) or not value:
        return None
    if any(not isinstance(item, str) or not item for item in value):
        return None
    return value


def jti_cache_mark(path, jti: str, exp: float, now: float, skew: int) -> bool:
    """Атомарно помечает jti использованным; True — первая запись.

    Однократная успешная авторизация расходует токен. Протухшие записи
    (exp < now - skew) удаляются в той же транзакции.
    """
    conn = None
    try:
        conn = sqlite3.connect(path, timeout=15)
        conn.isolation_level = None
        conn.execute("PRAGMA busy_timeout=15000")
        # Журнал DELETE: кэш единственный на хосте агента; конкурентные
        # вызовы сериализуются BEGIN IMMEDIATE + busy_timeout.
        conn.execute("PRAGMA journal_mode=DELETE")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS used_jti ("
            "jti TEXT PRIMARY KEY, exp REAL NOT NULL, used_at REAL NOT NULL)"
        )
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM used_jti WHERE exp < ?", (now - skew,))
        conn.execute(
            "INSERT INTO used_jti (jti, exp, used_at) VALUES (?, ?, ?)",
            (jti, exp, now),
        )
        conn.execute("COMMIT")
        return True
    except sqlite3.IntegrityError:
        if conn is not None:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
        return False
    except sqlite3.Error as exc:
        if conn is not None:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
        raise ConfigError("кэш jti: {}".format(exc))
    finally:
        if conn is not None:
            conn.close()


def jwe_iv_mark(path: str, cek_fp: str, iv: bytes) -> bool:
    """Атомарно помечает пару (отпечаток CEK, IV); True — первая запись.

    Дубль означает повторное использование CEK с тем же IV — отказ.
    """
    conn = None
    try:
        conn = sqlite3.connect(path, timeout=15)
        conn.isolation_level = None
        conn.execute("PRAGMA busy_timeout=15000")
        # Журнал DELETE: кэш единственный на хосте агента; конкурентные
        # вызовы сериализуются BEGIN IMMEDIATE + busy_timeout.
        conn.execute("PRAGMA journal_mode=DELETE")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS used_iv ("
            "cek_fp TEXT NOT NULL, iv TEXT NOT NULL, "
            "PRIMARY KEY (cek_fp, iv))"
        )
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "INSERT INTO used_iv (cek_fp, iv) VALUES (?, ?)",
            (cek_fp, iv.hex()),
        )
        conn.execute("COMMIT")
        return True
    except sqlite3.IntegrityError:
        if conn is not None:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
        return False
    except sqlite3.Error as exc:
        if conn is not None:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
        raise ConfigError("кэш IV: {}".format(exc))
    finally:
        if conn is not None:
            conn.close()


def make_pkcs11_unwrap(args):
    """unwrap CEK через PKCS#11: CKM_RSA_PKCS_OAEP (SHA-256/MGF1-SHA256)."""
    try:
        import PyKCS11
    except ImportError as exc:
        raise ConfigError(
            "PyKCS11 не установлен на хосте модели (pip install PyKCS11)"
        ) from exc
    try:
        pin = resolve_pin(args.model_pin_env)
        session, key = load_pkcs11_session(
            args.model_key, slot=args.model_slot,
            token_label=args.model_token_label,
            key_label=args.model_key_label, key_id=args.model_key_id,
            pin=pin,
        )
        params = PyKCS11.CK_RSA_PKCS_OAEP_PARAMS(
            PyKCS11.CKM_SHA256, PyKCS11.CKG_MGF1_SHA256,
            PyKCS11.CKZ_DATA_SPECIFIED, None)
        mechanism = PyKCS11.Mechanism(PyKCS11.CKM_RSA_PKCS_OAEP, params)
    except TokenError as exc:
        raise ConfigError("ключ модели PKCS#11: {}".format(exc))

    def unwrap(encrypted_key: bytes) -> bytes:
        return bytes(session.decrypt(key, encrypted_key, mechanism))

    return unwrap


def unwrap_jwe(args, compact: str):
    """Расшифровка JWE. Возвращает (jwt_str, None) или (None, verdict)."""
    if not args.model_pem and not args.model_key:
        raise ConfigError(
            "вход является JWE: укажите --model-pem или --model-key"
        )
    if args.model_pem:
        try:
            priv = load_private_key(read_bytes(args.model_pem))
        except TokenError as exc:
            raise ConfigError(
                "ключ модели некорректен: {}".format(exc))
        unwrap = make_pem_unwrap(priv)
    else:
        unwrap = make_pkcs11_unwrap(args)
    try:
        inner, iv, cek_fp = jwe_decrypt(compact, unwrap)
    except JweError as exc:
        return None, {"decision": "deny", "reason": str(exc), "claims": {}}
    if args.jti_cache:
        marked = jwe_iv_mark(args.jti_cache, cek_fp, iv)
        if not marked:
            return None, {
                "decision": "deny",
                "reason": "JWE: повторное использование IV (CEK)",
                "claims": {},
            }
    return inner, None


def check_crl(crl_bytes: bytes, ca_pub, jti: str, max_age: int, skew: int):
    """Проверяет список отзыва; возвращает (ok, reason)."""
    try:
        header, payload, sig, signing_input = jwt_decode(
            crl_bytes.decode("utf-8")
        )
    except (TokenError, UnicodeDecodeError) as exc:
        return False, "список отзыва: не разбирается ({})".format(exc)
    if header.get("alg") != ALG or header.get("typ") != CRL_TYP:
        return False, "список отзыва: некорректный заголовок"
    if not rsa_verify(ca_pub, signing_input, sig):
        return False, "список отзыва: подпись неверна"
    gen = numeric_date(payload, "gen")
    now = time.time()
    if gen is None:
        return False, "список отзыва: нет поля gen"
    if gen > now + skew:
        return False, "список отзыва: gen в будущем"
    if now - gen > max_age:
        return False, "список отзыва устарел (превышен max-crl-age)"
    revoked = payload.get("revoked")
    if not isinstance(revoked, list):
        return False, "список отзыва: нет перечня revoked"
    for entry in revoked:
        if isinstance(entry, dict) and entry.get("jti") == jti:
            return False, "токен отозван (jti в списке отзыва)"
    return True, "ok"


def check(args, token_str: str, ca_pub) -> dict:
    try:
        header, payload, sig, signing_input = jwt_decode(token_str)
    except (TokenError, UnicodeDecodeError) as exc:
        raise TokenError("токен: не разбирается ({})".format(exc))

    now = time.time()

    def deny(reason):
        return {"decision": "deny", "reason": reason, "claims": payload}

    if header.get("alg") != ALG or header.get("typ") != "JWT":
        return deny("заголовок: alg должен быть RS256, typ JWT")
    if not rsa_verify(ca_pub, signing_input, sig):
        return deny("подпись токена неверна")

    exp = numeric_date(payload, "exp")
    iat = numeric_date(payload, "iat")
    nbf = numeric_date(payload, "nbf")
    if exp is None or iat is None:
        return deny("нет обязательных полей exp/iat")
    if exp <= now - args.skew:
        return deny("срок жизни истёк")
    if exp - iat > args.max_ttl:
        return deny("ttl превышает максимум ({})".format(args.max_ttl))
    if iat > now + args.skew:
        return deny("iat в будущем")
    if nbf is not None and nbf > now + args.skew:
        return deny("токен ещё не действует (nbf)")
    if payload.get("iss") != args.iss:
        return deny("издатель не совпадает (iss)")
    jti = payload.get("jti")
    if not isinstance(jti, str) or not jti:
        return deny("нет идентификатора jti")

    crl_state = "not checked"
    if args.crl:
        ok, reason = check_crl(
            read_bytes(args.crl), ca_pub, jti, args.max_crl_age, args.skew
        )
        if not ok:
            return deny(reason)
        crl_state = "checked"
    elif args.require_crl:
        return deny("список отзыва обязателен (--require-crl), но не задан")

    if args.target is not None:
        targets = check_string_list(payload, "tgt")
        if targets is None:
            return deny("токен не содержит корректный перечень целей (tgt)")
        if normalize_target(args.target) not in (
            normalize_target(t) for t in targets
        ):
            return deny("цель не входит в разрешённые")
    if args.method is not None:
        methods = check_string_list(payload, "mth")
        if methods is None:
            return deny("токен не содержит корректный перечень методов (mth)")
        if normalize_method(args.method) not in (
            normalize_method(m) for m in methods
        ):
            return deny("метод не входит в разрешённые")

    if args.jti_cache:
        try:
            marked = jti_cache_mark(args.jti_cache, jti, exp, now, args.skew)
        except ConfigError as exc:
            if args.jti_cache_strict:
                return deny("кэш jti недоступен (strict): {}".format(exc))
            raise
        if not marked:
            return deny("токен уже использован (jti в кэше повторов)")

    return {
        "decision": "allow",
        "reason": "ok",
        "claims": payload,
        "crl": crl_state,
    }


def build_parser():
    parser = argparse.ArgumentParser(
        description="Проверка JWT-разрешения офлайн-авторизации"
    )
    parser.add_argument("--token", required=True,
                        help="файл токена ('-' — stdin): JWT или JWE")
    parser.add_argument("--ca", required=True,
                        help="публичный ключ УЦ: ca-pub.pem или ca-cert.pem (PEM/DER)")
    parser.add_argument("--model-pem", metavar="FILE",
                        help="приватный ключ модели для JWE (стенд/CI, PEM)")
    parser.add_argument("--model-key", metavar="MODULE",
                        help="модуль PKCS#11: приватный ключ модели на носителе")
    parser.add_argument("--model-slot", type=int,
                        help="номер слота PKCS#11 для ключа модели")
    parser.add_argument("--model-token-label", default="MODEL-CA",
                        help="метка токена модели (по умолчанию MODEL-CA)")
    parser.add_argument("--model-key-label", default="model-key",
                        help="метка ключа модели (по умолчанию model-key)")
    parser.add_argument("--model-key-id", help="hex-идентификатор ключа модели")
    parser.add_argument("--model-pin-env", default="MODEL_PIN",
                        help="имя переменной окружения с PIN модели (MODEL_PIN)")
    parser.add_argument("--target", help="цель действия (IP/домен)")
    parser.add_argument("--method", help="метод действия")
    parser.add_argument("--crl", help="файл локального списка отзыва (crl.jws)")
    parser.add_argument("--require-crl", action="store_true",
                        help="отказ, если список отзыва не задан")
    parser.add_argument("--jti-cache", metavar="SQLITE",
                        help="кэш одноразовых jti: повторное использование "
                             "токена внутри TTL отклоняется")
    parser.add_argument("--jti-cache-strict", action="store_true",
                        help="недоступность кэша jti — явный отказ (код 1), "
                             "а не ошибка конфигурации (код 2)")
    parser.add_argument("--max-crl-age", type=int, default=86400,
                        help="максимальный возраст списка отзыва, сек (86400)")
    parser.add_argument("--skew", type=int, default=60,
                        help="допуск рассинхронизации часов, сек (60)")
    parser.add_argument("--max-ttl", type=int, default=3600,
                        help="максимальный срок жизни токена, сек (3600)")
    parser.add_argument("--iss", default="offline-ca",
                        help="ожидаемый издатель (offline-ca)")
    return parser


def emit(verdict: dict) -> int:
    print(json.dumps(verdict, ensure_ascii=True, indent=2))
    print("РЕШЕНИЕ: {} — {}".format(verdict["decision"], verdict["reason"]),
          file=sys.stderr)
    return EXIT_ALLOW if verdict["decision"] == "allow" else EXIT_DENY


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        ca_pub = load_public_key(read_bytes(args.ca))
    except ConfigError as exc:
        print("ошибка конфигурации: {}".format(exc), file=sys.stderr)
        return EXIT_ERROR
    except TokenError as exc:
        print("ошибка конфигурации: файл УЦ некорректен ({})".format(exc),
              file=sys.stderr)
        return EXIT_ERROR
    try:
        token_text = read_bytes(args.token).decode("utf-8").strip()
    except ConfigError as exc:
        print("ошибка конфигурации: {}".format(exc), file=sys.stderr)
        return EXIT_ERROR
    except UnicodeDecodeError:
        return emit({"decision": "deny", "reason": "токен: не UTF-8",
                     "claims": {}})

    parts = token_text.split(".")
    if len(parts) == 5:
        try:
            token_str, deny_verdict = unwrap_jwe(args, token_text)
        except ConfigError as exc:
            print("ошибка конфигурации: {}".format(exc), file=sys.stderr)
            return EXIT_ERROR
        if deny_verdict is not None:
            return emit(deny_verdict)
    elif len(parts) == 3:
        token_str = token_text
    else:
        return emit({"decision": "deny",
                     "reason": "токен: ожидается 3 части (JWT) или 5 (JWE)",
                     "claims": {}})

    try:
        verdict = check(args, token_str, ca_pub)
    except ConfigError as exc:
        print("ошибка конфигурации: {}".format(exc), file=sys.stderr)
        return EXIT_ERROR
    except TokenError as exc:
        verdict = {"decision": "deny", "reason": str(exc), "claims": {}}
    return emit(verdict)


if __name__ == "__main__":
    sys.exit(main())

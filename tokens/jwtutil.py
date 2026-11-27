# -*- coding: utf-8 -*-
"""Примитивы выпуска и проверки JWT RS256 без внешних зависимостей.

Состав:
- кодирование/декодирование compact JWS (JWT);
- чтение RSA-ключей: публичные (X.509 сертификат, SubjectPublicKeyInfo,
  PKCS#1) и приватные (PKCS#1, PKCS#8), PEM и DER;
- подпись и проверка RS256 (RSASSA-PKCS1-v1_5 + SHA-256);
- фабрика подписи через PKCS#11 (PyKCS11, ключ на аппаратном носителе).

Только стандартная библиотека Python 3.8+.
"""

from __future__ import annotations

import base64
import binascii
import getpass
import hashlib
import json
import math
import os
import re
import secrets
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

ALG = "RS256"
CRL_TYP = "CRL"

DIGEST_INFO_SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")
OID_RSA_ENCRYPTION = bytes.fromhex("06092a864886f70d010101")


class TokenError(ValueError):
    """Ошибка данных токена/ключа: причина для отказа в авторизации."""


class ConfigError(TokenError):
    """Ошибка конфигурации станции (файлы УЦ, список отзыва)."""


# --- base64url ---

def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(part: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]*", part):
        raise TokenError("токен: недопустимые символы base64url")
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def canonical(obj: Any) -> bytes:
    return json.dumps(
        obj, separators=(",", ":"), sort_keys=True, ensure_ascii=False
    ).encode("utf-8")


# --- DER ---

def _read_tlv(buf: bytes, pos: int) -> Tuple[int, bytes, bytes, int]:
    """Читает один TLV-элемент DER. Возвращает (tag, value, tlv, end)."""
    start = pos
    if pos >= len(buf):
        raise TokenError("DER: данные закончились")
    tag = buf[pos]
    if tag == 0x00 or (tag & 0x1F) == 0x1F:
        raise TokenError("DER: недопустимый тег")
    pos += 1
    if pos >= len(buf):
        raise TokenError("DER: нет байта длины")
    first = buf[pos]
    pos += 1
    if first & 0x80:
        count = first & 0x7F
        if count == 0 or count > 4 or pos + count > len(buf):
            raise TokenError("DER: некорректная длина")
        length = int.from_bytes(buf[pos:pos + count], "big")
        pos += count
    else:
        length = first
    end = pos + length
    if end > len(buf):
        raise TokenError("DER: элемент обрезан")
    return tag, bytes(buf[pos:end]), bytes(buf[start:end]), end


def _read_single(buf: bytes) -> Tuple[int, bytes, bytes]:
    """Разбирает буфер ровно из одного TLV-элемента; лишние байты запрещены."""
    tag, value, tlv, end = _read_tlv(buf, 0)
    if end != len(buf):
        raise TokenError("DER: лишние данные после элемента")
    return tag, value, tlv


def _children(data: bytes) -> List[Tuple[int, bytes, bytes]]:
    """Разбирает содержимое SEQUENCE на список (tag, value, tlv)."""
    out = []
    pos = 0
    while pos < len(data):
        tag, value, tlv, pos = _read_tlv(data, pos)
        out.append((tag, value, tlv))
    return out


def _der_int(value: bytes) -> int:
    if not value:
        raise TokenError("DER: пустой INTEGER")
    return int.from_bytes(value, "big")


# --- DER-кодирование (генерация ключей, тестовые фикстуры) ---

def der_encode_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def der_encode_int(value: int) -> bytes:
    if value < 0:
        raise TokenError("DER: отрицательный INTEGER не поддерживается")
    body = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if body[0] & 0x80:
        body = b"\x00" + body
    return bytes([0x02]) + der_encode_length(len(body)) + body


def der_encode_sequence(*parts: bytes) -> bytes:
    body = b"".join(parts)
    return bytes([0x30]) + der_encode_length(len(body)) + body


def der_encode_octet_string(payload: bytes) -> bytes:
    return bytes([0x04]) + der_encode_length(len(payload)) + payload


def der_encode_bit_string(payload: bytes) -> bytes:
    body = b"\x00" + payload
    return bytes([0x03]) + der_encode_length(len(body)) + body


def pem_wrap(label: str, der: bytes) -> str:
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN {}-----\n{}\n-----END {}-----\n".format(
        label, "\n".join(lines), label)


def spki_der(n: int, e: int) -> bytes:
    """SubjectPublicKeyInfo для RSA-ключа."""
    alg = bytes.fromhex("06092a864886f70d010101") + bytes.fromhex("0500")
    return der_encode_sequence(
        der_encode_sequence(alg),
        der_encode_bit_string(
            der_encode_sequence(der_encode_int(n), der_encode_int(e))),
    )


def pkcs1_private_der(n: int, e: int, d: int, p: int, q: int,
                      dp: int, dq: int, qinv: int) -> bytes:
    return der_encode_sequence(
        der_encode_int(0), der_encode_int(n), der_encode_int(e),
        der_encode_int(d), der_encode_int(p), der_encode_int(q),
        der_encode_int(dp), der_encode_int(dq), der_encode_int(qinv),
    )


# --- публичные ключи ---

def _pub_from_pkcs1_der(der: bytes) -> Tuple[int, int]:
    tag, body, _ = _read_single(der)
    if tag != 0x30:
        raise TokenError("RSAPublicKey: ожидается SEQUENCE")
    ints = _children(body)
    if len(ints) != 2 or ints[0][0] != 0x02 or ints[1][0] != 0x02:
        raise TokenError("RSAPublicKey: ожидаются ровно 2 INTEGER")
    n = _der_int(ints[0][1])
    e = _der_int(ints[1][1])
    if n.bit_length() < 1024 or e < 3:
        raise TokenError("RSAPublicKey: некорректные параметры")
    return n, e


def _pub_from_spki_der(der: bytes) -> Tuple[int, int]:
    tag, body, _ = _read_single(der)
    if tag != 0x30:
        raise TokenError("SubjectPublicKeyInfo: ожидается SEQUENCE")
    kids = _children(body)
    if len(kids) != 2 or kids[0][0] != 0x30 or kids[1][0] != 0x03:
        raise TokenError("SubjectPublicKeyInfo: структура")
    alg = _children(kids[0][1])
    if not alg or alg[0][0] != 0x06 or alg[0][2] != OID_RSA_ENCRYPTION:
        raise TokenError("SubjectPublicKeyInfo: алгоритм не rsaEncryption")
    bit = kids[1][1]
    if not bit or bit[0] & 0x07:
        raise TokenError("SubjectPublicKeyInfo: некорректный BIT STRING")
    return _pub_from_pkcs1_der(bit[1:])


def _pub_from_cert_der(der: bytes) -> Tuple[int, int]:
    tag, body, _ = _read_single(der)
    if tag != 0x30:
        raise TokenError("сертификат: ожидается SEQUENCE")
    kids = _children(body)
    if len(kids) != 3 or kids[1][0] != 0x30 or kids[2][0] != 0x03:
        raise TokenError("сертификат: структура")
    tbs = _children(kids[0][1])
    start = 6 if (tbs and tbs[0][0] == 0xA0) else 5
    for idx in (start, start + 1):
        if idx < len(tbs):
            try:
                return _pub_from_spki_der(tbs[idx][2])
            except TokenError:
                continue
    raise TokenError("сертификат: SubjectPublicKeyInfo не найден")


_PEM_RE = re.compile(
    rb"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END [A-Z0-9 ]+-----", re.S
)


def _pem_blocks(source: bytes) -> List[Tuple[str, bytes]]:
    out = []
    for match in _PEM_RE.finditer(source):
        label = match.group(1).decode("ascii")
        body = re.sub(rb"\s+", b"", match.group(2))
        try:
            out.append((label, base64.b64decode(body, validate=True)))
        except binascii.Error as exc:
            raise TokenError("PEM {}: некорректный base64".format(label)) from exc
    return out


def load_public_key(source: bytes) -> Tuple[int, int]:
    """Извлекает (n, e) из PEM/DER: сертификат X.509, SPKI или PKCS#1."""
    blocks = _pem_blocks(source)
    if blocks:
        label, der = blocks[0]
        if label in ("CERTIFICATE", "TRUSTED CERTIFICATE"):
            return _pub_from_cert_der(der)
        if label == "PUBLIC KEY":
            return _pub_from_spki_der(der)
        if label == "RSA PUBLIC KEY":
            return _pub_from_pkcs1_der(der)
        if label.endswith("PRIVATE KEY"):
            raise TokenError("в файле публичного ключа найден приватный ключ")
        raise TokenError("PEM: неожиданный блок {}".format(label))
    for parser in (_pub_from_spki_der, _pub_from_cert_der, _pub_from_pkcs1_der):
        try:
            return parser(source)
        except TokenError:
            continue
    raise TokenError("публичный ключ: формат не распознан")


# --- приватные ключи (только для режима стенда/CI --pem) ---

def _priv_from_pkcs1_der(der: bytes) -> Tuple[int, int, int]:
    tag, body, _ = _read_single(der)
    if tag != 0x30:
        raise TokenError("RSAPrivateKey: ожидается SEQUENCE")
    ints = _children(body)
    if len(ints) != 9 or any(t != 0x02 for t, _, _ in ints[:9]):
        raise TokenError("RSAPrivateKey: структура (ожидается версия 1, 9 INTEGER)")
    values = [_der_int(v) for _, v, _ in ints[:9]]
    if values[0] not in (0, 1):
        raise TokenError("RSAPrivateKey: версия не поддерживается")
    _, n, e, d = values[0], values[1], values[2], values[3]
    if n.bit_length() < 1024 or d < 1 or e < 3:
        raise TokenError("RSAPrivateKey: некорректные параметры")
    return n, e, d


def _priv_from_pkcs8_der(der: bytes) -> Tuple[int, int, int]:
    tag, body, _ = _read_single(der)
    if tag != 0x30:
        raise TokenError("PKCS#8: ожидается SEQUENCE")
    kids = _children(body)
    if len(kids) != 3 or kids[0][0] != 0x02 or kids[2][0] != 0x04:
        raise TokenError("PKCS#8: структура")
    alg = _children(kids[1][1])
    if not alg or alg[0][0] != 0x06 or alg[0][2] != OID_RSA_ENCRYPTION:
        raise TokenError("PKCS#8: алгоритм не rsaEncryption")
    return _priv_from_pkcs1_der(kids[2][1])


def load_private_key(source: bytes) -> Tuple[int, int, int]:
    """Извлекает (n, e, d) из PEM: 'RSA PRIVATE KEY' (PKCS#1) или 'PRIVATE KEY' (PKCS#8)."""
    blocks = _pem_blocks(source)
    if blocks:
        label, der = blocks[0]
        if label == "RSA PRIVATE KEY":
            return _priv_from_pkcs1_der(der)
        if label == "PRIVATE KEY":
            return _priv_from_pkcs8_der(der)
        if label == "ENCRYPTED PRIVATE KEY":
            raise TokenError("зашифрованные приватные ключи не поддерживаются")
        raise TokenError("PEM: неожиданный блок {}".format(label))
    for parser in (_priv_from_pkcs1_der, _priv_from_pkcs8_der):
        try:
            return parser(source)
        except TokenError:
            continue
    raise TokenError("приватный ключ: формат не распознан")


# --- RSA RSASSA-PKCS1-v1_5 + SHA-256 ---

def _emsa_pkcs1_v15_sha256(msg: bytes, k: int) -> bytes:
    t = DIGEST_INFO_SHA256 + hashlib.sha256(msg).digest()
    if k < len(t) + 11:
        raise TokenError("ключ слишком мал для подписи RS256")
    return b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t


def _rsa_private_op(priv: Tuple[int, int, int], m: int) -> int:
    """Приватная RSA-операция с blinding (m^d mod n)."""
    n, _, d = priv
    if not 0 <= m < n:
        raise TokenError("некорректный приватный ключ")
    r = secrets.randbelow(n - 3) + 2
    while math.gcd(r, n) != 1:
        r = secrets.randbelow(n - 3) + 2
    blinded = (m * pow(r, priv[1], n)) % n
    sig_blinded = pow(blinded, d, n)
    return (sig_blinded * pow(r, -1, n)) % n


def rsa_sign(priv: Tuple[int, int, int], msg: bytes) -> bytes:
    n, _, _ = priv
    k = (n.bit_length() + 7) // 8
    m = int.from_bytes(_emsa_pkcs1_v15_sha256(msg, k), "big")
    if m >= n:
        raise TokenError("некорректный приватный ключ")
    # Blinding: скрывает m от атак по времени на модульное возведение
    # в степень (актуально для программного режима --pem).
    return _rsa_private_op(priv, m).to_bytes(k, "big")


def rsa_verify(pub: Tuple[int, int], msg: bytes, sig: bytes) -> bool:
    n, e = pub
    k = (n.bit_length() + 7) // 8
    if len(sig) != k:
        return False
    s = int.from_bytes(sig, "big")
    if s >= n:
        return False
    m = pow(s, e, n)
    em = m.to_bytes(k, "big")
    return em == _emsa_pkcs1_v15_sha256(msg, k)


# --- PKCS#11 (подпись на аппаратном носителе) ---

def resolve_pin(pin_env: Optional[str] = None,
                pin_file: Optional[str] = None, prompt: str = "PIN токена: ") -> str:
    """PIN: файл (--pin-file, права 0600) > переменная окружения > ввод без эха."""
    if pin_file:
        if hasattr(os, "geteuid"):
            mode = os.stat(pin_file).st_mode & 0o777
            if mode & 0o077:
                print("предупреждение: права файла PIN {} шире 0600 "
                      "(0{:o}); в эксплуатации используйте 0600".format(
                          pin_file, mode), file=sys.stderr)
        with open(pin_file, "r", encoding="utf-8") as handle:
            pin = handle.read().strip()
        if pin:
            return pin
    if pin_env:
        pin = os.environ.get(pin_env, "")
        if pin:
            return pin
    pin = getpass.getpass(prompt)
    if not pin:
        raise TokenError(
            "PIN не задан: файл, переменная окружения или интерактивный ввод"
        )
    return pin


def load_pkcs11_session(lib_path: str, slot: Optional[int] = None,
                        token_label: Optional[str] = None,
                        key_label: Optional[str] = None,
                        key_id: Optional[str] = None,
                        pin: Optional[str] = None) -> Tuple[Any, Any]:
    """Открывает сессию PKCS#11 и находит приватный ключ.

    Возвращает (session, приватный_ключ). Ключ остаётся на носителе.
    """
    try:
        import PyKCS11  # type: ignore[import-not-found]
    except ImportError as exc:
        raise TokenError(
            "PyKCS11 не установлен; для станции выпуска: pip install PyKCS11"
        ) from exc
    lib = PyKCS11.PyKCS11Lib()
    lib.load(lib_path)
    slots = lib.getSlotList(tokenPresent=True)
    if not slots:
        raise TokenError("PKCS#11: токены не найдены")
    chosen = None
    if slot is not None:
        if slot not in slots:
            raise TokenError("PKCS#11: слот {} не найден".format(slot))
        chosen = slot
    elif token_label:
        for item in slots:
            info = lib.getTokenInfo(item)
            if str(getattr(info, "label", "")).strip() == token_label:
                chosen = item
                break
        if chosen is None:
            raise TokenError("PKCS#11: токен '{}' не найден".format(token_label))
    else:
        chosen = slots[0]
    session = lib.openSession(chosen, PyKCS11.CKF_SERIAL_SESSION)
    session.login(pin)
    template = [(PyKCS11.CKA_CLASS, PyKCS11.CKO_PRIVATE_KEY)]
    if key_label:
        template.append((PyKCS11.CKA_LABEL, key_label))
    if key_id:
        try:
            template.append((PyKCS11.CKA_ID, bytes.fromhex(key_id)))
        except ValueError as exc:
            raise TokenError("key-id: ожидается hex") from exc
    keys = session.findObjects(template)
    if not keys:
        raise TokenError(
            "PKCS#11: приватный ключ не найден (label={!r})".format(key_label)
        )
    return session, keys[0]


def load_pkcs11_signer(lib_path: str, slot: Optional[int] = None,
                       token_label: Optional[str] = None,
                       key_label: Optional[str] = None,
                       key_id: Optional[str] = None,
                       pin: Optional[str] = None) -> Callable[[bytes], bytes]:
    """Возвращает callable(data: bytes) -> подпись RS256.

    Операция CKM_SHA256_RSA_PKCS выполняется внутри токена, приватный
    ключ не читается.
    """
    import PyKCS11
    session, key = load_pkcs11_session(
        lib_path, slot=slot, token_label=token_label,
        key_label=key_label, key_id=key_id, pin=pin,
    )
    mechanism = PyKCS11.Mechanism(PyKCS11.CKM_SHA256_RSA_PKCS, None)

    def signer(data: bytes) -> bytes:
        return bytes(session.sign(key, data, mechanism))

    return signer


# --- JWT (compact JWS) ---

def jwt_encode(header: Dict[str, Any], payload: Dict[str, Any],
               signer: Callable[[bytes], bytes]) -> str:
    signing_input = "{}.{}".format(
        b64u_encode(canonical(header)), b64u_encode(canonical(payload))
    ).encode("ascii")
    sig = signer(signing_input)
    return "{}.{}".format(
        signing_input.decode("ascii"), b64u_encode(sig)
    )


def jwt_decode(token: str) -> Tuple[Dict[str, Any], Dict[str, Any],
                                bytes, bytes]:
    """Возвращает (header, payload, sig, signing_input)."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise TokenError("токен: ожидается 3 части")
    try:
        header = json.loads(b64u_decode(parts[0]))
        payload = json.loads(b64u_decode(parts[1]))
        sig = b64u_decode(parts[2])
    except (ValueError, UnicodeDecodeError) as exc:
        raise TokenError("токен: не разбирается") from exc
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise TokenError("токен: header и payload должны быть JSON-объектами")
    return header, payload, sig, "{}.{}".format(parts[0], parts[1]).encode("ascii")


# --- нормализация целей и методов ---

def normalize_target(value: str) -> str:
    v = value.strip().lower()
    return v[:-1] if v.endswith(".") else v


def normalize_method(value: str) -> str:
    return value.strip().upper()


# --- контроль NumericDate ---

def numeric_date(payload: Dict[str, Any], claim: str) -> Optional[float]:
    value = payload.get(claim)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)

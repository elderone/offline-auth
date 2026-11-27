# -*- coding: utf-8 -*-
"""Слой конфиденциальности: JWE (RFC 7516), RSA-OAEP-256 + A256GCM.

Подписанный JWT оборачивается в JWE на станции выпуска (публичный ключ
модели-получателя) и расшифровывается на хосте модели. AES-256-GCM и
OAEP-SHA-256 реализованы на стандартной библиотеке: хост агента не
требует внешних зависимостей. Корректность A256GCM подтверждена вектором
RFC 7516 (приложение A.1), OAEP — кросс-проверкой с .NET.

Случайные величины (CEK, IV, seed) — только через secrets. Приватная
RSA-операция выполняется с blinding. Ошибки расшифровки не различаются
по причине (единое сообщение) и проверка тега GCM — константное время.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from typing import Any, Callable, Tuple

from jwtutil import (TokenError, _rsa_private_op, b64u_decode, b64u_encode,
                     canonical)

JWE_ALG = "RSA-OAEP-256"
JWE_ENC = "A256GCM"
JWE_TYP = "JWE"
CEK_LEN = 32
IV_LEN = 12
TAG_LEN = 16

_CRYPTO_FAIL = "JWE: расшифровка не удалась"


class JweError(TokenError):
    """Ошибка контейнера JWE (уровень формата или расшифровки)."""


# --- AES-256 (только прямое шифрование: CTR и GCM не используют дешифратор) ---

def _rotl8(x: int, shift: int) -> int:
    return ((x << shift) | (x >> (8 - shift))) & 0xFF


_SBOX = [0] * 256


def _init_sbox() -> None:
    p = 1
    q = 1
    while True:
        p = (p ^ (p << 1) ^ (0x1B if p & 0x80 else 0)) & 0xFF
        q ^= (q << 1) & 0xFF
        q ^= (q << 2) & 0xFF
        q ^= (q << 4) & 0xFF
        if q & 0x80:
            q ^= 0x09
        transformed = (q ^ _rotl8(q, 1) ^ _rotl8(q, 2) ^ _rotl8(q, 3)
                       ^ _rotl8(q, 4))
        _SBOX[p] = transformed ^ 0x63
        if p == 1:
            break
    _SBOX[0] = 0x63


_init_sbox()


def _xtime(a: int) -> int:
    doubled = a << 1
    if doubled & 0x100:
        doubled = (doubled ^ 0x1B) & 0xFF
    return doubled


def _gf_mul(a: int, b: int) -> int:
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = _xtime(a)
        b >>= 1
    return result


def _expand_key(key: bytes) -> Tuple[Any, int]:
    nk = len(key) // 4
    if nk not in (4, 6, 8):
        raise JweError("AES: неверная длина ключа")
    rounds = nk + 6
    words = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (rounds + 1)):
        temp = list(words[i - 1])
        if i % nk == 0:
            temp = temp[1:] + temp[:1]
            temp = [_SBOX[b] for b in temp]
            temp[0] ^= rcon
            rcon = _xtime(rcon)
        elif nk > 6 and i % nk == 4:
            temp = [_SBOX[b] for b in temp]
        words.append([words[i - nk][j] ^ temp[j] for j in range(4)])
    return words, rounds


def _encrypt_block(words: Any, rounds: int, block: bytes) -> bytes:
    state = list(block)

    def add_round_key(rnd: int) -> None:
        for c in range(4):
            word = words[4 * rnd + c]
            for r in range(4):
                state[4 * c + r] ^= word[r]

    def shift_rows() -> None:
        for r in range(1, 4):
            row = [state[4 * c + r] for c in range(4)]
            row = row[r:] + row[:r]
            for c in range(4):
                state[4 * c + r] = row[c]

    def mix_columns() -> None:
        for c in range(4):
            col = state[4 * c:4 * c + 4]
            state[4 * c + 0] = (_gf_mul(col[0], 2) ^ _gf_mul(col[1], 3)
                                 ^ col[2] ^ col[3])
            state[4 * c + 1] = (col[0] ^ _gf_mul(col[1], 2)
                                 ^ _gf_mul(col[2], 3) ^ col[3])
            state[4 * c + 2] = (col[0] ^ col[1] ^ _gf_mul(col[2], 2)
                                 ^ _gf_mul(col[3], 3))
            state[4 * c + 3] = (_gf_mul(col[0], 3) ^ col[1] ^ col[2]
                                 ^ _gf_mul(col[3], 2))

    add_round_key(0)
    for rnd in range(1, rounds):
        for i in range(16):
            state[i] = _SBOX[state[i]]
        shift_rows()
        mix_columns()
        add_round_key(rnd)
    for i in range(16):
        state[i] = _SBOX[state[i]]
    shift_rows()
    add_round_key(rounds)
    return bytes(state)


# --- GHASH (GF(2^128), полином x^128 + x^7 + x^2 + x + 1) ---

_GCM_R = 0xE1 << 120


def _ghash_mul(x: int, y: int) -> int:
    z = 0
    v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ _GCM_R
        else:
            v >>= 1
    return z


def _ghash(h: int, aad: bytes, data: bytes) -> int:
    y = 0
    for chunk in (aad, data):
        for start in range(0, len(chunk), 16):
            block = chunk[start:start + 16].ljust(16, b"\x00")
            y = _ghash_mul(y ^ int.from_bytes(block, "big"), h)
    lengths = ((len(aad) * 8).to_bytes(8, "big")
               + (len(data) * 8).to_bytes(8, "big"))
    return _ghash_mul(y ^ int.from_bytes(lengths, "big"), h)


# --- AES-256-GCM ---

def _inc32(counter: bytes) -> bytes:
    value = int.from_bytes(counter[12:], "big") + 1
    return counter[:12] + (value & 0xFFFFFFFF).to_bytes(4, "big")


def _ctr_xor(words: Any, rounds: int, counter: bytes,
             data: bytes) -> bytes:
    out = bytearray()
    stream_counter = _inc32(counter)
    for start in range(0, len(data), 16):
        chunk = data[start:start + 16]
        mask = _encrypt_block(words, rounds, stream_counter)
        for i in range(len(chunk)):
            out.append(chunk[i] ^ mask[i])
        stream_counter = _inc32(stream_counter)
    return bytes(out)


def gcm_seal(key: bytes, iv: bytes, plaintext: bytes,
             aad: bytes) -> Tuple[bytes, bytes]:
    if len(key) != CEK_LEN or len(iv) != IV_LEN:
        raise JweError(_CRYPTO_FAIL)
    words, rounds = _expand_key(key)
    j0 = iv + b"\x00\x00\x00\x01"
    ej0 = _encrypt_block(words, rounds, j0)
    h = int.from_bytes(_encrypt_block(words, rounds, bytes(16)), "big")
    ciphertext = _ctr_xor(words, rounds, j0, plaintext)
    s = _ghash(h, aad, ciphertext) ^ int.from_bytes(ej0, "big")
    return ciphertext, s.to_bytes(TAG_LEN, "big")


def gcm_open(key: bytes, iv: bytes, ciphertext: bytes, tag: bytes,
             aad: bytes) -> bytes:
    if len(key) != CEK_LEN or len(iv) != IV_LEN or len(tag) != TAG_LEN:
        raise JweError(_CRYPTO_FAIL)
    words, rounds = _expand_key(key)
    j0 = iv + b"\x00\x00\x00\x01"
    ej0 = _encrypt_block(words, rounds, j0)
    h = int.from_bytes(_encrypt_block(words, rounds, bytes(16)), "big")
    s = _ghash(h, aad, ciphertext) ^ int.from_bytes(ej0, "big")
    if not hmac.compare_digest(s.to_bytes(TAG_LEN, "big"), tag):
        raise JweError(_CRYPTO_FAIL)
    return _ctr_xor(words, rounds, j0, ciphertext)


# --- RSAES-OAEP (SHA-256, MGF1-SHA-256, пустая метка) ---

def _mgf1_sha256(seed: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(hashlib.sha256(seed + counter.to_bytes(4, "big")).digest())
        counter += 1
    return bytes(out[:length])


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def oaep_encrypt(pub: Tuple[int, int], message: bytes) -> bytes:
    n, e = pub
    k = (n.bit_length() + 7) // 8
    h_len = 32
    if len(message) > k - 2 * h_len - 2:
        raise JweError("OAEP: сообщение длиннее ключа")
    l_hash = hashlib.sha256(b"").digest()
    ps = b"\x00" * (k - len(message) - 2 * h_len - 2)
    db = l_hash + ps + b"\x01" + message
    seed = secrets.token_bytes(h_len)
    masked_db = _xor_bytes(db, _mgf1_sha256(seed, k - h_len - 1))
    masked_seed = _xor_bytes(seed, _mgf1_sha256(masked_db, h_len))
    em = b"\x00" + masked_seed + masked_db
    c = pow(int.from_bytes(em, "big"), e, n)
    return c.to_bytes(k, "big")


def oaep_decrypt(priv: Tuple[int, int, int], ciphertext: bytes) -> bytes:
    n, _, _ = priv
    k = (n.bit_length() + 7) // 8
    h_len = 32
    if len(ciphertext) != k:
        raise JweError(_CRYPTO_FAIL)
    c_int = int.from_bytes(ciphertext, "big")
    if c_int >= n:
        raise JweError(_CRYPTO_FAIL)
    em = _rsa_private_op(priv, c_int).to_bytes(k, "big")
    if len(em) < 2 * h_len + 2 or em[0] != 0:
        raise JweError(_CRYPTO_FAIL)
    masked_seed = em[1:1 + h_len]
    masked_db = em[1 + h_len:]
    seed = _xor_bytes(masked_seed, _mgf1_sha256(masked_db, h_len))
    db = _xor_bytes(masked_db, _mgf1_sha256(seed, k - h_len - 1))
    if not hmac.compare_digest(db[:h_len], hashlib.sha256(b"").digest()):
        raise JweError(_CRYPTO_FAIL)
    rest = db[h_len:]
    idx = None
    for i, byte in enumerate(rest):
        if byte == 0x01:
            idx = i
            break
        if byte != 0x00:
            break
    if idx is None:
        raise JweError(_CRYPTO_FAIL)
    return rest[idx + 1:]


# --- Compact Serialization (5 частей) ---

Unwrap = Callable[[bytes], bytes]


def jwe_encrypt(plaintext: str, recipient_pub: Tuple[int, int]) -> str:
    """Оборачивает JWT в JWE для получателя с ключом recipient_pub."""
    cek = secrets.token_bytes(CEK_LEN)
    iv = secrets.token_bytes(IV_LEN)
    header = b64u_encode(canonical(
        {"alg": JWE_ALG, "enc": JWE_ENC, "typ": JWE_TYP}))
    aad = header.encode("ascii")
    ciphertext, tag = gcm_seal(cek, iv, plaintext.encode("utf-8"), aad)
    encrypted_key = oaep_encrypt(recipient_pub, cek)
    return ".".join([header, b64u_encode(encrypted_key), b64u_encode(iv),
                     b64u_encode(ciphertext), b64u_encode(tag)])


def jwe_decrypt(compact: str, unwrap: Unwrap) -> Tuple[str, bytes, str]:
    """Расшифровывает JWE; unwrap(encrypted_key) -> CEK.

    Возвращает (plaintext, iv, sha256(CEK) hex). Любая ошибка
    расшифровки — JweError с единым сообщением; ошибки формата и
    заголовка — JweError с конкретной причиной.
    """
    parts = compact.strip().split(".")
    if len(parts) != 5:
        raise JweError("JWE: ожидается 5 частей")
    try:
        header = json.loads(b64u_decode(parts[0]))
    except (ValueError, UnicodeDecodeError) as exc:
        raise JweError("JWE: заголовок не разбирается") from exc
    if not isinstance(header, dict):
        raise JweError("JWE: заголовок не является объектом")
    if header.get("alg") != JWE_ALG:
        raise JweError("JWE: неподдерживаемый alg (нужен RSA-OAEP-256)")
    if header.get("enc") != JWE_ENC:
        raise JweError("JWE: неподдерживаемый enc (нужен A256GCM)")
    if header.get("typ") != JWE_TYP:
        raise JweError("JWE: неподдерживаемый typ (нужен JWE)")
    encrypted_key = b64u_decode(parts[1])
    iv = b64u_decode(parts[2])
    ciphertext = b64u_decode(parts[3])
    tag = b64u_decode(parts[4])
    cek = unwrap(encrypted_key)
    if not isinstance(cek, (bytes, bytearray)) or len(cek) != CEK_LEN:
        raise JweError(_CRYPTO_FAIL)
    aad = parts[0].encode("ascii")
    plaintext = gcm_open(cek, iv, ciphertext, tag, aad)
    try:
        text = plaintext.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise JweError(_CRYPTO_FAIL) from exc
    cek_fp = hashlib.sha256(cek).hexdigest()
    return text, bytes(iv), cek_fp


def make_pem_unwrap(priv: Tuple[int, int, int]) -> Unwrap:
    """unwrap для программного ключа модели (--model-pem, стенд/CI)."""

    def unwrap(encrypted_key: bytes) -> bytes:
        return oaep_decrypt(priv, encrypted_key)

    return unwrap

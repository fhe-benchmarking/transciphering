#!/usr/bin/env python3

# Copyright (c) 2025 HomomorphicEncryption.org
# All rights reserved.
#
# This software is licensed under the terms of the Apache v2 License.
# See the LICENSE.md file for details.

"""
pasta.py - Reference Python implementation of the PASTA-3 stream cipher over F_p.

Matches the exact specification in isec-tugraz/hybrid-HE-framework
(ciphers/pasta_3/plain/pasta_3_plain.cpp):
  - State width: t = 128 words per half-state (2t = 256 key elements in F_p)
  - Rounds: R = 3 (Feistel S-boxes in rounds 0, 1; cube S-box in round 2)
  - Affine layers generated from SHAKE128(be64(nonce) || be64(block_counter))
  - Default prime modulus: p = 140737488486401 (48-bit prime, p == 1 mod 2^17,
    p > 2^47 so the 16384-term uint16 inner product never wraps mod p).
"""

import hashlib
import math
import os
import struct
from typing import List, Sequence, Tuple

PASTA_T = 128
PASTA_R = 3
PASTA_KEY_SIZE = 2 * PASTA_T

# 48-bit NTT-friendly prime: p = 2^47 + 2^17 + 1 = 140737488486401
# Satisfies p == 1 (mod 2^17) and (p - 1) / 2 > 16384 * 65535^2.
DEFAULT_MODULUS = 140737488486401
MAX_MODULUS = 1 << 60


def _validate_modulus(modulus: int) -> int:
    p = int(modulus)
    if p < 3 or p >= MAX_MODULUS:
        raise ValueError(f"Invalid PASTA-3 modulus {p} (must satisfy 3 <= p < 2^60)")
    return p


class _Shake128Stream:
    """Buffered XOF reader on top of Python stdlib hashlib.shake_128."""

    def __init__(self, seed_bytes: bytes, initial_size: int = 32768):
        self._shake = hashlib.shake_128(seed_bytes)
        self._buf = self._shake.digest(initial_size)
        self._pos = 0

    def read_u64_be(self) -> int:
        if self._pos + 8 > len(self._buf):
            new_len = max(len(self._buf) * 2, self._pos + 8)
            self._buf = self._shake.digest(new_len)
        val = int.from_bytes(self._buf[self._pos : self._pos + 8], "big")
        self._pos += 8
        return val


class Pasta3:
    """PASTA-3 stream cipher over prime field F_p (t=128, R=3)."""

    def __init__(self, key: Sequence[int], modulus: int = DEFAULT_MODULUS):
        if len(key) != PASTA_KEY_SIZE:
            raise ValueError(f"PASTA-3 key must have {PASTA_KEY_SIZE} elements, got {len(key)}")
        self.modulus = _validate_modulus(modulus)
        self.mask = (1 << self.modulus.bit_length()) - 1
        self.key = [int(x) % self.modulus for x in key]
        self._stream = None

    def _init_shake(self, nonce: int, block_counter: int) -> None:
        seed = struct.pack(">QQ", nonce & 0xFFFFFFFFFFFFFFFF, block_counter & 0xFFFFFFFFFFFFFFFF)
        self._stream = _Shake128Stream(seed)

    def _random_field_element(self, allow_zero: bool = True) -> int:
        p = self.modulus
        mask = self.mask
        stream = self._stream
        while True:
            ele = stream.read_u64_be() & mask
            if not allow_zero and ele == 0:
                continue
            if ele < p:
                return ele

    def _random_vector(self, allow_zero: bool = True) -> List[int]:
        return [self._random_field_element(allow_zero) for _ in range(PASTA_T)]

    def _calculate_row(self, prev_row: List[int], first_row: List[int]) -> List[int]:
        p = self.modulus
        last = prev_row[PASTA_T - 1]
        out = [(first_row[0] * last) % p]
        for j in range(1, PASTA_T):
            out.append((first_row[j] * last + prev_row[j - 1]) % p)
        return out

    def _matmul(self, state: List[int]) -> List[int]:
        p = self.modulus
        first_row = self._random_vector(allow_zero=False)
        curr_row = first_row
        new_state = [0] * PASTA_T
        for i in range(PASTA_T):
            acc = 0
            for j in range(PASTA_T):
                acc += curr_row[j] * state[j]
            new_state[i] = acc % p
            if i != PASTA_T - 1:
                curr_row = self._calculate_row(curr_row, first_row)
        return new_state

    def _add_rc(self, state: List[int]) -> List[int]:
        p = self.modulus
        return [(state[i] + self._random_field_element(True)) % p for i in range(PASTA_T)]

    def _mix(self, s1: List[int], s2: List[int]) -> Tuple[List[int], List[int]]:
        p = self.modulus
        new_s1 = [0] * PASTA_T
        new_s2 = [0] * PASTA_T
        for i in range(PASTA_T):
            s = s1[i] + s2[i]
            new_s1[i] = (s1[i] + s) % p
            new_s2[i] = (s2[i] + s) % p
        return new_s1, new_s2

    def _linear_layer(self, s1: List[int], s2: List[int]) -> Tuple[List[int], List[int]]:
        s1 = self._matmul(s1)
        s2 = self._matmul(s2)
        s1 = self._add_rc(s1)
        s2 = self._add_rc(s2)
        return self._mix(s1, s2)

    def _sbox_feistel(self, state: List[int]) -> List[int]:
        p = self.modulus
        new_state = [state[0]]
        for j in range(1, PASTA_T):
            prev = state[j - 1]
            new_state.append((prev * prev + state[j]) % p)
        return new_state

    def _sbox_cube(self, state: List[int]) -> List[int]:
        p = self.modulus
        return [pow(x, 3, p) for x in state]

    def keystream(self, nonce: int, block_counter: int) -> List[int]:
        self._init_shake(nonce, block_counter)
        s1 = list(self.key[:PASTA_T])
        s2 = list(self.key[PASTA_T:])
        for r in range(PASTA_R):
            s1, s2 = self._linear_layer(s1, s2)
            if r == PASTA_R - 1:
                s1 = self._sbox_cube(s1)
                s2 = self._sbox_cube(s2)
            else:
                s1 = self._sbox_feistel(s1)
                s2 = self._sbox_feistel(s2)
        s1, s2 = self._linear_layer(s1, s2)
        return s1


def keygen(seed=None, modulus: int = DEFAULT_MODULUS) -> Tuple[List[int], int]:
    """Generate a 256-word PASTA-3 secret key in F_p and a 64-bit nonce.

    When `seed` is None, both key and nonce are derived from independent OS CSPRNG
    entropy (`os.urandom(32)`). Deterministic `--seed` derivation is benchmark-only
    (for reproducible test runs, not a cryptographic KDF) and domain-separates the
    key and public nonce streams.
    """
    modulus = _validate_modulus(modulus)
    if seed is None:
        key_seed = os.urandom(32)
        nonce_seed = os.urandom(32)
    else:
        key_seed = f"pasta3-key:{seed}:{modulus}".encode("utf-8")
        nonce_seed = f"pasta3-nonce:{seed}:{modulus}".encode("utf-8")

    key_stream = _Shake128Stream(key_seed, initial_size=8192)
    mask = (1 << modulus.bit_length()) - 1
    key: List[int] = []
    while len(key) < PASTA_KEY_SIZE:
        ele = key_stream.read_u64_be() & mask
        if ele < modulus:
            key.append(ele)

    nonce_stream = _Shake128Stream(nonce_seed, initial_size=64)
    nonce = nonce_stream.read_u64_be()
    return key, nonce


def encrypt(
    plaintext: Sequence[int],
    key: Sequence[int],
    nonce: int,
    modulus: int = DEFAULT_MODULUS,
) -> List[int]:
    """Encrypt plaintext field elements with PASTA-3 in stream mode."""
    pasta = Pasta3(key, modulus)
    size = len(plaintext)
    num_blocks = math.ceil(size / PASTA_T)
    ciphertext = [int(x) % modulus for x in plaintext]
    for b in range(num_blocks):
        ks = pasta.keystream(nonce, b)
        base = b * PASTA_T
        end = min(base + PASTA_T, size)
        for i in range(base, end):
            ciphertext[i] = (ciphertext[i] + ks[i - base]) % modulus
    return ciphertext


def decrypt(
    ciphertext: Sequence[int],
    key: Sequence[int],
    nonce: int,
    modulus: int = DEFAULT_MODULUS,
) -> List[int]:
    """Decrypt PASTA-3 ciphertext field elements in stream mode."""
    pasta = Pasta3(key, modulus)
    size = len(ciphertext)
    num_blocks = math.ceil(size / PASTA_T)
    plaintext = [int(x) % modulus for x in ciphertext]
    for b in range(num_blocks):
        ks = pasta.keystream(nonce, b)
        base = b * PASTA_T
        end = min(base + PASTA_T, size)
        for i in range(base, end):
            plaintext[i] = (plaintext[i] - ks[i - base]) % modulus
    return plaintext

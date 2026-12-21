// Copyright (c) 2025 HomomorphicEncryption.org
// All rights reserved.
//
// This software is licensed under the terms of the Apache v2 License.
// See the LICENSE.md file for details.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace pasta {

// Self-contained, endian-independent FIPS 202 SHAKE128 (Keccak-f[1600], rate = 168 bytes).
class Shake128 {
 public:
  static constexpr size_t RATE_BYTES = 168;  // 1344 bits

  Shake128() { init(); }

  void init() {
    state_.fill(0);
    pos_ = 0;
    finalized_ = false;
  }

  void update(const uint8_t* data, size_t len) {
    size_t i = 0;
    while (i < len) {
      size_t take = RATE_BYTES - pos_;
      if (take > len - i) take = len - i;
      for (size_t j = 0; j < take; ++j) {
        xor_state_byte(pos_ + j, data[i + j]);
      }
      pos_ += take;
      i += take;
      if (pos_ == RATE_BYTES) {
        keccak_f1600();
        pos_ = 0;
      }
    }
  }

  void finalize() {
    if (finalized_) return;
    // FIPS 202 SHAKE domain separator 0x1F and multi-rate padding 0x80
    xor_state_byte(pos_, 0x1F);
    xor_state_byte(RATE_BYTES - 1, 0x80);
    keccak_f1600();
    pos_ = 0;
    finalized_ = true;
  }

  void squeeze(uint8_t* out, size_t len) {
    if (!finalized_) finalize();
    size_t i = 0;
    while (i < len) {
      if (pos_ == RATE_BYTES) {
        keccak_f1600();
        pos_ = 0;
      }
      size_t take = RATE_BYTES - pos_;
      if (take > len - i) take = len - i;
      for (size_t j = 0; j < take; ++j) {
        out[i + j] = get_state_byte(pos_ + j);
      }
      pos_ += take;
      i += take;
    }
  }

 private:
  std::array<uint64_t, 25> state_{};
  size_t pos_ = 0;
  bool finalized_ = false;

  inline void xor_state_byte(size_t byte_idx, uint8_t val) {
    state_[byte_idx >> 3] ^= static_cast<uint64_t>(val) << ((byte_idx & 7U) * 8U);
  }

  inline uint8_t get_state_byte(size_t byte_idx) const {
    return static_cast<uint8_t>((state_[byte_idx >> 3] >> ((byte_idx & 7U) * 8U)) & 0xFFULL);
  }

  static inline uint64_t rotl64(uint64_t x, unsigned n) {
    return (x << n) | (x >> (64 - n));
  }

  void keccak_f1600() {
    static constexpr uint64_t RC[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
        0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
        0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
        0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
        0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
        0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
        0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
    };

    static constexpr unsigned RHO[24] = {
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
        27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
    };

    static constexpr unsigned PI[24] = {
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
        15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
    };

    auto& A = state_;
    for (int round = 0; round < 24; ++round) {
      // Theta
      uint64_t C[5];
      for (int x = 0; x < 5; ++x) {
        C[x] = A[x] ^ A[x + 5] ^ A[x + 10] ^ A[x + 15] ^ A[x + 20];
      }
      for (int x = 0; x < 5; ++x) {
        uint64_t D = C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1);
        for (int y = 0; y < 25; y += 5) {
          A[y + x] ^= D;
        }
      }

      // Rho and Pi
      uint64_t t = A[1];
      for (int i = 0; i < 24; ++i) {
        unsigned j = PI[i];
        uint64_t tmp = A[j];
        A[j] = rotl64(t, RHO[i]);
        t = tmp;
      }

      // Chi
      for (int y = 0; y < 25; y += 5) {
        uint64_t b0 = A[y + 0], b1 = A[y + 1], b2 = A[y + 2], b3 = A[y + 3], b4 = A[y + 4];
        A[y + 0] = b0 ^ ((~b1) & b2);
        A[y + 1] = b1 ^ ((~b2) & b3);
        A[y + 2] = b2 ^ ((~b3) & b4);
        A[y + 3] = b3 ^ ((~b4) & b0);
        A[y + 4] = b4 ^ ((~b0) & b1);
      }

      // Iota
      A[0] ^= RC[round];
    }
  }
};

}  // namespace pasta

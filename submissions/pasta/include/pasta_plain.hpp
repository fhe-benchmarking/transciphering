// Copyright (c) 2025 HomomorphicEncryption.org
// All rights reserved.
//
// This software is licensed under the terms of the Apache v2 License.
// See the LICENSE.md file for details.

#pragma once

#include <array>
#include <cstdint>
#include <stdexcept>
#include <vector>

#include "shake128.hpp"

namespace pasta {

constexpr size_t PASTA_T = 128;
constexpr size_t PASTA_R = 3;
constexpr size_t PASTA_KEY_SIZE = 2 * PASTA_T;
constexpr uint64_t DEFAULT_MODULUS = 140737488486401ULL;  // 48-bit prime: 2^47 + 2^17 + 1
constexpr uint64_t MAX_PASTA_MODULUS = (1ULL << 60);      // guarantees matmul __uint128_t & add safety

using Block = std::array<uint64_t, PASTA_T>;
using Matrix = std::array<Block, PASTA_T>;

struct AffineLayer {
  Matrix mat1;
  Matrix mat2;
  Block rc1;
  Block rc2;
};

inline void store_be64(uint8_t dst[8], uint64_t x) {
  dst[0] = static_cast<uint8_t>((x >> 56) & 0xFFU);
  dst[1] = static_cast<uint8_t>((x >> 48) & 0xFFU);
  dst[2] = static_cast<uint8_t>((x >> 40) & 0xFFU);
  dst[3] = static_cast<uint8_t>((x >> 32) & 0xFFU);
  dst[4] = static_cast<uint8_t>((x >> 24) & 0xFFU);
  dst[5] = static_cast<uint8_t>((x >> 16) & 0xFFU);
  dst[6] = static_cast<uint8_t>((x >> 8) & 0xFFU);
  dst[7] = static_cast<uint8_t>(x & 0xFFU);
}

inline uint64_t from_be64(const uint8_t b[8]) {
  return (static_cast<uint64_t>(b[0]) << 56) |
         (static_cast<uint64_t>(b[1]) << 48) |
         (static_cast<uint64_t>(b[2]) << 40) |
         (static_cast<uint64_t>(b[3]) << 32) |
         (static_cast<uint64_t>(b[4]) << 24) |
         (static_cast<uint64_t>(b[5]) << 16) |
         (static_cast<uint64_t>(b[6]) << 8) |
         static_cast<uint64_t>(b[7]);
}

class PastaPlain {
 public:
  explicit PastaPlain(uint64_t modulus) : p_(modulus) {
    if (p_ < 3 || p_ >= MAX_PASTA_MODULUS) {
      throw std::invalid_argument("Invalid PASTA modulus (must satisfy 3 <= p < 2^60)");
    }
    uint64_t tmp = p_;
    unsigned bits = 0;
    while (tmp) {
      ++bits;
      tmp >>= 1;
    }
    mask_ = (1ULL << bits) - 1ULL;
  }

  uint64_t modulus() const { return p_; }

  std::array<AffineLayer, PASTA_R + 1> generate_layers(uint64_t nonce,
                                                       uint64_t block_counter) const {
    Shake128 shake;
    init_shake(shake, nonce, block_counter);
    std::array<AffineLayer, PASTA_R + 1> layers;
    for (size_t r = 0; r <= PASTA_R; ++r) {
      layers[r].mat1 = get_random_matrix(shake);
      layers[r].mat2 = get_random_matrix(shake);
      layers[r].rc1 = get_random_vector(shake, true);
      layers[r].rc2 = get_random_vector(shake, true);
    }
    return layers;
  }

  Block keystream(const std::vector<uint64_t>& key, uint64_t nonce,
                  uint64_t block_counter) const {
    if (key.size() != PASTA_KEY_SIZE) {
      throw std::invalid_argument("PASTA-3 key must have 256 elements");
    }
    auto layers = generate_layers(nonce, block_counter);
    Block s1{}, s2{};
    for (size_t i = 0; i < PASTA_T; ++i) {
      s1[i] = key[i] % p_;
      s2[i] = key[PASTA_T + i] % p_;
    }

    for (size_t r = 0; r < PASTA_R; ++r) {
      apply_linear(layers[r], s1, s2);
      if (r == PASTA_R - 1) {
        sbox_cube(s1);
        sbox_cube(s2);
      } else {
        sbox_feistel(s1);
        sbox_feistel(s2);
      }
    }
    apply_linear(layers[PASTA_R], s1, s2);
    return s1;
  }

  std::vector<uint64_t> encrypt(const std::vector<uint64_t>& pt,
                                const std::vector<uint64_t>& key,
                                uint64_t nonce) const {
    std::vector<uint64_t> ct(pt.size());
    size_t num_blocks = (pt.size() + PASTA_T - 1) / PASTA_T;
    for (size_t b = 0; b < num_blocks; ++b) {
      Block ks = keystream(key, nonce, b);
      for (size_t i = 0; i < PASTA_T && b * PASTA_T + i < pt.size(); ++i) {
        ct[b * PASTA_T + i] =
            static_cast<uint64_t>((static_cast<__uint128_t>(pt[b * PASTA_T + i]) + ks[i]) % p_);
      }
    }
    return ct;
  }

  std::vector<uint64_t> decrypt(const std::vector<uint64_t>& ct,
                                const std::vector<uint64_t>& key,
                                uint64_t nonce) const {
    std::vector<uint64_t> pt(ct.size());
    size_t num_blocks = (ct.size() + PASTA_T - 1) / PASTA_T;
    for (size_t b = 0; b < num_blocks; ++b) {
      Block ks = keystream(key, nonce, b);
      for (size_t i = 0; i < PASTA_T && b * PASTA_T + i < ct.size(); ++i) {
        uint64_t c = ct[b * PASTA_T + i] % p_;
        pt[b * PASTA_T + i] = (c >= ks[i]) ? (c - ks[i]) : (c + p_ - ks[i]);
      }
    }
    return pt;
  }

 private:
  uint64_t p_;
  uint64_t mask_;

  static void init_shake(Shake128& shake, uint64_t nonce, uint64_t block_counter) {
    uint8_t seed[16];
    store_be64(seed, nonce);
    store_be64(seed + 8, block_counter);
    shake.init();
    shake.update(seed, 16);
    shake.finalize();
  }

  uint64_t random_field_element(Shake128& shake, bool allow_zero) const {
    uint8_t buf[8];
    while (true) {
      shake.squeeze(buf, 8);
      uint64_t ele = from_be64(buf) & mask_;
      if (!allow_zero && ele == 0) continue;
      if (ele < p_) return ele;
    }
  }

  Block get_random_vector(Shake128& shake, bool allow_zero) const {
    Block out{};
    for (size_t i = 0; i < PASTA_T; ++i) {
      out[i] = random_field_element(shake, allow_zero);
    }
    return out;
  }

  Block calculate_row(const Block& prev_row, const Block& first_row) const {
    Block out{};
    uint64_t last = prev_row[PASTA_T - 1];
    for (size_t j = 0; j < PASTA_T; ++j) {
      uint64_t tmp = static_cast<uint64_t>((static_cast<__uint128_t>(first_row[j]) * last) % p_);
      if (j > 0) {
        tmp += prev_row[j - 1];
        if (tmp >= p_) tmp -= p_;
      }
      out[j] = tmp;
    }
    return out;
  }

  Matrix get_random_matrix(Shake128& shake) const {
    Matrix mat{};
    mat[0] = get_random_vector(shake, false);
    for (size_t i = 1; i < PASTA_T; ++i) {
      mat[i] = calculate_row(mat[i - 1], mat[0]);
    }
    return mat;
  }

  void matmul(const Matrix& m, Block& state) const {
    Block next{};
    for (size_t i = 0; i < PASTA_T; ++i) {
      __uint128_t acc = 0;
      for (size_t j = 0; j < PASTA_T; ++j) {
        acc += static_cast<__uint128_t>(m[i][j]) * state[j];
      }
      next[i] = static_cast<uint64_t>(acc % p_);
    }
    state = next;
  }

  void apply_linear(const AffineLayer& layer, Block& s1, Block& s2) const {
    matmul(layer.mat1, s1);
    matmul(layer.mat2, s2);
    for (size_t i = 0; i < PASTA_T; ++i) {
      uint64_t a = s1[i] + layer.rc1[i];
      if (a >= p_) a -= p_;
      uint64_t b = s2[i] + layer.rc2[i];
      if (b >= p_) b -= p_;
      uint64_t sum = a + b;
      if (sum >= p_) sum -= p_;
      uint64_t n1 = a + sum;
      if (n1 >= p_) n1 -= p_;
      uint64_t n2 = b + sum;
      if (n2 >= p_) n2 -= p_;
      s1[i] = n1;
      s2[i] = n2;
    }
  }

  void sbox_feistel(Block& s) const {
    Block next{};
    next[0] = s[0];
    for (size_t j = 1; j < PASTA_T; ++j) {
      uint64_t sq = static_cast<uint64_t>((static_cast<__uint128_t>(s[j - 1]) * s[j - 1]) % p_);
      uint64_t v = sq + s[j];
      if (v >= p_) v -= p_;
      next[j] = v;
    }
    s = next;
  }

  void sbox_cube(Block& s) const {
    for (size_t j = 0; j < PASTA_T; ++j) {
      uint64_t sq = static_cast<uint64_t>((static_cast<__uint128_t>(s[j]) * s[j]) % p_);
      s[j] = static_cast<uint64_t>((static_cast<__uint128_t>(sq) * s[j]) % p_);
    }
  }
};

}  // namespace pasta

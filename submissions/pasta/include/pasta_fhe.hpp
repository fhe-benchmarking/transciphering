// Copyright (c) 2025 HomomorphicEncryption.org
// All rights reserved.
//
// This software is licensed under the terms of the Apache v2 License.
// See the LICENSE.md file for details.

#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <exception>
#include <mutex>
#include <random>
#include <set>
#include <stdexcept>
#include <utility>
#include <vector>

#ifdef _OPENMP
#include <omp.h>
#endif

#include "fhe_params.hpp"
#include "pasta_plain.hpp"

namespace pasta {

// Thread-safe one-time warmup of OpenFHE PackedEncoding static CRT/NTT tables for (p, m).
inline void ensure_packed_encoding_warmed(const CryptoContext<DCRTPoly>& cc) {
  static std::mutex mu;
  static std::set<std::pair<uint64_t, uint32_t>> warmed;
  const uint64_t p = cc->GetCryptoParameters()->GetPlaintextModulus();
  const uint32_t m = static_cast<uint32_t>(2 * cc->GetRingDimension());
  const std::pair<uint64_t, uint32_t> key{p, m};
  std::lock_guard<std::mutex> lock(mu);
  if (warmed.find(key) == warmed.end()) {
    (void)cc->MakePackedPlaintext(std::vector<int64_t>{0});
    warmed.insert(key);
  }
}

inline size_t checked_stride(const CryptoContext<DCRTPoly>& cc) {
  const size_t N = cc->GetRingDimension();
  if (N < 2 * PASTA_T || (N % (2 * PASTA_T)) != 0) {
    throw std::invalid_argument("Ring dimension N must be a multiple of 2 * PASTA_T");
  }
  return (N / 2) / PASTA_T;
}

// Pack PASTA-3 secret key (256 words) into a single SIMD plaintext using strided
// two-row layout:
//   Row 0 [0 .. H-1]:   slot(j * stride + b) = key[j]            (state1)
//   Row 1 [H .. N-1]:   slot(H + j * stride + b) = key[128 + j]  (state2)
// for every word j in 0..127 and every block lane b in 0..stride-1.
inline Plaintext encode_pasta_key(const CryptoContext<DCRTPoly>& cc,
                                  const std::vector<uint64_t>& key) {
  if (key.size() != PASTA_KEY_SIZE) {
    throw std::invalid_argument("PASTA-3 key must have 256 words");
  }
  const size_t N = cc->GetRingDimension();
  const size_t H = N / 2;
  const size_t stride = checked_stride(cc);
  const uint64_t p = cc->GetCryptoParameters()->GetPlaintextModulus();

  std::vector<int64_t> slots(N, 0);
  for (size_t j = 0; j < PASTA_T; ++j) {
    if (key[j] >= p || key[PASTA_T + j] >= p) {
      throw std::invalid_argument("encode_pasta_key: key word >= plaintext modulus");
    }
    const int64_t k1 = static_cast<int64_t>(key[j]);
    const int64_t k2 = static_cast<int64_t>(key[PASTA_T + j]);
    const size_t base0 = j * stride;
    const size_t base1 = H + j * stride;
    for (size_t b = 0; b < stride; ++b) {
      slots[base0 + b] = k1;
      slots[base1 + b] = k2;
    }
  }
  return cc->MakePackedPlaintext(slots);
}

// Pack up to B_cap = stride symmetric PASTA ciphertext blocks (starting at block_offset)
// into BOTH Row 0 and Row 1: slot(j * stride + b) and slot(H + j * stride + b) hold
// sym_ct[(block_offset + b)*128 + j], matching eval_pasta_final_linear_layer which outputs
// the PASTA keystream into both rows without ever materializing truncated state2_final.
inline Plaintext encode_sym_ciphertext_batch(const CryptoContext<DCRTPoly>& cc,
                                             const std::vector<uint64_t>& sym_ct,
                                             size_t block_offset,
                                             size_t num_blocks_in_batch) {
  const size_t N = cc->GetRingDimension();
  const size_t H = N / 2;
  const size_t stride = checked_stride(cc);
  const uint64_t p = cc->GetCryptoParameters()->GetPlaintextModulus();
  if (num_blocks_in_batch == 0 || num_blocks_in_batch > stride) {
    throw std::invalid_argument("num_blocks_in_batch out of range [1, stride]");
  }
  std::vector<int64_t> slots(N, 0);
  for (size_t b = 0; b < num_blocks_in_batch; ++b) {
    const size_t base_idx = (block_offset + b) * PASTA_T;
    for (size_t j = 0; j < PASTA_T; ++j) {
      if (base_idx + j < sym_ct.size()) {
        if (sym_ct[base_idx + j] >= p) {
          throw std::invalid_argument(
              "encode_sym_ciphertext_batch: ciphertext word >= plaintext modulus");
        }
        const int64_t v = static_cast<int64_t>(sym_ct[base_idx + j]);
        slots[j * stride + b] = v;
        slots[H + j * stride + b] = v;
      }
    }
  }
  return cc->MakePackedPlaintext(slots);
}

namespace detail {

template <typename Fn>
inline void omp_parallel_for_static(int begin, int end, Fn&& fn) {
  std::exception_ptr eptr;
#pragma omp parallel for schedule(static)
  for (int i = begin; i < end; ++i) {
    try {
      fn(i);
    } catch (...) {
#pragma omp critical
      {
        if (!eptr) eptr = std::current_exception();
      }
    }
  }
  if (eptr) std::rethrow_exception(eptr);
}

template <typename Fn>
inline void omp_parallel_for_dynamic(int begin, int end, Fn&& fn) {
  std::exception_ptr eptr;
#pragma omp parallel for schedule(dynamic, 1)
  for (int i = begin; i < end; ++i) {
    try {
      fn(i);
    } catch (...) {
#pragma omp critical
      {
        if (!eptr) eptr = std::current_exception();
      }
    }
  }
  if (eptr) std::rethrow_exception(eptr);
}

// Unified BSGS (N1=16, N2=8) PASTA-3 affine linear layer with hoisted baby steps and OpenMP.
// - Standard / final layer (`ct_v == nullptr`): evaluates M * ct_s + rc, then mix.
//   When `is_final_layer == true`, Row 0 is scaled by 2 (2*mat1, 2*rc1 mod p), unused words
//   with `blk * PASTA_T + row >= valid_words_in_batch` are zeroed, and mix computes
//   `res + swap(res)` so both rows hold the keystream `2a + b` (never materializing `s2_final`).
// - Fused Feistel layer (`ct_v != nullptr`): evaluates (M * ct_s + M_no_col0 * ct_v) + rc,
//   then mix, eliminating the 48-bit Feistel mask noise while sharing the 7 giant-step rotations.
inline Ciphertext<DCRTPoly> eval_pasta_linear_layer_impl(
    const CryptoContext<DCRTPoly>& cc,
    const Ciphertext<DCRTPoly>& ct_s,
    const Ciphertext<DCRTPoly>* ct_v,
    const std::vector<AffineLayer>& block_layers_for_round,
    bool is_final_layer,
    size_t valid_words_in_batch) {
  const size_t N = cc->GetRingDimension();
  const size_t H = N / 2;
  const size_t stride = checked_stride(cc);
  const uint32_t m = static_cast<uint32_t>(2 * N);
  const uint64_t p = cc->GetCryptoParameters()->GetPlaintextModulus();
  const size_t B = block_layers_for_round.size();
  if (B == 0 || B > stride) {
    throw std::invalid_argument("eval_pasta_linear_layer: B out of range [1, stride]");
  }
  if (ct_v != nullptr && is_final_layer) {
    throw std::invalid_argument("Feistel fusion cannot be combined with final linear layer");
  }

  ensure_packed_encoding_warmed(cc);

  // 1. Baby steps: hoisted rotations by 0, 1*stride, ..., (BSGS_N1 - 1)*stride
  auto precomp_s = cc->EvalFastRotationPrecompute(ct_s);
  std::vector<Ciphertext<DCRTPoly>> baby_s(BSGS_N1);
  baby_s[0] = ct_s;

  std::vector<Ciphertext<DCRTPoly>> baby_v;
  if (ct_v != nullptr) {
    auto precomp_v = cc->EvalFastRotationPrecompute(*ct_v);
    baby_v.resize(BSGS_N1);
    baby_v[0] = *ct_v;
    const int n_steps = static_cast<int>(BSGS_N1 - 1);
    omp_parallel_for_static(0, 2 * n_steps, [&](int idx) {
      const int b_step = (idx % n_steps) + 1;
      const uint32_t rot_step = static_cast<uint32_t>(b_step * stride);
      if (idx < n_steps) {
        baby_s[b_step] = cc->EvalFastRotation(ct_s, rot_step, m, precomp_s);
      } else {
        baby_v[b_step] = cc->EvalFastRotation(*ct_v, rot_step, m, precomp_v);
      }
    });
  } else {
    omp_parallel_for_static(1, static_cast<int>(BSGS_N1), [&](int b_step) {
      baby_s[b_step] = cc->EvalFastRotation(ct_s, static_cast<uint32_t>(b_step * stride), m,
                                            precomp_s);
    });
  }

  // 2. Giant steps: flatten all BSGS_N2 * BSGS_N1 = 128 diagonal products across OpenMP threads
  std::vector<Ciphertext<DCRTPoly>> prods(BSGS_N2 * BSGS_N1);
  omp_parallel_for_static(0, static_cast<int>(BSGS_N2 * BSGS_N1), [&](int idx) {
    const size_t g = static_cast<size_t>(idx) / BSGS_N1;
    const size_t b_step = static_cast<size_t>(idx) % BSGS_N1;
    const size_t g_shift = g * BSGS_N1;
    std::vector<int64_t> diag_s(N, 0);
    std::vector<int64_t> diag_v;
    if (ct_v != nullptr) {
      diag_v.assign(N, 0);
    }
    for (size_t jp = 0; jp < PASTA_T; ++jp) {
      const size_t row = (jp + PASTA_T - g_shift) % PASTA_T;
      const size_t col = (jp + b_step) % PASTA_T;
      const size_t base0 = jp * stride;
      const size_t base1 = H + jp * stride;
      for (size_t blk = 0; blk < B; ++blk) {
        if (is_final_layer && blk * PASTA_T + row >= valid_words_in_batch) {
          continue;
        }
        uint64_t m1 = block_layers_for_round[blk].mat1[row][col];
        const uint64_t m2 = block_layers_for_round[blk].mat2[row][col];
        if (is_final_layer) {
          m1 += m1;
          if (m1 >= p) m1 -= p;
        }
        diag_s[base0 + blk] = static_cast<int64_t>(m1);
        diag_s[base1 + blk] = static_cast<int64_t>(m2);
        if (ct_v != nullptr && col != 0) {
          diag_v[base0 + blk] = static_cast<int64_t>(m1);
          diag_v[base1 + blk] = static_cast<int64_t>(m2);
        }
      }
    }
    Plaintext pt_s = cc->MakePackedPlaintext(diag_s);
    auto prod = cc->EvalMult(baby_s[b_step], pt_s);
    if (ct_v != nullptr) {
      Plaintext pt_v = cc->MakePackedPlaintext(diag_v);
      auto prod_v = cc->EvalMult(baby_v[b_step], pt_v);
      cc->EvalAddInPlace(prod, prod_v);
    }
    prods[idx] = std::move(prod);
  });

  std::vector<Ciphertext<DCRTPoly>> giant(BSGS_N2);
  omp_parallel_for_dynamic(0, static_cast<int>(BSGS_N2), [&](int g) {
    const size_t base = static_cast<size_t>(g) * BSGS_N1;
    Ciphertext<DCRTPoly> acc = prods[base];
    for (size_t b_step = 1; b_step < BSGS_N1; ++b_step) {
      cc->EvalAddInPlace(acc, prods[base + b_step]);
    }
    if (g > 0) {
      giant[g] = cc->EvalRotate(acc, static_cast<int32_t>(base * stride));
    } else {
      giant[g] = std::move(acc);
    }
  });

  Ciphertext<DCRTPoly> res = giant[0];
  for (size_t g = 1; g < BSGS_N2; ++g) {
    cc->EvalAddInPlace(res, giant[g]);
  }

  // 3. Add round constants rc1 (Row 0, scaled by 2 on final layer) and rc2 (Row 1)
  std::vector<int64_t> rc_slots(N, 0);
  for (size_t j = 0; j < PASTA_T; ++j) {
    const size_t base0 = j * stride;
    const size_t base1 = H + j * stride;
    for (size_t blk = 0; blk < B; ++blk) {
      if (is_final_layer && blk * PASTA_T + j >= valid_words_in_batch) {
        continue;
      }
      uint64_t r1 = block_layers_for_round[blk].rc1[j];
      if (is_final_layer) {
        r1 += r1;
        if (r1 >= p) r1 -= p;
      }
      rc_slots[base0 + blk] = static_cast<int64_t>(r1);
      rc_slots[base1 + blk] = static_cast<int64_t>(block_layers_for_round[blk].rc2[j]);
    }
  }
  Plaintext rc_pt = cc->MakePackedPlaintext(rc_slots);
  cc->EvalAddInPlace(res, rc_pt);

  // 4. Mix via row swap (automorphism 2N-1)
  auto swapped = cc->EvalRotate(res, static_cast<int32_t>(H));
  if (is_final_layer) {
    // T' = (2a, b) => T' + swap(T') = (2a + b, 2a + b) = keystream in both rows
    return cc->EvalAdd(res, swapped);
  }
  // Intermediate rounds: (a, b) => (2a + b, a + 2b)
  auto doubled = cc->EvalAdd(res, res);
  return cc->EvalAdd(doubled, swapped);
}

}  // namespace detail

// Homomorphic PASTA-3 affine linear layer (matmul(s1), matmul(s2), add_rc, mix).
inline Ciphertext<DCRTPoly> eval_pasta_linear_layer(
    const CryptoContext<DCRTPoly>& cc,
    const Ciphertext<DCRTPoly>& ct,
    const std::vector<AffineLayer>& block_layers_for_round,
    bool is_final_layer = false,
    size_t valid_words_in_batch = std::numeric_limits<size_t>::max()) {
  return detail::eval_pasta_linear_layer_impl(cc, ct, nullptr, block_layers_for_round,
                                              is_final_layer, valid_words_in_batch);
}

inline Ciphertext<DCRTPoly> eval_pasta_final_linear_layer(
    const CryptoContext<DCRTPoly>& cc,
    const Ciphertext<DCRTPoly>& ct,
    const std::vector<AffineLayer>& block_layers_for_round,
    size_t valid_words_in_batch = std::numeric_limits<size_t>::max()) {
  return detail::eval_pasta_linear_layer_impl(cc, ct, nullptr, block_layers_for_round,
                                              /*is_final_layer=*/true, valid_words_in_batch);
}

// Fused Feistel-mask + PASTA-3 affine linear layer:
// Computes Linear(s + mask_nonzero_j * v) = (M * s + M_no_col0 * v) + rc, then mix().
inline Ciphertext<DCRTPoly> eval_pasta_linear_layer_feistel_fused(
    const CryptoContext<DCRTPoly>& cc,
    const Ciphertext<DCRTPoly>& ct_s,
    const Ciphertext<DCRTPoly>& ct_v,
    const std::vector<AffineLayer>& block_layers_for_round) {
  return detail::eval_pasta_linear_layer_impl(cc, ct_s, &ct_v, block_layers_for_round,
                                              /*is_final_layer=*/false,
                                              std::numeric_limits<size_t>::max());
}

// Homomorphic Cube S-box: new[j] = s[j]^3
inline Ciphertext<DCRTPoly> eval_pasta_cube(const CryptoContext<DCRTPoly>& cc,
                                            const Ciphertext<DCRTPoly>& ct) {
  auto sq = cc->EvalSquare(ct);
  return cc->EvalMult(sq, ct);
}

// Evaluate PASTA-3 homomorphic decryption for one ciphertext batch of `num_blocks_in_batch`
// blocks starting at `block_offset`. Returns a ciphertext encrypting plaintext words in both
// Row 0 and Row 1 at slots `j * stride + b` (and `H + j * stride + b`).
struct PastaBatchTimings {
  double layer_gen_sec = 0.0;
  double linear_sec = 0.0;
  double sbox_sec = 0.0;
  double subtract_sec = 0.0;
};

inline Ciphertext<DCRTPoly> eval_pasta_decrypt_batch(
    const CryptoContext<DCRTPoly>& cc,
    const Ciphertext<DCRTPoly>& enc_key,
    const std::vector<uint64_t>& sym_ct,
    uint64_t modulus,
    uint64_t nonce,
    size_t block_offset,
    size_t num_blocks_in_batch,
    PastaBatchTimings* timings = nullptr) {
  const size_t stride = checked_stride(cc);
  if (num_blocks_in_batch == 0 || num_blocks_in_batch > stride) {
    throw std::invalid_argument("eval_pasta_decrypt_batch: num_blocks_in_batch out of range");
  }
  if (modulus != cc->GetCryptoParameters()->GetPlaintextModulus()) {
    throw std::invalid_argument("eval_pasta_decrypt_batch: modulus mismatch with CryptoContext");
  }

  PastaPlain plain(modulus);
  Timer t;

  // Generate affine layers for all blocks in this batch (parallel over blocks)
  std::vector<std::array<AffineLayer, PASTA_R + 1>> all_layers(num_blocks_in_batch);
  detail::omp_parallel_for_static(0, static_cast<int>(num_blocks_in_batch), [&](int b) {
    all_layers[b] = plain.generate_layers(nonce, block_offset + static_cast<size_t>(b));
  });
  if (timings) timings->layer_gen_sec += t.elapsed_sec();

  auto get_round_layers = [&](size_t r) {
    std::vector<AffineLayer> round_layers(num_blocks_in_batch);
    for (size_t b = 0; b < num_blocks_in_batch; ++b) {
      round_layers[b] = all_layers[b][r];
    }
    return round_layers;
  };

  const int32_t stride_i32 = static_cast<int32_t>(stride);

  // Round 0 linear layer
  t.reset();
  Ciphertext<DCRTPoly> state = eval_pasta_linear_layer(cc, enc_key, get_round_layers(0));
  if (timings) timings->linear_sec += t.elapsed_sec();

  // Rounds 0 and 1: Feistel S-box fused with next linear layer (saves 2x ~55-bit mask noise)
  for (size_t r = 0; r < PASTA_R - 1; ++r) {
    t.reset();
    auto sq = cc->EvalSquare(state);
    auto v = cc->EvalRotate(sq, -stride_i32);
    if (timings) timings->sbox_sec += t.elapsed_sec();

    t.reset();
    state = eval_pasta_linear_layer_feistel_fused(cc, state, v, get_round_layers(r + 1));
    if (timings) timings->linear_sec += t.elapsed_sec();
  }

  // Round 2: Cube S-box
  t.reset();
  state = eval_pasta_cube(cc, state);
  if (timings) timings->sbox_sec += t.elapsed_sec();

  // Final linear layer (r = PASTA_R): outputs keystream into both Row 0 and Row 1,
  // zeroing any unused trailing words in a partial block (e.g. toy j = 8..127).
  const size_t base_word = block_offset * PASTA_T;
  const size_t valid_words_in_batch =
      (base_word < sym_ct.size())
          ? std::min(num_blocks_in_batch * PASTA_T, sym_ct.size() - base_word)
          : 0;
  t.reset();
  state = eval_pasta_final_linear_layer(cc, state, get_round_layers(PASTA_R), valid_words_in_batch);
  if (timings) timings->linear_sec += t.elapsed_sec();

  // Plaintext = sym_ct - keystream (in both Row 0 and Row 1)
  t.reset();
  Plaintext sym_pt = encode_sym_ciphertext_batch(cc, sym_ct, block_offset, num_blocks_in_batch);
  auto pt_ct = cc->EvalSub(sym_pt, state);
  if (timings) timings->subtract_sec += t.elapsed_sec();
  return pt_ct;
}

// Evaluate inner product over transciphered ciphertext(s) for benchmark instance `size`.
// Places the exact integer inner product (mod p, with (p-1)/2 > max_ip so never wraps) in slot 0.
inline Ciphertext<DCRTPoly> eval_inner_product(
    const CryptoContext<DCRTPoly>& cc,
    const std::vector<Ciphertext<DCRTPoly>>& transciphered_cts,
    int size) {
  const auto cfg = get_instance_config(size);
  const size_t stride = checked_stride(cc);

  if (cfg.num_blocks == 1) {
    // toy (8 values: 4+4) or small (128 values: 64+64)
    if (transciphered_cts.size() != 1) {
      throw std::runtime_error("Expected 1 ciphertext for toy/small");
    }
    const size_t half_vals = cfg.db_size / 2;  // 4 for toy, 64 for small
    auto shifted = cc->EvalRotate(transciphered_cts[0], static_cast<int32_t>(half_vals * stride));
    auto prod = cc->EvalMult(transciphered_cts[0], shifted);
    for (size_t step = half_vals / 2; step >= 1; step /= 2) {
      auto r = cc->EvalRotate(prod, static_cast<int32_t>(step * stride));
      cc->EvalAddInPlace(prod, r);
    }
    return prod;
  }

  if (cfg.num_blocks <= stride) {
    // medium (16 blocks = 8 + 8 in 1 ciphertext)
    if (transciphered_cts.size() != 1) {
      throw std::runtime_error("Expected 1 ciphertext for medium");
    }
    const size_t half_blocks = cfg.num_blocks / 2;  // 8
    auto shifted = cc->EvalRotate(transciphered_cts[0], static_cast<int32_t>(half_blocks));
    auto prod = cc->EvalMult(transciphered_cts[0], shifted);

    // Sum across blocks b = 0..half_blocks-1 into b = 0
    for (size_t step = half_blocks / 2; step >= 1; step /= 2) {
      auto r = cc->EvalRotate(prod, static_cast<int32_t>(step));
      cc->EvalAddInPlace(prod, r);
    }
    // Sum across words j = 0..127 into j = 0 (slot 0)
    for (size_t step = PASTA_T / 2; step >= 1; step /= 2) {
      auto r = cc->EvalRotate(prod, static_cast<int32_t>(step * stride));
      cc->EvalAddInPlace(prod, r);
    }
    return prod;
  }

  // large (256 blocks = 2 ciphertexts of 128 blocks each)
  if (transciphered_cts.size() % 2 != 0 || transciphered_cts.empty()) {
    throw std::runtime_error("Expected non-empty even number of ciphertexts for large");
  }
  const size_t half_cts = transciphered_cts.size() / 2;
  Ciphertext<DCRTPoly> prod;
  for (size_t c = 0; c < half_cts; ++c) {
    auto p_ct = cc->EvalMult(transciphered_cts[c], transciphered_cts[c + half_cts]);
    if (c == 0) {
      prod = p_ct;
    } else {
      cc->EvalAddInPlace(prod, p_ct);
    }
  }

  // Sum across all packed blocks b = 0..stride-1 into b = 0
  for (size_t step = stride / 2; step >= 1; step /= 2) {
    auto r = cc->EvalRotate(prod, static_cast<int32_t>(step));
    cc->EvalAddInPlace(prod, r);
  }
  // Sum across words j = 0..127 into j = 0 (slot 0)
  for (size_t step = PASTA_T / 2; step >= 1; step /= 2) {
    auto r = cc->EvalRotate(prod, static_cast<int32_t>(step * stride));
    cc->EvalAddInPlace(prod, r);
  }
  return prod;
}

// Add a server-sampled uniform random F_p mask to slots 1..N-1 (leaving slot 0 unchanged)
// so non-target slots of ip_ct do not leak partial sums at zero multiplicative noise cost.
inline Ciphertext<DCRTPoly> mask_non_zero_slots(const CryptoContext<DCRTPoly>& cc,
                                                const Ciphertext<DCRTPoly>& ct) {
  const size_t N = cc->GetRingDimension();
  const uint64_t p = cc->GetCryptoParameters()->GetPlaintextModulus();
  auto& prng = PseudoRandomNumberGenerator::GetPRNG();
  std::uniform_int_distribution<uint64_t> dist(0, p - 1);

  std::vector<int64_t> mask(N, 0);
  mask[0] = 0;
  for (size_t i = 1; i < N; ++i) {
    mask[i] = static_cast<int64_t>(dist(prng));
  }
  Plaintext mask_pt = cc->MakePackedPlaintext(mask);
  return cc->EvalAdd(ct, mask_pt);
}

// Helper to normalize signed OpenFHE decoded slot value back to [0, p-1]
inline uint64_t mod_positive(int64_t val, uint64_t p) {
  int64_t sp = static_cast<int64_t>(p);
  int64_t r = val % sp;
  if (r < 0) r += sp;
  return static_cast<uint64_t>(r);
}

// Decode transciphered plaintext words from decrypted slot vectors (one per ciphertext)
inline std::vector<uint64_t> extract_transciphered_values(
    const std::vector<std::vector<int64_t>>& decrypted_slot_vecs,
    size_t ring_dim,
    size_t db_size,
    uint64_t modulus) {
  const size_t H = ring_dim / 2;
  const size_t stride = H / PASTA_T;
  std::vector<uint64_t> out;
  out.reserve(db_size);

  const size_t total_blocks = (db_size + PASTA_T - 1) / PASTA_T;
  size_t blk_global = 0;
  for (size_t c = 0; c < decrypted_slot_vecs.size() && blk_global < total_blocks; ++c) {
    const auto& slots = decrypted_slot_vecs[c];
    const size_t batch_blocks = std::min(stride, total_blocks - blk_global);
    for (size_t b = 0; b < batch_blocks; ++b) {
      for (size_t j = 0; j < PASTA_T && out.size() < db_size; ++j) {
        const size_t slot_idx = j * stride + b;
        if (slot_idx >= slots.size()) {
          throw std::runtime_error("extract_transciphered_values: slot index out of bounds");
        }
        out.push_back(mod_positive(slots[slot_idx], modulus));
      }
    }
    blk_global += batch_blocks;
  }
  if (out.size() != db_size) {
    throw std::runtime_error("extract_transciphered_values: expected " + std::to_string(db_size) +
                             " values, extracted " + std::to_string(out.size()));
  }
  return out;
}

}  // namespace pasta

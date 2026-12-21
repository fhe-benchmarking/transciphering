// Copyright (c) 2025 HomomorphicEncryption.org
// All rights reserved.
//
// This software is licensed under the terms of the Apache v2 License.
// See the LICENSE.md file for details.

#include <cmath>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>

#include "pasta_fhe.hpp"
#include "pasta_kats.hpp"

using namespace pasta;
using namespace lbcrypto;

static void check(bool cond, const std::string& msg) {
  if (!cond) {
    std::cerr << "[FAIL] " << msg << "\n";
    std::exit(1);
  }
}

template <typename Fn>
static void check_throws(Fn&& fn, const std::string& msg) {
  bool threw = false;
  try {
    fn();
  } catch (const std::exception&) {
    threw = true;
  }
  check(threw, "Expected exception: " + msg);
}

// Compute exact BFV invariant noise budget in bits:
//   budget = log2(Q_ct) - log2(|| [t * (c0 + c1 * s)]_{Q_ct} ||_inf) - 1
// Uses the test secret key to assert concrete noise headroom (not just pass/fail).
static double compute_invariant_noise_budget(const CryptoContext<DCRTPoly>& cc,
                                             const PrivateKey<DCRTPoly>& sk,
                                             const Ciphertext<DCRTPoly>& ct) {
  const auto& elems = ct->GetElements();
  check(elems.size() == 2, "Expected 2-element BFV ciphertext for noise probe");

  DCRTPoly c0 = elems[0];
  DCRTPoly c1 = elems[1];
  c0.SetFormat(Format::EVALUATION);
  c1.SetFormat(Format::EVALUATION);

  DCRTPoly s = sk->GetPrivateElement();
  s.SetFormat(Format::EVALUATION);
  // Drop excess towers from s if ct was compressed to fewer towers
  const size_t ct_towers = c0.GetNumOfElements();
  const size_t s_towers = s.GetNumOfElements();
  if (s_towers > ct_towers) {
    s.DropLastElements(s_towers - ct_towers);
  }

  DCRTPoly phase = c0 + c1 * s;
  phase.SetFormat(Format::COEFFICIENT);

  Poly phase_poly = phase.CRTInterpolate();
  const BigInteger Q = phase_poly.GetModulus();
  const BigInteger half_Q = Q >> 1;
  const BigInteger t(cc->GetCryptoParameters()->GetPlaintextModulus());

  BigInteger max_noise(0);
  const size_t N = phase_poly.GetLength();
  for (size_t i = 0; i < N; ++i) {
    BigInteger v = phase_poly[i].ModMul(t, Q);
    if (v > half_Q) {
      v = Q - v;
    }
    if (v > max_noise) {
      max_noise = v;
    }
  }
  const double logQ = std::log2(Q.ConvertToDouble());
  if (max_noise == BigInteger(0)) {
    return logQ;
  }
  const double logNoise = std::log2(max_noise.ConvertToDouble());
  return logQ - logNoise - 1.0;
}

static void test_kats_and_layer_consistency() {
  std::cout << "=== Test 1: Official & Production PASTA-3 KATs + Layer Consistency ===\n";
  auto kats = get_pasta_kats();
  check(kats.size() == 3, "Expected 3 official PASTA-3 KATs");

  for (size_t i = 0; i < kats.size(); ++i) {
    const auto& kat = kats[i];
    PastaPlain plain(kat.modulus);
    auto got_ct = plain.encrypt(kat.pt, kat.key, kat.nonce);
    check(got_ct == kat.ct, "Official KAT #" + std::to_string(i) + " encrypt mismatch");
    auto got_pt = plain.decrypt(kat.ct, kat.key, kat.nonce);
    check(got_pt == kat.pt, "Official KAT #" + std::to_string(i) + " decrypt mismatch");
    std::cout << "  [PASS] Official KAT #" << i << " (p=" << kat.modulus << ", 128 words)\n";
  }

  auto prod_kats = get_production_pasta_kats();
  check(prod_kats.size() == 2, "Expected 2 production-modulus KATs (n=8 and n=300)");
  for (size_t i = 0; i < prod_kats.size(); ++i) {
    const auto& kat = prod_kats[i];
    PastaPlain plain(kat.modulus);
    auto got_ct = plain.encrypt(kat.pt, kat.key, kat.nonce);
    check(got_ct == kat.ct, "Production KAT #" + std::to_string(i) + " encrypt mismatch");
    auto got_pt = plain.decrypt(kat.ct, kat.key, kat.nonce);
    check(got_pt == kat.pt, "Production KAT #" + std::to_string(i) + " decrypt mismatch");
    std::cout << "  [PASS] Production KAT #" << i << " (p=" << kat.modulus
              << ", n=" << kat.pt.size() << " words)\n";
  }

  // Verify generate_layers() + explicit local round function reproduces keystream()
  const uint64_t p = DEFAULT_MODULUS;
  PastaPlain plain(p);
  const auto& k = prod_kats[1].key;
  const uint64_t nonce = prod_kats[1].nonce;
  for (uint64_t counter : {0ULL, 1ULL, 2ULL, 0x123456789ULL}) {
    auto layers = plain.generate_layers(nonce, counter);
    Block s1{}, s2{};
    for (size_t i = 0; i < PASTA_T; ++i) {
      s1[i] = k[i] % p;
      s2[i] = k[PASTA_T + i] % p;
    }
    auto local_lin = [&](const AffineLayer& L) {
      Block n1{}, n2{};
      for (size_t i = 0; i < PASTA_T; ++i) {
        __uint128_t a1 = L.rc1[i], a2 = L.rc2[i];
        for (size_t j = 0; j < PASTA_T; ++j) {
          a1 += static_cast<__uint128_t>(L.mat1[i][j]) * s1[j];
          a2 += static_cast<__uint128_t>(L.mat2[i][j]) * s2[j];
        }
        uint64_t x1 = static_cast<uint64_t>(a1 % p);
        uint64_t x2 = static_cast<uint64_t>(a2 % p);
        n1[i] = static_cast<uint64_t>((2ULL * static_cast<__uint128_t>(x1) + x2) % p);
        n2[i] = static_cast<uint64_t>((static_cast<__uint128_t>(x1) + 2ULL * x2) % p);
      }
      s1 = n1;
      s2 = n2;
    };
    for (size_t r = 0; r < PASTA_R; ++r) {
      local_lin(layers[r]);
      if (r < PASTA_R - 1) {
        Block f1 = s1, f2 = s2;
        for (size_t j = 1; j < PASTA_T; ++j) {
          f1[j] = static_cast<uint64_t>((static_cast<__uint128_t>(s1[j - 1]) * s1[j - 1] + s1[j]) % p);
          f2[j] = static_cast<uint64_t>((static_cast<__uint128_t>(s2[j - 1]) * s2[j - 1] + s2[j]) % p);
        }
        s1 = f1;
        s2 = f2;
      } else {
        for (size_t j = 0; j < PASTA_T; ++j) {
          uint64_t q1 = static_cast<uint64_t>((static_cast<__uint128_t>(s1[j]) * s1[j]) % p);
          uint64_t q2 = static_cast<uint64_t>((static_cast<__uint128_t>(s2[j]) * s2[j]) % p);
          s1[j] = static_cast<uint64_t>((static_cast<__uint128_t>(q1) * s1[j]) % p);
          s2[j] = static_cast<uint64_t>((static_cast<__uint128_t>(q2) * s2[j]) % p);
        }
      }
    }
    local_lin(layers[PASTA_R]);
    check(s1 == plain.keystream(k, nonce, counter),
          "generate_layers() mismatch with keystream() at counter=" + std::to_string(counter));
  }
  check_throws([] { (void)PastaPlain(2); }, "PastaPlain rejects p < 3");
  check_throws([] { (void)PastaPlain(1ULL << 60); }, "PastaPlain rejects p >= 2^60");
  std::cout << "  [PASS] generate_layers() matches keystream() across counters + modulus bounds\n";
}

static void test_io_and_validation_helpers() {
  std::cout << "=== Test 2: Argument Parsing, Bundle I/O & JSON Logger Hardening ===\n";
  // parse_size_arg
  check(parse_size_arg("0") == 0 && parse_size_arg("3") == 3, "parse_size_arg valid");
  check_throws([] { (void)parse_size_arg(""); }, "empty size");
  check_throws([] { (void)parse_size_arg("0abc"); }, "trailing garbage");
  check_throws([] { (void)parse_size_arg("-1"); }, "negative size");
  check_throws([] { (void)parse_size_arg("4"); }, "out-of-range size");
  check_throws([] { (void)parse_size_arg("abc"); }, "non-numeric size");

  const auto tmp_dir = std::filesystem::temp_directory_path() /
                       ("pasta_unit_io_" + std::to_string(static_cast<long>(::getpid())));
  std::filesystem::create_directories(tmp_dir);

  // read_u64_lines strict parsing
  {
    auto ok_path = tmp_dir / "ok.txt";
    write_u64_lines(ok_path, {0ULL, 42ULL, DEFAULT_MODULUS});
    auto got = read_u64_lines(ok_path);
    check(got.size() == 3 && got[2] == DEFAULT_MODULUS, "read/write_u64_lines roundtrip");

    auto bad_neg = tmp_dir / "bad_neg.txt";
    std::ofstream(bad_neg) << "-5\n";
    check_throws([&] { (void)read_u64_lines(bad_neg); }, "negative u64 line");

    auto bad_tok = tmp_dir / "bad_tok.txt";
    std::ofstream(bad_tok) << "123abc\n";
    check_throws([&] { (void)read_u64_lines(bad_tok); }, "trailing chars u64 line");
  }

  // read_sym_bundle / write_sym_bundle roundtrip + malformed inputs
  {
    auto b_path = tmp_dir / "bundle.bin";
    SymUploadBundle b{DEFAULT_MODULUS, 9999ULL, 3ULL, {1ULL, 2ULL, 3ULL}};
    write_sym_bundle(b_path, b);
    auto b2 = read_sym_bundle(b_path);
    check(b2.modulus == b.modulus && b2.nonce == b.nonce && b2.ciphertext == b.ciphertext,
          "sym_bundle roundtrip");

    auto trunc_path = tmp_dir / "trunc.bin";
    std::ofstream(trunc_path, std::ios::binary) << "short";
    check_throws([&] { (void)read_sym_bundle(trunc_path); }, "truncated bundle < 24 bytes");

    auto zero_mod = tmp_dir / "zero_mod.bin";
    {
      std::ofstream out(zero_mod, std::ios::binary);
      uint64_t hdr[3] = {0ULL, 1ULL, 0ULL};
      out.write(reinterpret_cast<const char*>(hdr), sizeof(hdr));
    }
    check_throws([&] { (void)read_sym_bundle(zero_mod); }, "zero modulus bundle");

    auto bad_len = tmp_dir / "bad_len.bin";
    {
      std::ofstream out(bad_len, std::ios::binary);
      uint64_t hdr[3] = {DEFAULT_MODULUS, 1ULL, 1000000ULL};
      out.write(reinterpret_cast<const char*>(hdr), sizeof(hdr));
    }
    check_throws([&] { (void)read_sym_bundle(bad_len); }, "header/payload length mismatch");

    check_throws([&] {
      SymUploadBundle bad_w{DEFAULT_MODULUS, 1ULL, 1ULL, {DEFAULT_MODULUS}};
      write_sym_bundle(tmp_dir / "bad_write.bin", bad_w);
    }, "write_sym_bundle rejects word >= modulus");

    for (uint64_t bad_word : {DEFAULT_MODULUS, std::numeric_limits<uint64_t>::max()}) {
      auto bad_word_path = tmp_dir / "bad_word.bin";
      {
        std::ofstream out(bad_word_path, std::ios::binary);
        uint64_t raw[4] = {DEFAULT_MODULUS, 1ULL, 1ULL, bad_word};
        out.write(reinterpret_cast<const char*>(raw), sizeof(raw));
      }
      check_throws([&] { (void)read_sym_bundle(bad_word_path); },
                   "read_sym_bundle rejects non-canonical ciphertext word");
    }
  }

  // record_reported_steps: malformed quote lines, escaping, multi-call roundtrip, non-finite rejection
  {
    auto j_path = tmp_dir / "steps.json";
    {
      std::ofstream out(j_path);
      out << "{\n  \"broken_line_one_quote\n  \"existing\": \"1.2500\"\n}\n";
    }
    record_reported_steps(
        j_path, {{"step_\"quoted\"", 2.5}, {"path\\to\\step", 0.75}, {"step_b", 0.125}}, false);
    // Second call must preserve previously escaped keys verbatim without corruption/double-escaping
    record_reported_steps(j_path, {{"step_c", 3.0}, {"step_b", 0.25}}, false);
    std::ifstream in(j_path);
    std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    check(content.find("\"existing\": \"1.2500\"") != std::string::npos, "preserved existing key");
    check(content.find("\"step_\\\"quoted\\\"\": \"2.5000\"") != std::string::npos,
          "preserved escaped quoted key across round-trip");
    check(content.find("\"path\\\\to\\\\step\": \"0.7500\"") != std::string::npos,
          "preserved escaped backslash key across round-trip");
    check(content.find("\"step_b\": \"0.2500\"") != std::string::npos, "updated existing key");
    check(content.find("\"step_c\": \"3.0000\"") != std::string::npos, "appended new key");
    check_throws([&] {
      record_reported_steps(j_path, {{"bad_nan", std::numeric_limits<double>::quiet_NaN()}});
    }, "reject NaN timing");
  }

  std::filesystem::remove_all(tmp_dir);
  std::cout << "  [PASS] parse_size_arg, u64 I/O, sym_bundle bounds, and atomic JSON logger verified\n";
}

static void test_rotations_and_rowswap(const CryptoContext<DCRTPoly>& cc,
                                       const KeyPair<DCRTPoly>& kp) {
  std::cout << "=== Test 3: OpenFHE Rotation & Row-Swap Semantics ===\n";
  const size_t N = cc->GetRingDimension();
  const size_t H = N / 2;
  const int32_t stride = static_cast<int32_t>(H / PASTA_T);
  const uint64_t p = cc->GetCryptoParameters()->GetPlaintextModulus();

  std::vector<int64_t> vals(N, 0);
  for (size_t i = 0; i < N; ++i) {
    vals[i] = static_cast<int64_t>(i + 1);
  }
  auto ct = cc->Encrypt(kp.publicKey, cc->MakePackedPlaintext(vals));

  // Left rotation by +stride within each row
  {
    auto rot = cc->EvalRotate(ct, stride);
    Plaintext pt;
    check(cc->Decrypt(kp.secretKey, rot, &pt).isValid, "Decrypt +stride");
    pt->SetLength(N);
    auto out = pt->GetPackedValue();
    for (size_t i = 0; i < H; ++i) {
      check(mod_positive(out[i], p) == static_cast<uint64_t>(vals[(i + stride) % H]),
            "Row 0 +stride rotation mismatch");
      check(mod_positive(out[H + i], p) == static_cast<uint64_t>(vals[H + (i + stride) % H]),
            "Row 1 +stride rotation mismatch");
    }
  }

  // Right rotation by -stride within each row
  {
    auto rot = cc->EvalRotate(ct, -stride);
    Plaintext pt;
    check(cc->Decrypt(kp.secretKey, rot, &pt).isValid, "Decrypt -stride");
    pt->SetLength(N);
    auto out = pt->GetPackedValue();
    for (size_t i = 0; i < H; ++i) {
      check(mod_positive(out[i], p) == static_cast<uint64_t>(vals[(i + H - stride) % H]),
            "Row 0 -stride rotation mismatch");
      check(mod_positive(out[H + i], p) == static_cast<uint64_t>(vals[H + (i + H - stride) % H]),
            "Row 1 -stride rotation mismatch");
    }
  }

  // Row swap via EvalRotate(ct, H) -> automorphism 2N-1
  {
    auto swapped = cc->EvalRotate(ct, static_cast<int32_t>(H));
    Plaintext pt;
    check(cc->Decrypt(kp.secretKey, swapped, &pt).isValid, "Decrypt row-swap");
    pt->SetLength(N);
    auto out = pt->GetPackedValue();
    for (size_t i = 0; i < H; ++i) {
      check(mod_positive(out[i], p) == static_cast<uint64_t>(vals[H + i]), "Row swap 1->0");
      check(mod_positive(out[H + i], p) == static_cast<uint64_t>(vals[i]), "Row swap 0->1");
    }
  }

  // Hoisted fast rotation check
  {
    auto precomp = cc->EvalFastRotationPrecompute(ct);
    auto rot = cc->EvalFastRotation(ct, static_cast<uint32_t>(3 * stride),
                                    static_cast<uint32_t>(2 * N), precomp);
    Plaintext pt;
    check(cc->Decrypt(kp.secretKey, rot, &pt).isValid, "Decrypt hoisted");
    pt->SetLength(N);
    auto out = pt->GetPackedValue();
    for (size_t i = 0; i < H; ++i) {
      check(mod_positive(out[i], p) == static_cast<uint64_t>(vals[(i + 3 * stride) % H]),
            "Hoisted +3*stride mismatch");
    }
  }
  std::cout << "  [PASS] +stride, -stride, row-swap (N/2), and hoisted EvalFastRotation verified\n";
}

// Install ONLY a specific subset of automorphism keys from `full_map` into OpenFHE's registry,
// so each size/stage is tested strictly against its own stage-split rotation key set!
static void install_filtered_rot_keys(
    const std::string& key_tag,
    uint32_t ring_dim,
    const std::map<uint32_t, EvalKey<DCRTPoly>>& full_map,
    const std::vector<int32_t>& steps) {
  CryptoContextImpl<DCRTPoly>::ClearEvalAutomorphismKeys(key_tag);
  auto sub = std::make_shared<std::map<uint32_t, EvalKey<DCRTPoly>>>();
  for (uint32_t auto_idx : rotation_steps_to_auto_indices(ring_dim, steps)) {
    auto it = full_map.find(auto_idx);
    check(it != full_map.end(), "Missing automorphism key for index " + std::to_string(auto_idx));
    (*sub)[auto_idx] = it->second;
  }
  CryptoContextImpl<DCRTPoly>::InsertEvalAutomorphismKey(sub, key_tag);
}

static void test_end_to_end_size(
    const CryptoContext<DCRTPoly>& cc,
    const KeyPair<DCRTPoly>& kp,
    const std::map<uint32_t, EvalKey<DCRTPoly>>& full_rot_map,
    int size,
    bool worst_case_max_uint16) {
  const auto cfg = get_instance_config(size);
  const uint64_t p = cc->GetCryptoParameters()->GetPlaintextModulus();
  const uint32_t N = cc->GetRingDimension();
  const size_t H = N / 2;
  const size_t stride = H / PASTA_T;
  const std::string key_tag = kp.secretKey->GetKeyTag();
  const auto rot_part = partition_rotation_indices(N, size);

  std::mt19937_64 rng(42 + size + (worst_case_max_uint16 ? 1000 : 0));
  std::vector<uint64_t> key(PASTA_KEY_SIZE);
  for (auto& k : key) k = rng() % p;
  const uint64_t nonce = rng();

  std::vector<uint64_t> db(cfg.db_size);
  if (worst_case_max_uint16) {
    std::fill(db.begin(), db.end(), 65535ULL);
  } else {
    for (auto& v : db) v = rng() & 0xFFFFULL;
  }

  PastaPlain plain(p);
  auto sym_ct = plain.encrypt(db, key, nonce);

  __uint128_t expected_exact_ip = 0;
  for (size_t i = 0; i < cfg.db_size / 2; ++i) {
    expected_exact_ip += static_cast<__uint128_t>(db[i]) * db[i + cfg.db_size / 2];
  }
  const uint64_t expected_ip_mod16 = static_cast<uint64_t>(expected_exact_ip & 0xFFFFULL);

  auto enc_key = cc->Encrypt(kp.publicKey, encode_pasta_key(cc, key));

  // Stage 1: Install ONLY PASTA stage keys (shared U pasta_only)
  std::vector<int32_t> pasta_steps = rot_part.shared;
  pasta_steps.insert(pasta_steps.end(), rot_part.pasta_only.begin(), rot_part.pasta_only.end());
  install_filtered_rot_keys(key_tag, N, full_rot_map, pasta_steps);

  const size_t num_cts = expected_ciphertext_count(N, size);
  Timer t;
  PastaBatchTimings timings;
  std::vector<Ciphertext<DCRTPoly>> transciphered(num_cts);
  double min_trans_budget = 1e9;
  for (size_t c = 0; c < num_cts; ++c) {
    const size_t blk_offset = c * stride;
    const size_t batch_blocks = std::min(stride, cfg.num_blocks - blk_offset);
    auto raw_ct = eval_pasta_decrypt_batch(cc, enc_key, sym_ct, p, nonce, blk_offset, batch_blocks,
                                           &timings);
    transciphered[c] = cc->Compress(raw_ct, 4);
    double b_trans = compute_invariant_noise_budget(cc, kp.secretKey, transciphered[c]);
    min_trans_budget = std::min(min_trans_budget, b_trans);
  }
  const double pasta_sec = t.elapsed_sec();
  check(min_trans_budget >= 80.0,
        "Transciphered noise budget too low: " + std::to_string(min_trans_budget));

  // Decrypt & verify all transciphered words, Row 1 == Row 0 (F1: no s2_final leak),
  // AND all unused slots (including toy tail words j=8..127 and inactive block lanes) == 0.
  std::vector<std::vector<int64_t>> slot_vecs(num_cts);
  for (size_t c = 0; c < num_cts; ++c) {
    Plaintext pt;
    check(cc->Decrypt(kp.secretKey, transciphered[c], &pt).isValid, "Decrypt transciphered");
    pt->SetLength(N);
    slot_vecs[c] = pt->GetPackedValue();
    const size_t blk_offset = c * stride;
    const size_t batch_blocks = std::min(stride, cfg.num_blocks - blk_offset);
    for (size_t i = 0; i < H; ++i) {
      const uint64_t r0 = mod_positive(slot_vecs[c][i], p);
      const uint64_t r1 = mod_positive(slot_vecs[c][H + i], p);
      check(r0 == r1, "F1 privacy check failed: Row 1 != Row 0 at slot " + std::to_string(i));
      const size_t j = i / stride;
      const size_t b = i % stride;
      const bool is_active = (b < batch_blocks) && ((blk_offset + b) * PASTA_T + j < cfg.db_size);
      if (!is_active) {
        check(r0 == 0, "Unused slot non-zero for " + cfg.name + " at slot " + std::to_string(i));
      }
    }
  }
  auto got_db = extract_transciphered_values(slot_vecs, N, cfg.db_size, p);
  check(got_db == db, "Transciphered plaintext mismatch for " + cfg.name);

  // Stage 2: Install ONLY IP stage keys (shared U ip_only)
  std::vector<int32_t> ip_steps = rot_part.shared;
  ip_steps.insert(ip_steps.end(), rot_part.ip_only.begin(), rot_part.ip_only.end());
  install_filtered_rot_keys(key_tag, N, full_rot_map, ip_steps);

  t.reset();
  auto ip_ct = eval_inner_product(cc, transciphered, size);
  auto ip_ct_masked = mask_non_zero_slots(cc, ip_ct);
  auto ip_ct_comp = cc->Compress(ip_ct_masked, 2);
  const double ip_sec = t.elapsed_sec();

  const double ip_budget = compute_invariant_noise_budget(cc, kp.secretKey, ip_ct_comp);
  check(ip_budget >= 20.0,
        "Compressed IP noise budget too low for " + cfg.name + ": " + std::to_string(ip_budget));

  Plaintext ip_pt;
  check(cc->Decrypt(kp.secretKey, ip_ct_comp, &ip_pt).isValid, "Decrypt IP");
  ip_pt->SetLength(N);
  const auto ip_slots = ip_pt->GetPackedValue();
  const uint64_t got_exact_ip = mod_positive(ip_slots[0], p);
  const uint64_t got_ip_mod16 = got_exact_ip & 0xFFFFULL;

  check(got_exact_ip == static_cast<uint64_t>(expected_exact_ip),
        "Exact IP mismatch for " + cfg.name + ": expected=" +
            std::to_string(static_cast<uint64_t>(expected_exact_ip)) +
            " got=" + std::to_string(got_exact_ip));
  check(got_ip_mod16 == expected_ip_mod16, "IP mod 2^16 mismatch for " + cfg.name);

  // Verify F2 additive mask randomized non-zero slots
  size_t nonzero_other = 0;
  for (size_t i = 1; i < 64; ++i) {
    if (mod_positive(ip_slots[i], p) != 0) ++nonzero_other;
  }
  check(nonzero_other >= 60, "F2 non-zero slot masking check failed");

  std::cout << "  [PASS] " << cfg.name
            << (worst_case_max_uint16 ? " (ALL-65535 WRAP-STRESS)" : " (random)")
            << ": db=" << cfg.db_size << " blocks=" << cfg.num_blocks
            << " exact_ip=" << got_exact_ip << " mod2^16=" << got_ip_mod16
            << " budget[trans]=" << min_trans_budget << "b budget[ip]=" << ip_budget << "b"
            << " pasta=" << pasta_sec << "s ip=" << ip_sec << "s\n";
}

int main() {
  test_kats_and_layer_consistency();
  test_io_and_validation_helpers();

  std::cout << "=== Initializing OpenFHE BFVRNS (HEORG24_128) ===\n";
  auto cc = create_pasta_context(DEFAULT_MODULUS);
  const uint32_t N = cc->GetRingDimension();
  const auto cp = std::dynamic_pointer_cast<CryptoParametersRNS>(cc->GetCryptoParameters());
  const auto logQ = cp->GetElementParams()->GetModulus().GetMSB();
  const auto logQP = cp->GetParamsQP()->GetModulus().GetMSB();
  const auto numQ = cp->GetElementParams()->GetParams().size();
  const auto numQP = cp->GetParamsQP()->GetParams().size();
  std::cout << "  N=" << N << " p=" << DEFAULT_MODULUS
            << " numQ=" << numQ << " log2(Q)=" << logQ
            << " numP=" << (numQP - numQ) << " log2(QP)=" << logQP
            << " security=HEORG24_128\n";

  // Generate superset once, then copy full map so each size/stage filters to its exact key set
  auto kp = cc->KeyGen();
  cc->EvalMultKeyGen(kp.secretKey);
  cc->EvalRotateKeyGen(kp.secretKey, required_rotation_indices(N, 3));
  const auto full_rot_map =
      CryptoContextImpl<DCRTPoly>::GetEvalAutomorphismKeyMap(kp.secretKey->GetKeyTag());

  test_rotations_and_rowswap(cc, kp);

  // Verify encoding helpers reject non-canonical uint64_t values (including UINT64_MAX -> -1 cast)
  {
    std::vector<uint64_t> bad_key(PASTA_KEY_SIZE, 0);
    bad_key[0] = std::numeric_limits<uint64_t>::max();
    check_throws([&] { (void)encode_pasta_key(cc, bad_key); },
                 "encode_pasta_key rejects UINT64_MAX");
    bad_key[0] = DEFAULT_MODULUS;
    check_throws([&] { (void)encode_pasta_key(cc, bad_key); },
                 "encode_pasta_key rejects modulus");
    check_throws([&] {
      (void)encode_sym_ciphertext_batch(cc, {std::numeric_limits<uint64_t>::max()}, 0, 1);
    }, "encode_sym_ciphertext_batch rejects UINT64_MAX");
    check_throws([&] { (void)encode_sym_ciphertext_batch(cc, {DEFAULT_MODULUS}, 0, 1); },
                 "encode_sym_ciphertext_batch rejects modulus");
  }

  std::cout << "=== Test 4: End-to-End PASTA-3 FHE Decryption, Privacy, Noise & Per-Size Keys ===\n";
  test_end_to_end_size(cc, kp, full_rot_map, 0, false);  // toy (24 PASTA, 3 IP keys)
  test_end_to_end_size(cc, kp, full_rot_map, 1, false);  // small (24 PASTA, 7 IP keys)
  test_end_to_end_size(cc, kp, full_rot_map, 2, false);  // medium (24 PASTA, 11 IP keys)
  test_end_to_end_size(cc, kp, full_rot_map, 3, false);  // large random (24 PASTA, 14 IP keys)
  test_end_to_end_size(cc, kp, full_rot_map, 3, true);   // large all-65535 wrap-bound stress

  std::cout << "\nALL PASTA-3 UNIT TESTS PASSED!\n";
  return 0;
}

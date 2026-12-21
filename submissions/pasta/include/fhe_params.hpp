// Copyright (c) 2025 HomomorphicEncryption.org
// All rights reserved.
//
// This software is licensed under the terms of the Apache v2 License.
// See the LICENSE.md file for details.

#pragma once

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <unistd.h>

#include "openfhe.h"
#include "ciphertext-ser.h"
#include "cryptocontext-ser.h"
#include "key/key-ser.h"
#include "scheme/bfvrns/bfvrns-ser.h"

#include "pasta_plain.hpp"

namespace pasta {

using namespace lbcrypto;

struct InstanceConfig {
  int size;
  std::string name;
  size_t db_size;
  size_t num_blocks;
};

inline InstanceConfig get_instance_config(int size) {
  switch (size) {
    case 0:
      return {0, "toy", 8, 1};
    case 1:
      return {1, "small", 128, 1};
    case 2:
      return {2, "medium", 2048, 16};
    case 3:
      return {3, "large", 32768, 256};
    default:
      throw std::invalid_argument("Invalid instance size: " + std::to_string(size));
  }
}

inline int parse_size_arg(const char* arg) {
  if (!arg || arg[0] == '\0') {
    throw std::invalid_argument("Empty instance size argument");
  }
  std::string s(arg);
  size_t pos = 0;
  int val = 0;
  try {
    val = std::stoi(s, &pos, 10);
  } catch (const std::exception&) {
    throw std::invalid_argument("Invalid instance size argument: '" + s + "'");
  }
  if (pos != s.size() || !std::isdigit(static_cast<unsigned char>(s[0]))) {
    throw std::invalid_argument("Invalid instance size argument (trailing/non-digit chars): '" + s +
                                "'");
  }
  // Validates range 0..3
  (void)get_instance_config(val);
  return val;
}

inline std::filesystem::path get_dataset_dir(int size) {
  return std::filesystem::path("datasets") / "pasta" / get_instance_config(size).name;
}

inline std::filesystem::path get_io_dir(int size) {
  return std::filesystem::path("io") / get_instance_config(size).name;
}

inline std::filesystem::path get_server_intermediate_dir(int size) {
  return get_io_dir(size) / "server_intermediate";
}

// Create the BFVRNS CryptoContext with [BCC+24] 128-bit security (HEORG24_128).
// Plaintext modulus p = 140737488486401 (48-bit NTT-friendly prime, p == 1 mod 2^17,
// gcd(3, p-1) == 1, and (p-1)/2 > 16384 * 65535^2 so the large inner product never wraps mod p).
// Fusing both Feistel S-box masks into the subsequent linear layers keeps the parameter set at
// N = 32768, numQ = 11 (log2(Q) = 660), numP = 3 (log2(QP) = 840 <= 868 under HEORG24_128),
// leaving ~42-50 bits of data-independent invariant noise budget after inner product & Compress(2).
inline CryptoContext<DCRTPoly> create_pasta_context(uint64_t modulus = DEFAULT_MODULUS,
                                                    uint32_t mult_depth = 9,
                                                    uint32_t num_large_digits = 6) {
  CCParams<CryptoContextBFVRNS> parameters;
  parameters.SetPlaintextModulus(modulus);
  parameters.SetSecurityLevel(HEORG24_128);
  parameters.SetRingDim(32768);
  parameters.SetMultiplicativeDepth(mult_depth);
  parameters.SetScalingModSize(60);
  parameters.SetKeySwitchTechnique(HYBRID);
  parameters.SetNumLargeDigits(num_large_digits);
  parameters.SetMultiplicationTechnique(HPSPOVERQ);

  CryptoContext<DCRTPoly> cc = GenCryptoContext(parameters);
  cc->Enable(PKE);
  cc->Enable(KEYSWITCH);
  cc->Enable(LEVELEDSHE);
  return cc;
}

// BSGS dimensions: N1 * N2 = PASTA_T = 128
constexpr size_t BSGS_N1 = 16;
constexpr size_t BSGS_N2 = 8;

inline size_t expected_ciphertext_count(uint32_t ring_dim, int size) {
  const auto cfg = get_instance_config(size);
  const size_t blocks_per_ct = (ring_dim / 2) / PASTA_T;
  return (cfg.num_blocks + blocks_per_ct - 1) / blocks_per_ct;
}

inline std::set<int32_t> pasta_stage_rotation_set(uint32_t ring_dim) {
  const int32_t half = static_cast<int32_t>(ring_dim / 2);
  const int32_t stride = half / static_cast<int32_t>(PASTA_T);
  std::set<int32_t> indices;

  // Baby steps: 1*stride .. (BSGS_N1 - 1)*stride
  for (size_t b = 1; b < BSGS_N1; ++b) {
    indices.insert(static_cast<int32_t>(b) * stride);
  }
  // Giant steps: g * BSGS_N1 * stride for g = 1 .. BSGS_N2 - 1
  for (size_t g = 1; g < BSGS_N2; ++g) {
    indices.insert(static_cast<int32_t>(g * BSGS_N1) * stride);
  }
  // Feistel S-box right-shift by 1 PASTA word
  indices.insert(-stride);
  // Row-swap automorphism (index 2N - 1) for PASTA mix()
  indices.insert(half);
  return indices;
}

inline std::set<int32_t> ip_stage_rotation_set(uint32_t ring_dim, int size) {
  const int32_t half = static_cast<int32_t>(ring_dim / 2);
  const int32_t stride = half / static_cast<int32_t>(PASTA_T);
  const auto cfg = get_instance_config(size);
  const size_t blocks_per_ct = static_cast<size_t>(stride);
  std::set<int32_t> indices;

  if (cfg.num_blocks == 1) {
    // toy (db_size=8: 4,2,1 * stride) or small (db_size=128: 64,32,16,8,4,2,1 * stride)
    const size_t half_vals = cfg.db_size / 2;
    indices.insert(static_cast<int32_t>(half_vals) * stride);
    for (size_t step = half_vals / 2; step >= 1; step /= 2) {
      indices.insert(static_cast<int32_t>(step) * stride);
    }
  } else {
    // Word-level summation across j = 0..127
    for (size_t step = PASTA_T / 2; step >= 1; step /= 2) {
      indices.insert(static_cast<int32_t>(step) * stride);
    }
    // Block-level alignment + summation
    const size_t packed_blocks = std::min(cfg.num_blocks, blocks_per_ct);
    if (cfg.num_blocks <= blocks_per_ct) {
      const size_t half_blocks = packed_blocks / 2;
      indices.insert(static_cast<int32_t>(half_blocks));
      for (size_t step = half_blocks / 2; step >= 1; step /= 2) {
        indices.insert(static_cast<int32_t>(step));
      }
    } else {
      for (size_t step = packed_blocks / 2; step >= 1; step /= 2) {
        indices.insert(static_cast<int32_t>(step));
      }
    }
  }
  return indices;
}

struct RotationKeyPartition {
  std::vector<int32_t> all;
  std::vector<int32_t> shared;
  std::vector<int32_t> pasta_only;
  std::vector<int32_t> ip_only;
};

inline RotationKeyPartition partition_rotation_indices(uint32_t ring_dim, int size) {
  const auto pasta_set = pasta_stage_rotation_set(ring_dim);
  const auto ip_set = ip_stage_rotation_set(ring_dim, size);
  RotationKeyPartition part;
  std::set<int32_t> all_set;

  for (int32_t idx : pasta_set) {
    all_set.insert(idx);
    if (ip_set.count(idx)) {
      part.shared.push_back(idx);
    } else {
      part.pasta_only.push_back(idx);
    }
  }
  for (int32_t idx : ip_set) {
    all_set.insert(idx);
    if (!pasta_set.count(idx)) {
      part.ip_only.push_back(idx);
    }
  }
  part.all.assign(all_set.begin(), all_set.end());
  return part;
}

inline std::vector<int32_t> required_rotation_indices(uint32_t ring_dim, int size) {
  return partition_rotation_indices(ring_dim, size).all;
}

inline std::vector<uint32_t> rotation_steps_to_auto_indices(uint32_t ring_dim,
                                                            const std::vector<int32_t>& steps) {
  const uint32_t m = 2 * ring_dim;
  std::vector<uint32_t> out;
  out.reserve(steps.size());
  for (int32_t step : steps) {
    out.push_back(FindAutomorphismIndex2n(step, m));
  }
  return out;
}

inline std::vector<uint64_t> read_u64_lines(const std::filesystem::path& path) {
  std::ifstream in(path);
  if (!in) {
    throw std::runtime_error("Failed to open file for reading: " + path.string());
  }
  std::vector<uint64_t> out;
  std::string line;
  size_t line_no = 0;
  while (std::getline(in, line)) {
    ++line_no;
    size_t start = line.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) continue;
    size_t end = line.find_last_not_of(" \t\r\n");
    std::string token = line.substr(start, end - start + 1);
    if (!std::isdigit(static_cast<unsigned char>(token[0]))) {
      throw std::runtime_error("Invalid unsigned integer in " + path.string() + " at line " +
                               std::to_string(line_no) + ": '" + token + "'");
    }
    size_t pos = 0;
    unsigned long long v = 0;
    try {
      v = std::stoull(token, &pos, 10);
    } catch (const std::exception&) {
      throw std::runtime_error("Out-of-range uint64 in " + path.string() + " at line " +
                               std::to_string(line_no) + ": '" + token + "'");
    }
    if (pos != token.size()) {
      throw std::runtime_error("Trailing characters in " + path.string() + " at line " +
                               std::to_string(line_no) + ": '" + token + "'");
    }
    out.push_back(static_cast<uint64_t>(v));
  }
  if (in.bad()) {
    throw std::runtime_error("I/O error while reading: " + path.string());
  }
  return out;
}

inline void write_u64_lines(const std::filesystem::path& path, const std::vector<uint64_t>& vals) {
  if (path.has_parent_path()) {
    std::filesystem::create_directories(path.parent_path());
  }
  std::ofstream out(path);
  if (!out) {
    throw std::runtime_error("Failed to open file for writing: " + path.string());
  }
  for (uint64_t v : vals) {
    out << v << "\n";
  }
  out.flush();
  if (!out) {
    throw std::runtime_error("I/O error while writing: " + path.string());
  }
}

struct SymUploadBundle {
  uint64_t modulus = DEFAULT_MODULUS;
  uint64_t nonce = 0;
  uint64_t db_size = 0;
  std::vector<uint64_t> ciphertext;
};

inline void write_sym_bundle(const std::filesystem::path& path, const SymUploadBundle& b) {
  if (b.modulus < 3 || b.modulus >= MAX_PASTA_MODULUS) {
    throw std::invalid_argument("write_sym_bundle: invalid modulus");
  }
  if (b.db_size != b.ciphertext.size()) {
    throw std::invalid_argument("write_sym_bundle: db_size does not match ciphertext.size()");
  }
  for (size_t i = 0; i < b.ciphertext.size(); ++i) {
    if (b.ciphertext[i] >= b.modulus) {
      throw std::invalid_argument("write_sym_bundle: non-canonical ciphertext word at index " +
                                  std::to_string(i));
    }
  }
  if (path.has_parent_path()) {
    std::filesystem::create_directories(path.parent_path());
  }
  std::ofstream out(path, std::ios::binary);
  if (!out) throw std::runtime_error("Failed to write sym bundle: " + path.string());
  out.write(reinterpret_cast<const char*>(&b.modulus), sizeof(uint64_t));
  out.write(reinterpret_cast<const char*>(&b.nonce), sizeof(uint64_t));
  out.write(reinterpret_cast<const char*>(&b.db_size), sizeof(uint64_t));
  if (!b.ciphertext.empty()) {
    out.write(reinterpret_cast<const char*>(b.ciphertext.data()),
              static_cast<std::streamsize>(b.ciphertext.size() * sizeof(uint64_t)));
  }
  out.flush();
  if (!out) throw std::runtime_error("I/O error writing sym bundle: " + path.string());
}

inline SymUploadBundle read_sym_bundle(const std::filesystem::path& path) {
  constexpr uint64_t HEADER_BYTES = 3 * sizeof(uint64_t);
  std::error_code ec;
  const uintmax_t fsize = std::filesystem::file_size(path, ec);
  if (ec) {
    throw std::runtime_error("Failed to stat sym bundle " + path.string() + ": " + ec.message());
  }
  if (fsize < HEADER_BYTES) {
    throw std::runtime_error("Sym bundle truncated (< 24 bytes): " + path.string());
  }

  std::ifstream in(path, std::ios::binary);
  if (!in) throw std::runtime_error("Failed to open sym bundle: " + path.string());

  SymUploadBundle b;
  in.read(reinterpret_cast<char*>(&b.modulus), sizeof(uint64_t));
  in.read(reinterpret_cast<char*>(&b.nonce), sizeof(uint64_t));
  in.read(reinterpret_cast<char*>(&b.db_size), sizeof(uint64_t));
  if (!in) {
    throw std::runtime_error("Failed to read sym bundle header: " + path.string());
  }
  if (b.modulus < 3 || b.modulus >= MAX_PASTA_MODULUS) {
    throw std::runtime_error("Invalid modulus in sym bundle: " + std::to_string(b.modulus));
  }
  const uint64_t payload_bytes = static_cast<uint64_t>(fsize) - HEADER_BYTES;
  if (b.db_size > payload_bytes / sizeof(uint64_t) ||
      b.db_size * sizeof(uint64_t) != payload_bytes) {
    throw std::runtime_error("Corrupt sym bundle length in " + path.string() +
                             ": header db_size=" + std::to_string(b.db_size) +
                             " does not match payload bytes=" + std::to_string(payload_bytes));
  }

  b.ciphertext.resize(static_cast<size_t>(b.db_size));
  if (b.db_size > 0) {
    in.read(reinterpret_cast<char*>(b.ciphertext.data()),
            static_cast<std::streamsize>(payload_bytes));
    if (!in) {
      throw std::runtime_error("Short read on sym bundle payload: " + path.string());
    }
    for (size_t i = 0; i < b.ciphertext.size(); ++i) {
      if (b.ciphertext[i] >= b.modulus) {
        throw std::runtime_error("Non-canonical ciphertext word in " + path.string() +
                                 " at index " + std::to_string(i));
      }
    }
  }
  return b;
}

// Reset OpenFHE global registries before loading a context from disk
inline void reset_openfhe_context() {
  CryptoContextImpl<DCRTPoly>::ClearEvalMultKeys();
  CryptoContextImpl<DCRTPoly>::ClearEvalAutomorphismKeys();
  CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
}

enum class EvalKeyLoadMode {
  None,
  Pasta,
  InnerProduct,
};

inline void deserialize_rot_key_file(const CryptoContext<DCRTPoly>& cc,
                                     const std::filesystem::path& path,
                                     bool required) {
  if (!std::filesystem::exists(path)) {
    if (required) {
      throw std::runtime_error("Required rotation key file not found: " + path.string());
    }
    return;
  }
  std::ifstream rot_in(path.string(), std::ios::binary);
  if (!rot_in || !cc->DeserializeEvalAutomorphismKey(rot_in, SerType::BINARY)) {
    throw std::runtime_error("Failed to deserialize rotation key file: " + path.string());
  }
}

inline CryptoContext<DCRTPoly> load_public_context(const std::filesystem::path& pub_dir,
                                                   EvalKeyLoadMode mode,
                                                   int size = -1) {
  reset_openfhe_context();
  CryptoContext<DCRTPoly> cc;
  if (!Serial::DeserializeFromFile((pub_dir / "cryptocontext.bin").string(), cc, SerType::BINARY)) {
    throw std::runtime_error("Failed to deserialize cryptocontext.bin");
  }
  if (mode == EvalKeyLoadMode::None) {
    return cc;
  }

  std::ifstream em_in((pub_dir / "key_eval_mult.bin").string(), std::ios::binary);
  if (!em_in || !cc->DeserializeEvalMultKey(em_in, SerType::BINARY)) {
    throw std::runtime_error("Failed to deserialize key_eval_mult.bin");
  }

  // Stage-split disjoint rotation key files
  deserialize_rot_key_file(cc, pub_dir / "key_eval_rot_shared.bin", /*required=*/true);
  if (mode == EvalKeyLoadMode::Pasta) {
    deserialize_rot_key_file(cc, pub_dir / "key_eval_rot_pasta.bin", /*required=*/true);
  } else if (mode == EvalKeyLoadMode::InnerProduct) {
    const bool require_ip =
        (size >= 0) ? !partition_rotation_indices(cc->GetRingDimension(), size).ip_only.empty()
                    : false;
    deserialize_rot_key_file(cc, pub_dir / "key_eval_rot_ip.bin", /*required=*/require_ip);
  }
  return cc;
}

inline std::string json_escape(const std::string& s) {
  std::string out;
  out.reserve(s.size() + 8);
  for (unsigned char c : s) {
    switch (c) {
      case '"':
        out += "\\\"";
        break;
      case '\\':
        out += "\\\\";
        break;
      case '\b':
        out += "\\b";
        break;
      case '\f':
        out += "\\f";
        break;
      case '\n':
        out += "\\n";
        break;
      case '\r':
        out += "\\r";
        break;
      case '\t':
        out += "\\t";
        break;
      default:
        if (c < 0x20) {
          std::ostringstream oss;
          oss << "\\u" << std::hex << std::setw(4) << std::setfill('0') << static_cast<int>(c);
          out += oss.str();
        } else {
          out.push_back(static_cast<char>(c));
        }
    }
  }
  return out;
}

// Parse one JSON string literal starting at the next '"' at or after `pos`, unescaping standard
// JSON escape sequences. Advances `pos` past the closing '"' and returns true on success.
inline bool parse_json_string(const std::string& line, size_t& pos, std::string& out) {
  const auto start = line.find('"', pos);
  if (start == std::string::npos) return false;
  out.clear();
  size_t i = start + 1;
  while (i < line.size()) {
    char c = line[i++];
    if (c == '"') {
      pos = i;
      return true;
    }
    if (c != '\\') {
      out.push_back(c);
      continue;
    }
    if (i >= line.size()) return false;
    char esc = line[i++];
    switch (esc) {
      case '"':
        out.push_back('"');
        break;
      case '\\':
        out.push_back('\\');
        break;
      case '/':
        out.push_back('/');
        break;
      case 'b':
        out.push_back('\b');
        break;
      case 'f':
        out.push_back('\f');
        break;
      case 'n':
        out.push_back('\n');
        break;
      case 'r':
        out.push_back('\r');
        break;
      case 't':
        out.push_back('\t');
        break;
      case 'u': {
        if (i + 4 > line.size()) return false;
        unsigned code = 0;
        for (int k = 0; k < 4; ++k) {
          char h = line[i++];
          unsigned digit = 0;
          if (h >= '0' && h <= '9') {
            digit = static_cast<unsigned>(h - '0');
          } else if (h >= 'a' && h <= 'f') {
            digit = 10U + static_cast<unsigned>(h - 'a');
          } else if (h >= 'A' && h <= 'F') {
            digit = 10U + static_cast<unsigned>(h - 'A');
          } else {
            return false;
          }
          code = (code << 4) | digit;
        }
        if (code > 0x7FU) return false;
        out.push_back(static_cast<char>(code));
        break;
      }
      default:
        return false;
    }
  }
  return false;
}

// Merge key-value timing pairs into io/{size}/server_reported_steps.json via atomic temp-file rename.
inline void record_reported_steps(const std::filesystem::path& json_path,
                                  const std::vector<std::pair<std::string, double>>& entries,
                                  bool reset_file = false) {
  std::vector<std::pair<std::string, std::string>> items;
  std::map<std::string, size_t> index_map;

  if (!reset_file && std::filesystem::exists(json_path)) {
    std::ifstream in(json_path);
    std::string line;
    while (std::getline(in, line)) {
      size_t pos = 0;
      std::string k, v;
      if (!parse_json_string(line, pos, k)) continue;
      const auto colon = line.find(':', pos);
      if (colon == std::string::npos) continue;
      pos = colon + 1;
      if (!parse_json_string(line, pos, v)) continue;
      if (index_map.count(k)) {
        items[index_map[k]].second = std::move(v);
      } else {
        index_map[k] = items.size();
        items.emplace_back(std::move(k), std::move(v));
      }
    }
  }

  for (const auto& [k, sec] : entries) {
    if (!std::isfinite(sec)) {
      throw std::invalid_argument("Non-finite timing recorded for step: " + k);
    }
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(4) << sec;
    if (index_map.count(k)) {
      items[index_map[k]].second = oss.str();
    } else {
      index_map[k] = items.size();
      items.emplace_back(k, oss.str());
    }
  }

  if (json_path.has_parent_path()) {
    std::filesystem::create_directories(json_path.parent_path());
  }
  const std::filesystem::path tmp_path =
      json_path.string() + ".tmp." + std::to_string(static_cast<long>(::getpid()));
  {
    std::ofstream out(tmp_path);
    if (!out) {
      throw std::runtime_error("Failed to open temp JSON file for writing: " + tmp_path.string());
    }
    out << "{\n";
    for (size_t i = 0; i < items.size(); ++i) {
      out << "  \"" << json_escape(items[i].first) << "\": \"" << json_escape(items[i].second)
          << "\"";
      if (i + 1 < items.size()) out << ",";
      out << "\n";
    }
    out << "}\n";
    out.flush();
    if (!out) {
      throw std::runtime_error("I/O error writing temp JSON file: " + tmp_path.string());
    }
  }
  std::filesystem::rename(tmp_path, json_path);
}

class Timer {
 public:
  Timer() : start_(std::chrono::steady_clock::now()) {}
  double elapsed_sec() const {
    auto now = std::chrono::steady_clock::now();
    return std::chrono::duration<double>(now - start_).count();
  }
  void reset() { start_ = std::chrono::steady_clock::now(); }

 private:
  std::chrono::steady_clock::time_point start_;
};

}  // namespace pasta

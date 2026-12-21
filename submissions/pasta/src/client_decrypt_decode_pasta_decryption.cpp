// Copyright (c) 2025 HomomorphicEncryption.org
// All rights reserved.
//
// This software is licensed under the terms of the Apache v2 License.
// See the LICENSE.md file for details.

#include <iostream>
#include "pasta_fhe.hpp"

int main(int argc, char* argv[]) {
  try {
    if (argc < 2) {
      std::cerr << "Usage: " << argv[0] << " <size>\n";
      return 1;
    }
    const int size = pasta::parse_size_arg(argv[1]);
    const auto cfg = pasta::get_instance_config(size);
    const auto io_dir = pasta::get_io_dir(size);
    const auto pub_dir = io_dir / "public_keys";
    const auto sec_dir = io_dir / "secret_keys";
    const auto in_dir = io_dir / "ciphertext_pasta_download";

    auto cc = pasta::load_public_context(pub_dir, pasta::EvalKeyLoadMode::None);
    lbcrypto::PrivateKey<lbcrypto::DCRTPoly> sk;
    if (!lbcrypto::Serial::DeserializeFromFile((sec_dir / "key_secret.bin").string(), sk,
                                               lbcrypto::SerType::BINARY)) {
      throw std::runtime_error("Error deserializing key_secret.bin");
    }

    const uint32_t N = cc->GetRingDimension();
    const size_t expected_cts = pasta::expected_ciphertext_count(N, size);
    auto count_vals = pasta::read_u64_lines(in_dir / "count.txt");
    if (count_vals.size() != 1 || count_vals[0] != expected_cts) {
      throw std::runtime_error("Ciphertext count mismatch in count.txt (expected " +
                               std::to_string(expected_cts) + ")");
    }
    const size_t num_cts = static_cast<size_t>(count_vals[0]);
    const uint64_t modulus = cc->GetCryptoParameters()->GetPlaintextModulus();

    std::vector<std::vector<int64_t>> slot_vecs(num_cts);
    for (size_t c = 0; c < num_cts; ++c) {
      lbcrypto::Ciphertext<lbcrypto::DCRTPoly> ct;
      auto ct_path = in_dir / ("ct_" + std::to_string(c) + ".bin");
      if (!lbcrypto::Serial::DeserializeFromFile(ct_path.string(), ct, lbcrypto::SerType::BINARY)) {
        throw std::runtime_error("Error deserializing " + ct_path.string());
      }
      lbcrypto::Plaintext pt;
      auto res = cc->Decrypt(sk, ct, &pt);
      if (!res.isValid) {
        throw std::runtime_error("Decryption failed for " + ct_path.string());
      }
      pt->SetLength(N);
      slot_vecs[c] = pt->GetPackedValue();
    }

    auto decoded = pasta::extract_transciphered_values(slot_vecs, N, cfg.db_size, modulus);
    pasta::write_u64_lines(io_dir / "intermediate" / "decoded_pasta.txt", decoded);
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "[client_decrypt_decode_pasta_decryption] Error: " << e.what() << "\n";
    return 1;
  }
}

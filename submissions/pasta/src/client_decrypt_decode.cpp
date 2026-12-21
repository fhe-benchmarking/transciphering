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
    const auto io_dir = pasta::get_io_dir(size);
    const auto pub_dir = io_dir / "public_keys";
    const auto sec_dir = io_dir / "secret_keys";
    const auto in_path = io_dir / "ciphertexts_download" / "ip_ct.bin";

    auto cc = pasta::load_public_context(pub_dir, pasta::EvalKeyLoadMode::None);
    lbcrypto::PrivateKey<lbcrypto::DCRTPoly> sk;
    if (!lbcrypto::Serial::DeserializeFromFile((sec_dir / "key_secret.bin").string(), sk,
                                               lbcrypto::SerType::BINARY)) {
      throw std::runtime_error("Error deserializing key_secret.bin");
    }
    lbcrypto::Ciphertext<lbcrypto::DCRTPoly> ip_ct;
    if (!lbcrypto::Serial::DeserializeFromFile(in_path.string(), ip_ct,
                                               lbcrypto::SerType::BINARY)) {
      throw std::runtime_error("Error deserializing ip_ct.bin");
    }

    lbcrypto::Plaintext pt;
    auto res = cc->Decrypt(sk, ip_ct, &pt);
    if (!res.isValid) {
      throw std::runtime_error("Decryption failed for ip_ct.bin");
    }
    pt->SetLength(1);
    const uint64_t modulus = cc->GetCryptoParameters()->GetPlaintextModulus();
    const uint64_t exact_sum = pasta::mod_positive(pt->GetPackedValue()[0], modulus);

    pasta::write_u64_lines(io_dir / "intermediate" / "decoded_result.txt", {exact_sum});
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "[client_decrypt_decode] Error: " << e.what() << "\n";
    return 1;
  }
}

// Copyright (c) 2025 HomomorphicEncryption.org
// All rights reserved.
//
// This software is licensed under the terms of the Apache v2 License.
// See the LICENSE.md file for details.

#include <filesystem>
#include <iostream>
#include "pasta_fhe.hpp"

int main(int argc, char* argv[]) {
  try {
    if (argc < 2) {
      std::cerr << "Usage: " << argv[0] << " <size>\n";
      return 1;
    }
    const int size = pasta::parse_size_arg(argv[1]);
    const auto data_dir = pasta::get_dataset_dir(size);
    const auto io_dir = pasta::get_io_dir(size);
    const auto pub_dir = io_dir / "public_keys";
    const auto upload_dir = io_dir / "ciphertexts_upload";
    std::filesystem::create_directories(upload_dir);

    auto cc = pasta::load_public_context(pub_dir, pasta::EvalKeyLoadMode::None);
    lbcrypto::PublicKey<lbcrypto::DCRTPoly> pk;
    if (!lbcrypto::Serial::DeserializeFromFile((pub_dir / "key_public.bin").string(), pk,
                                               lbcrypto::SerType::BINARY)) {
      throw std::runtime_error("Error deserializing key_public.bin");
    }

    auto pasta_key = pasta::read_u64_lines(data_dir / "pasta_key.txt");
    const uint64_t modulus = cc->GetCryptoParameters()->GetPlaintextModulus();
    for (uint64_t k : pasta_key) {
      if (k >= modulus) {
        throw std::runtime_error("PASTA-3 key element >= plaintext modulus");
      }
    }
    auto pt = pasta::encode_pasta_key(cc, pasta_key);
    auto ct = cc->Encrypt(pk, pt);

    if (!lbcrypto::Serial::SerializeToFile((upload_dir / "enc_pasta_key.bin").string(), ct,
                                           lbcrypto::SerType::BINARY)) {
      throw std::runtime_error("Error serializing enc_pasta_key.bin");
    }

    std::cout << "[client_encode_encrypt] Encrypted 256-word PASTA-3 key to "
              << (upload_dir / "enc_pasta_key.bin") << "\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "[client_encode_encrypt] Error: " << e.what() << "\n";
    return 1;
  }
}

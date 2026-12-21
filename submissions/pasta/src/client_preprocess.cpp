// Copyright (c) 2025 HomomorphicEncryption.org
// All rights reserved.
//
// This software is licensed under the terms of the Apache v2 License.
// See the LICENSE.md file for details.

#include <iostream>
#include "fhe_params.hpp"

int main(int argc, char* argv[]) {
  try {
    if (argc < 2) {
      std::cerr << "Usage: " << argv[0] << " <size>\n";
      return 1;
    }
    const int size = pasta::parse_size_arg(argv[1]);
    const auto cfg = pasta::get_instance_config(size);
    const auto data_dir = pasta::get_dataset_dir(size);
    const auto io_dir = pasta::get_io_dir(size);

    auto params_vals = pasta::read_u64_lines(data_dir / "pasta_params.txt");
    auto nonce_vals = pasta::read_u64_lines(data_dir / "pasta_nonce.txt");
    auto ct_vals = pasta::read_u64_lines(data_dir / "db_pasta.txt");

    if (params_vals.size() != 1 || nonce_vals.size() != 1 || ct_vals.size() != cfg.db_size) {
      std::cerr << "Error: invalid PASTA-3 dataset files in " << data_dir << "\n";
      return 1;
    }
    const uint64_t modulus = params_vals[0];
    if (modulus < 3 || modulus >= pasta::MAX_PASTA_MODULUS) {
      std::cerr << "Error: invalid PASTA-3 modulus " << modulus << "\n";
      return 1;
    }
    for (uint64_t w : ct_vals) {
      if (w >= modulus) {
        std::cerr << "Error: non-canonical ciphertext word " << w << " >= modulus " << modulus
                  << "\n";
        return 1;
      }
    }

    pasta::SymUploadBundle bundle;
    bundle.modulus = modulus;
    bundle.nonce = nonce_vals[0];
    bundle.db_size = ct_vals.size();
    bundle.ciphertext = std::move(ct_vals);

    pasta::write_sym_bundle(io_dir / "ciphertexts_upload" / "sym_ciphertext.bin", bundle);
    std::cout << "[client_preprocess] Packed " << bundle.db_size
              << " PASTA-3 ciphertext elements (modulus=" << bundle.modulus << ")\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "[client_preprocess] Error: " << e.what() << "\n";
    return 1;
  }
}

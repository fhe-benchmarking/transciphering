// Copyright (c) 2025 HomomorphicEncryption.org
// All rights reserved.
//
// This software is licensed under the terms of the Apache v2 License.
// See the LICENSE.md file for details.

#include <filesystem>
#include <iostream>
#include "fhe_params.hpp"

int main(int argc, char* argv[]) {
  try {
    if (argc < 2) {
      std::cerr << "Usage: " << argv[0] << " <size>\n";
      return 1;
    }
    pasta::Timer t;
    const int size = pasta::parse_size_arg(argv[1]);
    const auto cfg = pasta::get_instance_config(size);
    const auto io_dir = pasta::get_io_dir(size);
    const auto upload_path = io_dir / "ciphertexts_upload" / "sym_ciphertext.bin";
    const auto prep_path = pasta::get_server_intermediate_dir(size) / "server_dataset.bin";

    auto bundle = pasta::read_sym_bundle(upload_path);
    if (bundle.db_size != cfg.db_size) {
      throw std::runtime_error("Expected db_size=" + std::to_string(cfg.db_size) + ", got " +
                               std::to_string(bundle.db_size));
    }
    pasta::write_sym_bundle(prep_path, bundle);

    pasta::record_reported_steps(io_dir / "server_reported_steps.json",
                                 {{"server_preprocess_dataset", t.elapsed_sec()}},
                                 /*reset_file=*/true);

    std::cout << "[server_preprocess_dataset] Preprocessed " << bundle.db_size
              << " PASTA-3 ciphertext words (" << cfg.num_blocks << " blocks)\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "[server_preprocess_dataset] Error: " << e.what() << "\n";
    return 1;
  }
}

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
    const auto io_dir = pasta::get_io_dir(size);

    auto decoded = pasta::read_u64_lines(io_dir / "intermediate" / "decoded_pasta.txt");
    if (decoded.size() != cfg.db_size) {
      throw std::runtime_error("decoded_pasta.txt length mismatch: expected " +
                               std::to_string(cfg.db_size) + ", got " +
                               std::to_string(decoded.size()));
    }
    pasta::write_u64_lines(io_dir / "result_pasta.txt", decoded);
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "[client_postprocess_pasta_decryption] Error: " << e.what() << "\n";
    return 1;
  }
}

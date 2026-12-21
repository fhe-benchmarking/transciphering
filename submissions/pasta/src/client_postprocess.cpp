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
    const auto io_dir = pasta::get_io_dir(size);

    auto vals = pasta::read_u64_lines(io_dir / "intermediate" / "decoded_result.txt");
    if (vals.size() != 1) {
      throw std::runtime_error("decoded_result.txt must contain exactly one value");
    }
    // Exact inner product over F_p ((p-1)/2 > 16384 * 65535^2) never wraps mod p;
    // reduce mod 2^16 to match the benchmark inner-product specification.
    const uint64_t ip_mod_65536 = vals[0] & 0xFFFFULL;
    pasta::write_u64_lines(io_dir / "result.txt", {ip_mod_65536});
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "[client_postprocess] Error: " << e.what() << "\n";
    return 1;
  }
}

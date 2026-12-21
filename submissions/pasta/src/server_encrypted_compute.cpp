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
    const auto io_dir = pasta::get_io_dir(size);
    const auto pub_dir = io_dir / "public_keys";
    const auto in_dir = io_dir / "ciphertext_pasta_download";
    const auto out_dir = io_dir / "ciphertexts_download";
    std::filesystem::create_directories(out_dir);

    pasta::Timer t_load;
    auto cc = pasta::load_public_context(pub_dir, pasta::EvalKeyLoadMode::InnerProduct, size);
    auto count_vals = pasta::read_u64_lines(in_dir / "count.txt");
    const size_t expected_cts = pasta::expected_ciphertext_count(cc->GetRingDimension(), size);
    if (count_vals.size() != 1 || count_vals[0] != expected_cts) {
      throw std::runtime_error("Ciphertext count mismatch in count.txt (expected " +
                               std::to_string(expected_cts) + ")");
    }
    const size_t num_cts = static_cast<size_t>(count_vals[0]);
    std::vector<lbcrypto::Ciphertext<lbcrypto::DCRTPoly>> cts(num_cts);
    for (size_t c = 0; c < num_cts; ++c) {
      auto ct_path = in_dir / ("ct_" + std::to_string(c) + ".bin");
      if (!lbcrypto::Serial::DeserializeFromFile(ct_path.string(), cts[c],
                                                 lbcrypto::SerType::BINARY)) {
        throw std::runtime_error("Error deserializing " + ct_path.string());
      }
    }
    const double load_sec = t_load.elapsed_sec();

    pasta::Timer t_compute;
    auto ip_ct = pasta::eval_inner_product(cc, cts, size);
    // Add a uniform random F_p mask to slots 1..N-1 (slot 0 = 0) to hide partial sums at zero
    // multiplicative noise cost, then compress to 2 towers before download.
    auto ip_ct_masked = pasta::mask_non_zero_slots(cc, ip_ct);
    auto ip_ct_compressed = cc->Compress(ip_ct_masked, 2);
    const double compute_sec = t_compute.elapsed_sec();

    pasta::Timer t_save;
    if (!lbcrypto::Serial::SerializeToFile((out_dir / "ip_ct.bin").string(), ip_ct_compressed,
                                           lbcrypto::SerType::BINARY)) {
      throw std::runtime_error("Error serializing ip_ct.bin");
    }
    const double save_sec = t_save.elapsed_sec();

    pasta::record_reported_steps(io_dir / "server_reported_steps.json",
                                 {
                                     {"ip_load_keys_and_cts", load_sec},
                                     {"ip_compute_total", compute_sec},
                                     {"ip_save_ciphertext", save_sec},
                                 });

    std::cout << "[server_encrypted_compute] Computed inner product (compute=" << compute_sec
              << "s, load=" << load_sec << "s, save=" << save_sec << "s)\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "[server_encrypted_compute] Error: " << e.what() << "\n";
    return 1;
  }
}

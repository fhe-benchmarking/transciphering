// Copyright (c) 2025 HomomorphicEncryption.org
// All rights reserved.
//
// This software is licensed under the terms of the Apache v2 License.
// See the LICENSE.md file for details.

#include <algorithm>
#include <filesystem>
#include <fstream>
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
    const auto upload_dir = io_dir / "ciphertexts_upload";
    const auto prep_path = pasta::get_server_intermediate_dir(size) / "server_dataset.bin";
    const auto out_dir = io_dir / "ciphertext_pasta_download";
    std::filesystem::create_directories(out_dir);

    pasta::Timer t_load;
    auto cc = pasta::load_public_context(pub_dir, pasta::EvalKeyLoadMode::Pasta);
    lbcrypto::Ciphertext<lbcrypto::DCRTPoly> enc_key;
    if (!lbcrypto::Serial::DeserializeFromFile((upload_dir / "enc_pasta_key.bin").string(), enc_key,
                                               lbcrypto::SerType::BINARY)) {
      throw std::runtime_error("Error deserializing enc_pasta_key.bin");
    }
    auto bundle = pasta::read_sym_bundle(prep_path);
    const uint64_t ctx_modulus = cc->GetCryptoParameters()->GetPlaintextModulus();
    if (bundle.db_size != cfg.db_size) {
      throw std::runtime_error("Dataset size mismatch: expected " + std::to_string(cfg.db_size) +
                               ", got " + std::to_string(bundle.db_size));
    }
    if (bundle.modulus != ctx_modulus) {
      throw std::runtime_error("Bundle modulus (" + std::to_string(bundle.modulus) +
                               ") does not match CryptoContext plaintext modulus (" +
                               std::to_string(ctx_modulus) + ")");
    }
    const double load_sec = t_load.elapsed_sec();

    const uint32_t N = cc->GetRingDimension();
    const size_t blocks_per_ct = (N / 2) / pasta::PASTA_T;
    const size_t num_cts = pasta::expected_ciphertext_count(N, size);

    pasta::Timer t_compute;
    pasta::PastaBatchTimings timings;
    std::vector<lbcrypto::Ciphertext<lbcrypto::DCRTPoly>> transciphered(num_cts);

    for (size_t c = 0; c < num_cts; ++c) {
      const size_t blk_offset = c * blocks_per_ct;
      const size_t batch_blocks = std::min(blocks_per_ct, cfg.num_blocks - blk_offset);
      auto ct = pasta::eval_pasta_decrypt_batch(cc, enc_key, bundle.ciphertext, ctx_modulus,
                                                bundle.nonce, blk_offset, batch_blocks, &timings);
      // Compress transciphered ciphertext from 11 to 4 RNS towers (2.75x smaller download and
      // ~1.8x faster inner product while preserving the full post-IP invariant noise budget).
      transciphered[c] = cc->Compress(ct, 4);
    }
    const double compute_sec = t_compute.elapsed_sec();

    pasta::Timer t_save;
    {
      std::ofstream cnt(out_dir / "count.txt");
      if (!cnt) {
        throw std::runtime_error("Error opening count.txt for writing");
      }
      cnt << num_cts << "\n";
      cnt.flush();
      if (!cnt) {
        throw std::runtime_error("I/O error writing count.txt");
      }
    }
    for (size_t c = 0; c < num_cts; ++c) {
      auto ct_path = out_dir / ("ct_" + std::to_string(c) + ".bin");
      if (!lbcrypto::Serial::SerializeToFile(ct_path.string(), transciphered[c],
                                             lbcrypto::SerType::BINARY)) {
        throw std::runtime_error("Error serializing " + ct_path.string());
      }
    }
    const double save_sec = t_save.elapsed_sec();

    pasta::record_reported_steps(io_dir / "server_reported_steps.json",
                                 {
                                     {"pasta_load_keys_and_input", load_sec},
                                     {"pasta_layer_generation", timings.layer_gen_sec},
                                     {"pasta_linear_layers", timings.linear_sec},
                                     {"pasta_sbox_layers", timings.sbox_sec},
                                     {"pasta_keystream_subtract", timings.subtract_sec},
                                     {"pasta_decrypt_compute_total", compute_sec},
                                     {"pasta_save_ciphertexts", save_sec},
                                 });

    std::cout << "[server_encrypted_pasta_decryption] Transciphered " << cfg.num_blocks
              << " blocks in " << num_cts << " ciphertext(s) (compute=" << compute_sec
              << "s, load=" << load_sec << "s, save=" << save_sec << "s)\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "[server_encrypted_pasta_decryption] Error: " << e.what() << "\n";
    return 1;
  }
}

// Copyright (c) 2025 HomomorphicEncryption.org
// All rights reserved.
//
// This software is licensed under the terms of the Apache v2 License.
// See the LICENSE.md file for details.

#include <filesystem>
#include <fstream>
#include <iostream>
#include "fhe_params.hpp"

namespace {

void serialize_rot_subset(const lbcrypto::CryptoContext<lbcrypto::DCRTPoly>& cc,
                          const std::string& key_tag,
                          uint32_t ring_dim,
                          const std::vector<int32_t>& steps,
                          const std::filesystem::path& out_path) {
  auto auto_indices = pasta::rotation_steps_to_auto_indices(ring_dim, steps);
  std::ofstream rot_out(out_path.string(), std::ios::binary);
  if (!rot_out || !cc->SerializeEvalAutomorphismKey(rot_out, lbcrypto::SerType::BINARY, key_tag,
                                                    auto_indices)) {
    throw std::runtime_error("Error serializing " + out_path.string());
  }
  rot_out.flush();
  if (!rot_out) {
    throw std::runtime_error("I/O error flushing " + out_path.string());
  }
}

}  // namespace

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
    const auto sec_dir = io_dir / "secret_keys";
    std::filesystem::create_directories(pub_dir);
    std::filesystem::create_directories(sec_dir);

    auto params_vals = pasta::read_u64_lines(data_dir / "pasta_params.txt");
    if (params_vals.size() != 1) {
      std::cerr << "Error: pasta_params.txt must contain exactly one modulus\n";
      return 1;
    }
    const uint64_t modulus = params_vals[0];
    if (modulus < 3 || modulus >= pasta::MAX_PASTA_MODULUS) {
      std::cerr << "Error: invalid PASTA-3 modulus " << modulus << "\n";
      return 1;
    }

    auto cc = pasta::create_pasta_context(modulus);
    const uint32_t ring_dim = cc->GetRingDimension();
    const auto crypto_params =
        std::dynamic_pointer_cast<lbcrypto::CryptoParametersRNS>(cc->GetCryptoParameters());
    const auto logQ = crypto_params->GetElementParams()->GetModulus().GetMSB();
    const auto logQP = crypto_params->GetParamsQP()->GetModulus().GetMSB();

    auto key_pair = cc->KeyGen();
    cc->EvalMultKeyGen(key_pair.secretKey);
    const auto rot_part = pasta::partition_rotation_indices(ring_dim, size);
    cc->EvalRotateKeyGen(key_pair.secretKey, rot_part.all);

    std::cout << "[client_key_generation] BFVRNS N=" << ring_dim
              << " p=" << modulus
              << " log2(Q)=" << logQ
              << " log2(QP)=" << logQP
              << " security=HEORG24_128"
              << " rot_keys=" << rot_part.all.size()
              << " (shared=" << rot_part.shared.size()
              << ", pasta_only=" << rot_part.pasta_only.size()
              << ", ip_only=" << rot_part.ip_only.size() << ")\n";

    if (!lbcrypto::Serial::SerializeToFile((pub_dir / "cryptocontext.bin").string(), cc,
                                           lbcrypto::SerType::BINARY)) {
      throw std::runtime_error("Error serializing cryptocontext.bin");
    }
    if (!lbcrypto::Serial::SerializeToFile((pub_dir / "key_public.bin").string(),
                                           key_pair.publicKey, lbcrypto::SerType::BINARY)) {
      throw std::runtime_error("Error serializing key_public.bin");
    }
    {
      std::ofstream em_out((pub_dir / "key_eval_mult.bin").string(), std::ios::binary);
      if (!em_out || !cc->SerializeEvalMultKey(em_out, lbcrypto::SerType::BINARY)) {
        throw std::runtime_error("Error serializing key_eval_mult.bin");
      }
      em_out.flush();
      if (!em_out) {
        throw std::runtime_error("I/O error flushing key_eval_mult.bin");
      }
    }

    // Serialize disjoint stage-split rotation key files (zero duplicated key bytes)
    const std::string key_tag = key_pair.secretKey->GetKeyTag();
    serialize_rot_subset(cc, key_tag, ring_dim, rot_part.shared,
                         pub_dir / "key_eval_rot_shared.bin");
    serialize_rot_subset(cc, key_tag, ring_dim, rot_part.pasta_only,
                         pub_dir / "key_eval_rot_pasta.bin");
    if (!rot_part.ip_only.empty()) {
      serialize_rot_subset(cc, key_tag, ring_dim, rot_part.ip_only,
                           pub_dir / "key_eval_rot_ip.bin");
    }

    if (!lbcrypto::Serial::SerializeToFile((sec_dir / "key_secret.bin").string(),
                                           key_pair.secretKey, lbcrypto::SerType::BINARY)) {
      throw std::runtime_error("Error serializing key_secret.bin");
    }
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "[client_key_generation] Error: " << e.what() << "\n";
    return 1;
  }
}

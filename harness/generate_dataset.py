#!/usr/bin/env python3

# Copyright (c) 2025 HomomorphicEncryption.org
# All rights reserved.
#
# This software is licensed under the terms of the Apache v2 License.
# See the LICENSE.md file for details.

"""
Generate random dataset for FHE benchmark and encrypt it using AES or PASTA-3.
"""
import struct
import utils
utils.ensure_python_dependencies()
import numpy as np
import aes
import pasta
from utils import parse_submission_arguments


def main():
    __, params, seed, __, __, cipher = parse_submission_arguments(
        'Generate dataset for FHE benchmark.'
    )
    datadir = params.datadir(cipher)
    DATASET_PATH = datadir / "db.txt"
    DATASET_PATH.parent.mkdir(parents=True, exist_ok=True)
    db_size = params.get_db_bound()

    # Set random seed if provided
    if seed is not None:
        np.random.seed(seed)

    # 1. Generate the random dataset (uint16 values)
    db_array = np.random.randint(0, 65536, size=db_size, dtype=np.uint16)
    db_str = '\n'.join(str(value) for value in db_array)
    DATASET_PATH.write_text(db_str + '\n', encoding="utf-8")

    if cipher == "aes":
        AES_KEY_PATH = datadir / "aes_key.hex"
        IV_PATH = datadir / "aes_iv.hex"
        DATASET_ENC_PATH = datadir / "db.hex"

        # 2. Pack dataset into bytes for AES encryption
        packer = struct.Struct('>' + 'H' * len(db_array))
        plaintext_blocks = packer.pack(*db_array)

        # 3. Generate AES key and IV
        aes_key, iv = aes.keygen(seed)
        AES_KEY_PATH.write_text(aes_key.hex())
        if params.get_size() != 0:
            IV_PATH.write_text(iv.hex())

        # 4. Encrypt dataset using aes library
        is_ctr_mode = (params.get_size() != 0)
        ciphertext_blocks = aes.encrypt(plaintext_blocks, aes_key, iv, is_ctr_mode)

        # 5. Save the encrypted dataset
        DATASET_ENC_PATH.write_text(bytes(ciphertext_blocks).hex())
    elif cipher == "pasta":
        PASTA_PARAMS_PATH = datadir / "pasta_params.txt"
        PASTA_KEY_PATH = datadir / "pasta_key.txt"
        PASTA_NONCE_PATH = datadir / "pasta_nonce.txt"
        PASTA_CT_PATH = datadir / "db_pasta.txt"

        modulus = pasta.DEFAULT_MODULUS
        pasta_key, nonce = pasta.keygen(seed, modulus)
        ct = pasta.encrypt([int(v) for v in db_array], pasta_key, nonce, modulus)

        PASTA_PARAMS_PATH.write_text(f"{modulus}\n", encoding="utf-8")
        PASTA_KEY_PATH.write_text('\n'.join(str(v) for v in pasta_key) + '\n', encoding="utf-8")
        PASTA_NONCE_PATH.write_text(f"{nonce}\n", encoding="utf-8")
        PASTA_CT_PATH.write_text('\n'.join(str(v) for v in ct) + '\n', encoding="utf-8")
    else:
        raise ValueError(f"Unsupported cipher: {cipher}")

    # 6. Calculate expected mini-workload outputs
    MAX_PATH = datadir / "max_value.txt"
    IP_PATH = datadir / "inner_product.txt"

    max_value = int(np.max(db_array))
    MAX_PATH.write_text(f"{max_value}\n", encoding="utf-8")

    first_half = db_array[:len(db_array) // 2]
    second_half = db_array[len(db_array) // 2:len(db_array)]
    inner_product = sum((int(x) * int(y)) % (2**16) for x, y in zip(first_half, second_half)) % (2**16)
    IP_PATH.write_text(f"{inner_product}\n", encoding="utf-8")


if __name__ == "__main__":
    main()

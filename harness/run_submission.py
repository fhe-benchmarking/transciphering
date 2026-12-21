#!/usr/bin/env python3

# Copyright (c) 2025 HomomorphicEncryption.org
# All rights reserved.
#
# This software is licensed under the terms of the Apache v2 License.
# See the LICENSE.md file for details.

"""
run_submission.py - run the entire submission process, from build to verify
"""

import subprocess
import sys
import utils
utils.ensure_python_dependencies()
import numpy as np
from params import instance_name


def main():
    """
    Run the entire submission process, from build to verify
    """
    # 0. Prepare running
    size, params, seed, num_runs, mini_workload, cipher = utils.parse_submission_arguments(
        'Run the transciphering FHE benchmark (AES or PASTA-3).'
    )
    test = instance_name(size)

    if cipher == "pasta" and mini_workload == 0:
        print(
            "Error: --mini_workload 0 (maximum) is not implemented for --cipher pasta. "
            "Only --mini_workload 1 (inner product) is supported for PASTA-3.",
            file=sys.stderr,
        )
        sys.exit(1)

    print(f"\n[harness] Running {cipher.upper()} submission for {test} dataset (mini_workload={mini_workload})")

    # Ensure the required directories exist
    utils.ensure_directories(params.rootdir, cipher)

    # Build the submission if not built already
    submission_rel = f"./submissions/{cipher}"
    utils.build_submission(params.rootdir / "scripts", submission_rel)

    cipher_configs = {
        "aes": {
            "exec_subdir": ("target", "release"),
            "step1_label": "Dataset generation, AES Key generation and message encryption with AES",
            "step5_label": "AES key encoding and encryption",
            "upload_label": "Encrypted aes-encrypted dataset",
            "decrypt_bin": "server_encrypted_aes_decryption",
            "step7_label": "Encrypted aes decryption",
            "trans_dl_dir": "ciphertext_aes_download",
            "trans_dl_label": "Encrypted results",
            "mw_dl_label": "Encrypted results",
            "client_dec_trans_bin": "client_decrypt_decode_aes_decryption",
            "step9_label": "Result decryption",
            "client_post_trans_bin": "client_postprocess_aes_decryption",
            "step10_label": "Result postprocessing",
            "step11_label": "Result decryption",
            "step12_label": "Result postprocessing",
            "expected_trans_file": "expected_aes.txt",
            "result_trans_file": "result_aes.txt",
            "verify_script": "verify_aes_decryption",
            "verify_extra_args": [],
            "verify_fail_label": "AES",
        },
        "pasta": {
            "exec_subdir": ("build",),
            "step1_label": "Dataset generation, PASTA-3 Key generation and message encryption with PASTA-3",
            "step5_label": "PASTA-3 key encoding and encryption",
            "upload_label": "Encrypted PASTA-3 key and ciphertext upload",
            "decrypt_bin": "server_encrypted_pasta_decryption",
            "step7_label": "Encrypted PASTA-3 decryption",
            "trans_dl_dir": "ciphertext_pasta_download",
            "trans_dl_label": "Transciphered ciphertexts download",
            "mw_dl_label": "Mini-workload result download",
            "client_dec_trans_bin": "client_decrypt_decode_pasta_decryption",
            "step9_label": "Transciphered result decryption",
            "client_post_trans_bin": "client_postprocess_pasta_decryption",
            "step10_label": "Transciphered result postprocessing",
            "step11_label": "Mini-workload result decryption",
            "step12_label": "Mini-workload result postprocessing",
            "expected_trans_file": "expected_pasta.txt",
            "result_trans_file": "result_pasta.txt",
            "verify_script": "verify_transciphering",
            "verify_extra_args": ["PASTA-3 Decryption"],
            "verify_fail_label": "PASTA-3",
        },
    }
    cfg = cipher_configs[cipher]

    harness_dir = params.rootdir / "harness"
    exec_dir = params.rootdir.joinpath("submissions", cipher, *cfg["exec_subdir"])

    # Remove and re-create IO directory
    io_dir = params.iodir()
    if io_dir.exists():
        subprocess.run(["rm", "-rf", str(io_dir)], check=True)
    io_dir.mkdir(parents=True)
    utils.log_step(0, "Init", True)

    # 1. Client-side: Generate the datasets (message to be encrypted)
    cmd_args = [str(size), "--cipher", cipher]
    if seed is not None:
        rng = np.random.default_rng(seed)
        gendata_seed = rng.integers(0, 0x7FFFFFFF)
        cmd_args.extend(["--seed", str(gendata_seed)])
    utils.run_exe_or_python(harness_dir, "generate_dataset", *cmd_args)
    utils.log_step(1, cfg["step1_label"])

    # 2. Intermediate: Test correctness of cleartext implementation
    utils.run_exe_or_python(harness_dir, "cleartext_impl", str(size), "--cipher", cipher)
    utils.log_step(2, "Cleartext implementation")

    # 3. Client-side: Preprocess the data
    subprocess.run([exec_dir / "client_preprocess", str(size)], check=True)
    utils.log_step(3, "Client side preprocessing")

    # 4. Client-side: Generate the cryptographic keys
    subprocess.run([exec_dir / "client_key_generation", str(size)], check=True)
    utils.log_step(4, "FHE Key Generation")

    # 5. Client-side: Encode and encrypt the symmetric key
    subprocess.run([exec_dir / "client_encode_encrypt", str(size)], check=True)
    utils.log_step(5, cfg["step5_label"])
    utils.log_size(io_dir / "public_keys", "Public and evaluation keys")
    utils.log_size(io_dir / "ciphertexts_upload", cfg["upload_label"])

    # 6. Server-side: Preprocess the (encrypted) dataset
    subprocess.run([exec_dir / "server_preprocess_dataset", str(size)], check=True)
    utils.log_step(6, "(Encrypted) dataset preprocessing")

    datadir = params.datadir(cipher)

    # Run steps 7-14 multiple times if requested.
    for run in range(num_runs):
        if num_runs > 1:
            print(f"\n         [harness] Run {run + 1} of {num_runs}")
        # Reset step timer so verification/save_run time from run k does not bleed into step 7 of run k+1
        utils.log_step(6.5, "Run start", True)

        # 7. Server side: Run transciphering decryption
        subprocess.run([exec_dir / cfg["decrypt_bin"], str(size)], check=True)
        utils.log_step(7, cfg["step7_label"])
        utils.log_size(io_dir / cfg["trans_dl_dir"], cfg["trans_dl_label"])

        # 8. Server side: Run the encrypted mini-workload
        subprocess.run([exec_dir / "server_encrypted_compute", str(size)], check=True)
        utils.log_step(8, "Encrypted computation of mini workload")
        utils.log_size(io_dir / "ciphertexts_download", cfg["mw_dl_label"])

        # 9-12. Client-side decrypt & postprocess
        subprocess.run([exec_dir / cfg["client_dec_trans_bin"], str(size)], check=True)
        utils.log_step(9, cfg["step9_label"])

        subprocess.run([exec_dir / cfg["client_post_trans_bin"], str(size)], check=True)
        utils.log_step(10, cfg["step10_label"])

        subprocess.run([exec_dir / "client_decrypt_decode", str(size)], check=True)
        utils.log_step(11, cfg["step11_label"])

        subprocess.run([exec_dir / "client_postprocess", str(size)], check=True)
        utils.log_step(12, cfg["step12_label"])

        # 13. Verify transciphering decryption result
        trans_expected_file = datadir / cfg["expected_trans_file"]
        trans_result_file = io_dir / cfg["result_trans_file"]
        if not trans_result_file.exists():
            print(f"Error: Result file {trans_result_file} not found")
            sys.exit(1)
        verify_trans = utils.run_exe_or_python(
            harness_dir, cfg["verify_script"],
            str(trans_expected_file), str(trans_result_file), *cfg["verify_extra_args"],
            check=False
        )
        if verify_trans is None or verify_trans.returncode != 0:
            print(f"Error: {cfg['verify_fail_label']} transciphering verification failed; "
                  "aborting without saving measurements.",
                  file=sys.stderr)
            sys.exit(1)

        # 14. Verify the final mini-workload result
        expected_file = datadir / "max_value.txt"
        workload_label = "MAX"
        if mini_workload == 1:
            expected_file = datadir / "inner_product.txt"
            workload_label = "IP"
        result_file = io_dir / "result.txt"

        if not result_file.exists():
            print(f"Error: Result file {result_file} not found")
            sys.exit(1)

        verify_mw = utils.run_exe_or_python(
            harness_dir, "verify_result",
            str(expected_file), str(result_file), workload_label, check=False
        )
        if verify_mw is None or verify_mw.returncode != 0:
            print(f"Error: {workload_label} verification failed; aborting without saving measurements.",
                  file=sys.stderr)
            sys.exit(1)

        # 15. Store this run's measurements
        run_path = params.measuredir(mini_workload, cipher) / f"results-{run + 1}.json"
        run_path.parent.mkdir(parents=True, exist_ok=True)
        submission_report_path = io_dir / "server_reported_steps.json"
        utils.save_run(run_path, submission_report_path)

    print(f"\nAll steps completed for the {instance_name(size)} dataset!")


if __name__ == "__main__":
    main()

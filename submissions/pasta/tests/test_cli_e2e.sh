#!/usr/bin/env bash

# Copyright (c) 2025 HomomorphicEncryption.org
# All rights reserved.
#
# This software is licensed under the terms of the Apache v2 License.
# See the LICENSE.md file for details.

# End-to-end CLI integration test exercising all 10 PASTA-3 binaries in an isolated
# temp working directory, physically removing datasets/ and secret_keys/ during server
# stages, and running 2 consecutive evaluation rounds to verify multi-run consistency.

set -euo pipefail

BIN_DIR="$1"
REPO_ROOT="$2"
PYTHON="$REPO_ROOT/virtualenv/bin/python3"
if [[ ! -x "$PYTHON" ]]; then
  PYTHON="python3"
fi

TMP_WORK="$(mktemp -d)"
trap 'rm -rf "$TMP_WORK"' EXIT

cd "$TMP_WORK"

# 1. Negative CLI argument check
if "$BIN_DIR/client_preprocess" "0abc" >/dev/null 2>&1; then
  echo "[FAIL] client_preprocess accepted trailing garbage '0abc'" >&2
  exit 1
fi

# 1b. Python harness KATs (3 official hybrid-HE-framework + 2 production), modulus bounds,
#     empty-file verifier rejection, and client_key_generation modulus check
"$PYTHON" - "$REPO_ROOT" <<'PYEOF'
import re
import sys
from pathlib import Path

repo_root = Path(sys.argv[1])
sys.path.insert(0, str(repo_root / "harness"))
import pasta
from verify_transciphering import verify_files

kats_src = (repo_root / "submissions" / "pasta" / "tests" / "pasta_kats.hpp").read_text(encoding="utf-8")
blocks = re.findall(
    r"\{\s*(\d+)ULL,\s*(\d+)ULL,\s*\{([^}]+)\},\s*\{([^}]+)\},\s*\{([^}]+)\},\s*\}",
    kats_src,
)
assert len(blocks) == 5, f"Expected 5 KATs in pasta_kats.hpp, found {len(blocks)}"
for idx, (mod_s, nonce_s, key_s, pt_s, ct_s) in enumerate(blocks):
    p = int(mod_s)
    nonce = int(nonce_s)
    key = [int(x.strip().rstrip("ULL")) for x in key_s.split(",") if x.strip()]
    pt = [int(x.strip().rstrip("ULL")) for x in pt_s.split(",") if x.strip()]
    ct = [int(x.strip().rstrip("ULL")) for x in ct_s.split(",") if x.strip()]
    assert pasta.encrypt(pt, key, nonce, p) == ct, f"Python KAT #{idx} encrypt mismatch"
    assert pasta.decrypt(ct, key, nonce, p) == pt, f"Python KAT #{idx} decrypt mismatch"

for bad_mod in (0, 1, 2, 1 << 60):
    try:
        pasta.Pasta3([0] * pasta.PASTA_KEY_SIZE, bad_mod)
        raise AssertionError(f"Pasta3 accepted invalid modulus {bad_mod}")
    except ValueError:
        pass
    try:
        pasta.keygen(42, bad_mod)
        raise AssertionError(f"pasta.keygen accepted invalid modulus {bad_mod}")
    except ValueError:
        pass

empty_a = Path("empty_expected.txt")
empty_b = Path("empty_result.txt")
empty_a.write_text("", encoding="utf-8")
empty_b.write_text("", encoding="utf-8")
assert verify_files(empty_a, empty_b, "EmptyFileCheck") != 0, "verify_files passed on empty files"
empty_a.unlink()
empty_b.unlink()
print("[PASS] Python harness KATs (5/5), modulus validation, and empty-file rejection verified")
PYEOF

mkdir -p datasets/pasta/toy
printf '2\n' > datasets/pasta/toy/pasta_params.txt
if "$BIN_DIR/client_key_generation" 0 >/dev/null 2>&1; then
  echo "[FAIL] client_key_generation accepted invalid modulus 2" >&2
  exit 1
fi
rm -rf datasets/pasta/toy

# 2. Generate toy PASTA-3 dataset & cleartext reference
"$PYTHON" "$REPO_ROOT/harness/generate_dataset.py" 0 --cipher pasta --seed 77
"$PYTHON" "$REPO_ROOT/harness/cleartext_impl.py" 0 --cipher pasta

# 3. Client preprocessing, keygen (with disjoint stage-split rotation keys), and encryption
"$BIN_DIR/client_preprocess" 0
"$BIN_DIR/client_key_generation" 0
"$BIN_DIR/client_encode_encrypt" 0

test -f "io/toy/public_keys/key_eval_rot_shared.bin"
test -f "io/toy/public_keys/key_eval_rot_pasta.bin"
test ! -f "io/toy/public_keys/key_eval_rot_ip.bin"

# 4. Physically isolate client secrets & datasets before running ALL server stages across 2 runs
mv datasets datasets_hidden
mv io/toy/secret_keys secret_keys_hidden

"$BIN_DIR/server_preprocess_dataset" 0
test -f "io/toy/server_intermediate/server_dataset.bin"

for run in 1 2; do
  "$BIN_DIR/server_encrypted_pasta_decryption" 0
  "$BIN_DIR/server_encrypted_compute" 0
done

# Restore client directories for client decryption & verification
mv datasets_hidden datasets
mv secret_keys_hidden io/toy/secret_keys

# 5. Client decryption, postprocessing, and verification
"$BIN_DIR/client_decrypt_decode_pasta_decryption" 0
"$BIN_DIR/client_postprocess_pasta_decryption" 0
"$BIN_DIR/client_decrypt_decode" 0
"$BIN_DIR/client_postprocess" 0

"$PYTHON" "$REPO_ROOT/harness/verify_transciphering.py" \
  datasets/pasta/toy/expected_pasta.txt io/toy/result_pasta.txt "CLI Integration PASTA-3"
"$PYTHON" "$REPO_ROOT/harness/verify_result.py" \
  datasets/pasta/toy/inner_product.txt io/toy/result.txt "IP"

# 6. Verify server_reported_steps.json is valid JSON with expected keys
"$PYTHON" -c '
import json
d = json.load(open("io/toy/server_reported_steps.json"))
for k in ("server_preprocess_dataset", "pasta_decrypt_compute_total", "ip_compute_total"):
    assert k in d, f"Missing key {k}"
print("[PASS] server_reported_steps.json valid JSON:", sorted(d.keys()))
'

# 7. Exercise large (size=3) end-to-end: covers key_eval_rot_ip.bin + multi-ciphertext (ct_0/ct_1)
"$PYTHON" "$REPO_ROOT/harness/generate_dataset.py" 3 --cipher pasta --seed 78
"$BIN_DIR/client_preprocess" 3
"$BIN_DIR/client_key_generation" 3
"$BIN_DIR/client_encode_encrypt" 3

test -f "io/large/public_keys/key_eval_rot_shared.bin"
test -f "io/large/public_keys/key_eval_rot_pasta.bin"
test -f "io/large/public_keys/key_eval_rot_ip.bin"

mv datasets datasets_hidden
mv io/large/secret_keys secret_keys_hidden

"$BIN_DIR/server_preprocess_dataset" 3
"$BIN_DIR/server_encrypted_pasta_decryption" 3
test -f "io/large/ciphertext_pasta_download/ct_0.bin"
test -f "io/large/ciphertext_pasta_download/ct_1.bin"

# Verify server_encrypted_compute fails fast if required key_eval_rot_ip.bin is missing on large
mv io/large/public_keys/key_eval_rot_ip.bin io/large/public_keys/key_eval_rot_ip.bin.bak
if "$BIN_DIR/server_encrypted_compute" 3 >/dev/null 2>&1; then
  echo "[FAIL] server_encrypted_compute succeeded despite missing key_eval_rot_ip.bin on large" >&2
  exit 1
fi
mv io/large/public_keys/key_eval_rot_ip.bin.bak io/large/public_keys/key_eval_rot_ip.bin

"$BIN_DIR/server_encrypted_compute" 3

mv datasets_hidden datasets
mv secret_keys_hidden io/large/secret_keys

"$BIN_DIR/client_decrypt_decode_pasta_decryption" 3
"$BIN_DIR/client_postprocess_pasta_decryption" 3
"$BIN_DIR/client_decrypt_decode" 3
"$BIN_DIR/client_postprocess" 3

"$PYTHON" "$REPO_ROOT/harness/verify_transciphering.py" \
  datasets/pasta/large/db.txt io/large/result_pasta.txt "CLI Integration PASTA-3 large"
"$PYTHON" "$REPO_ROOT/harness/verify_result.py" \
  datasets/pasta/large/inner_product.txt io/large/result.txt "IP large"

echo "[PASS] PASTA-3 CLI integration test (toy 2-run + large multi-ct & ip rot keys) succeeded!"

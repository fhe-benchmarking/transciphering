# FHE Benchmarking Suite - Transciphering Workload (AES & PASTA-3)

This repository contains the harness and reference implementations of the transciphering
workload of the FHE benchmarking suite of [HomomorphicEncryption.org](https://www.HomomorphicEncryption.org).

Two cipher submissions are provided under `submissions/`:
- **`submissions/aes/`** — AES-128 transciphering in Rust using `tfhe-rs` (v0.5.3) + `auto-base-conv`
  (maximum mini-workload; `toy`, `small`, `medium`).
- **`submissions/pasta/`** — PASTA-3 transciphering in C++ using OpenFHE `BFVRNS` with 128-bit
  `[BCC+24]` security (`HEORG24_128`, inner-product mini-workload; `toy`, `small`, `medium`, `large`).

Submitters can fork this repository and add or replace a submission under `submissions/<name>/`,
updating [`scripts/build_task.sh`](scripts/build_task.sh) as needed for their dependencies and build
environment.

## Execution modes

This benchmark currently supports local execution only: all steps (dataset generation, key
generation, encryption, transciphering and mini-workload computations, decryption, and
verification) run on a single machine, with the client and server stages exchanging data
through the `io/` directory.

## Cloning the workload

```console
git clone https://github.com/fhe-benchmarking/transciphering.git
cd transciphering
```

## Dependencies

The harness is written in Python and requires the packages listed in `requirements.txt`
(PASTA-3 uses Python's standard library `hashlib.shake_128` with no extra pip dependencies):

```console
python3 -m venv virtualenv
source ./virtualenv/bin/activate
pip3 install -r requirements.txt
```

- **AES submission (`submissions/aes/`):** Written in Rust using
  [tfhe-rs](https://github.com/zama-ai/tfhe-rs) v0.5.3 and the bundled `auto-base-conv` crate
  under `submissions/aes/cbs_lib`. [`scripts/build_task.sh`](scripts/build_task.sh) builds it
  automatically with `cargo build --release`.
- **PASTA-3 submission (`submissions/pasta/`):** Written in C++17 using
  [OpenFHE](https://github.com/openfheorg/openfhe-development) (pinned commit
  `247c6913718fa9f86660151d9cdfdd6fc8007bcf`, which provides the `HEORG24_*` `[BCC+24]` security
  levels). [`scripts/get_openfhe.sh`](scripts/get_openfhe.sh) fetches, builds, and installs OpenFHE
  into `third_party/openfhe` (skipping rebuild if already installed unless `--force` is passed),
  and [`scripts/build_task.sh`](scripts/build_task.sh) invokes it automatically when building a
  CMake submission.

## Running the transciphering workload

The goal of this workload is to homomorphically transcipher symmetrically encrypted blocks into
FHE ciphertexts encrypting the same plaintexts. The client encrypts a vector of uniformly random
16-bit unsigned integers with a symmetric cipher (AES-128 or PASTA-3) and uploads an FHE
encryption of the symmetric key; the server homomorphically evaluates the symmetric decryption
circuit to obtain FHE ciphertexts of the plaintext vector, and then evaluates a mini-workload
over the transciphered ciphertexts.

| Instance   | Values (`uint16`) | AES blocks (16 B) | AES mode     | PASTA-3 blocks ($t=128$) |
|------------|-------------------|-------------------|--------------|--------------------------|
| `toy` (0)  | 8                 | 1                 | single block | 1                        |
| `small` (1)| 128               | 16                | CTR          | 1                        |
| `medium` (2)| 2048             | 256               | CTR          | 16                       |
| `large` (3)| 32768             | 4096              | CTR          | 256                      |

Two mini-workloads assess the quality of the transciphered FHE ciphertexts:
1. **Maximum (`--mini_workload 0`):** Maximum value among the `uint16` dataset elements (default
   and implemented for `--cipher aes`).
2. **Inner product (`--mini_workload 1`):** Inner product modulo $2^{16}$ of the first half of the
   `uint16` dataset with the second half (default and implemented for `--cipher pasta`).

```console
$ python3 harness/run_submission.py -h
usage: run_submission.py [-h] [--num_runs NUM_RUNS] [--seed SEED]
                         [--cipher {aes,pasta}] [--mini_workload {0,1}]
                         {0,1,2,3}

Run the transciphering FHE benchmark (AES or PASTA-3).

positional arguments:
  {0,1,2,3}             Instance size (0-toy/1-small/2-medium/3-large)

options:
  -h, --help            show this help message and exit
  --num_runs NUM_RUNS   Number of times to run steps 7-14 (default: 1)
  --seed SEED           Random seed for dataset generation
  --cipher {aes,pasta}  Symmetric cipher to transcipher: aes or pasta
                        (default: aes)
  --mini_workload {0,1}
                        Mini-workload to verify: 0 for maximum, 1 for inner
                        product (default: 0 for aes, 1 for pasta)
```

### Examples

```console
# AES-128 transciphering + maximum (backward-compatible default)
python3 ./harness/run_submission.py 1 --seed 3 --num_runs 2 --mini_workload 0

# PASTA-3 transciphering + inner product across toy/small/medium/large
python3 ./harness/run_submission.py 2 --cipher pasta --mini_workload 1 --num_runs 3 --seed 42
python3 ./harness/run_submission.py 3 --cipher pasta --mini_workload 1 --num_runs 3 --seed 42
```

After finishing, deactivate the virtual environment:

```console
deactivate
```

## Directory structure

```bash
[root] /
| ├─datasets/              # Cleartext datasets, symmetric keys/nonces/ciphertexts, expected outputs
| |  ├─ {toy,small,medium,large}/       # AES datasets (backward-compatible paths)
| |  └─ pasta/{toy,small,medium,large}/ # PASTA-3 datasets (isolated per cipher)
| ├─harness/               # Dataset generation, cleartext references (aes.py, pasta.py), runner, verifiers
| ├─scripts/               # Dependency installation (get_openfhe.sh) and build script (build_task.sh)
| ├─submissions/           # Cipher submissions
| |  ├─ aes/               # Rust / tfhe-rs AES-128 reference submission
| |  |  ├─ cbs_lib/
| |  |  ├─ src/
| |  |  ├─ Cargo.toml
| |  |  └─ README.md
| |  └─ pasta/             # C++ / OpenFHE BFVRNS PASTA-3 submission
| |     ├─ include/
| |     ├─ src/
| |     ├─ tests/
| |     ├─ CMakeLists.txt
| |     └─ README.md
| ├─third_party/           # Built external dependencies (e.g. OpenFHE; gitignored)
| ├─io/                    # Client/server I/O exchange directories (gitignored)
| |  └─ <size>/
| |     ├─ public_keys/
| |     ├─ secret_keys/
| |     ├─ ciphertexts_upload/
| |     ├─ ciphertext_{aes,pasta}_download/
| |     ├─ ciphertexts_download/
| |     ├─ server_intermediate/  # Server-side intermediate state (PASTA)
| |     └─ intermediate/         # Client-side intermediate decoded files
| └─measurements/          # Committed measurement JSONs (results-<run>.json)
|    ├─ {toy,small,medium}/                 # AES maximum mini-workload results
|    └─ pasta/ip_{toy,small,medium,large}/  # PASTA-3 inner-product results
```

## Description of stages

Each submission provides one executable per stage (invoked with the instance size `0..3` as its
argument):

| Stage executable (`aes` / `pasta`) | Description |
|------------------------------------|-------------|
| `client_preprocess` | Client-side cleartext preprocessing of the dataset/ciphertext before encryption. |
| `client_key_generation` | Generate FHE cryptographic context and key material (`public_keys/` vs `secret_keys/`). |
| `client_encode_encrypt` | Plaintext encoding and FHE encryption of the symmetric key at the client. |
| `server_preprocess_dataset` | Server-side preprocessing of the uploaded encrypted dataset. |
| `server_encrypted_{aes,pasta}_decryption` | Homomorphically decrypt the symmetric ciphertexts into FHE ciphertexts (transciphering). |
| `server_encrypted_compute` | Evaluate the selected mini-workload (maximum or inner product) over the transciphered ciphertexts. |
| `client_decrypt_decode_{aes,pasta}_decryption` | Decrypt and decode the transciphered ciphertexts at the client. |
| `client_postprocess_{aes,pasta}_decryption` | Client postprocessing of the transciphered plaintext (written to `result_{aes,pasta}.txt`). |
| `client_decrypt_decode` | Decrypt and decode the mini-workload ciphertext at the client. |
| `client_postprocess` | Client postprocessing of the mini-workload result (written to `result.txt`). |

The harness additionally runs `generate_dataset.py`, `cleartext_impl.py`,
`verify_aes_decryption.py` / `verify_transciphering.py`, and `verify_result.py`.

**Note:** Each submission's `README.md` (see [submissions/aes/README.md](submissions/aes/README.md)
and [submissions/pasta/README.md](submissions/pasta/README.md)) is mandatory documentation.

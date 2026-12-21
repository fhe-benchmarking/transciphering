# Measurements

When running `python3 ./harness/run_submission.py <size> --cipher <aes|pasta>`, it generates
measurement files in a subdirectory under `measurements/`:

- **AES (`--cipher aes`, default):** `toy`, `small`, `medium`, `large` for the maximum
  mini-workload (`--mini_workload 0`, default for AES), and `ip_toy`, `ip_small`, `ip_medium`,
  `ip_large` for the inner-product mini-workload (`--mini_workload 1`).
- **PASTA-3 (`--cipher pasta`):** `pasta/ip_toy`, `pasta/ip_small`, `pasta/ip_medium`,
  `pasta/ip_large` for the inner-product mini-workload (`--mini_workload 1`, default for PASTA).

If run with `--num_runs <n>`, the harness writes `<n>` files named `results-1.json`, ...,
`results-<n>.json` in the corresponding subdirectory. Before submitting an implementation, run
with `--num_runs 3` for each supported instance size and mini-workload and commit the resulting
JSON files; the average of the three runs is reported for the submission.

## Results for the AES Reference Implementation (`submissions/aes`)

The subdirectories `toy`, `small`, and `medium` contain the results of the AES-128 TFHE reference
implementation (three runs each, maximum mini-workload). The measurements were run on GCP
c3-highmem-176 (176 vCPUs, 1,408 GB Memory).

## Results for the PASTA-3 OpenFHE Implementation (`submissions/pasta`)

The subdirectories `pasta/ip_toy`, `pasta/ip_small`, `pasta/ip_medium`, and `pasta/ip_large`
contain three runs each (`--seed 42 --num_runs 3`) of the PASTA-3 BFVRNS (`HEORG24_128`,
$N = 32768$, $p = 140737488486401$) inner-product workload, measured on a 128-vCPU AMD EPYC 7B13
machine (236 GiB RAM):

| Instance | Values | PASTA Blocks | KeyGen | PASTA Decrypt (Compute / Wall) | IP Compute (Compute / Wall) | Public Keys | Upload | Transciphered DL | IP DL |
|----------|--------|--------------|--------|-------------------------------|-----------------------------|-------------|--------|------------------|-------|
| `ip_toy` | 8 | 1 | 1.11s | 2.16s / 3.84s | 0.09s / 0.52s | 1.0G | 5.5M | 2.0M | 1.0M |
| `ip_small` | 128 | 1 | 1.12s | 2.17s / 3.84s | 0.13s / 0.73s | 1.0G | 5.5M | 2.0M | 1.0M |
| `ip_medium` | 2048 | 16 | 1.26s | 2.23s / 3.93s | 0.17s / 0.98s | 1.2G | 5.5M | 2.0M | 1.0M |
| `ip_large` | 32768 | 256 | 1.40s | 4.23s / 6.03s | 0.19s / 1.18s | 1.3G | 5.8M | 4.0M | 1.0M |

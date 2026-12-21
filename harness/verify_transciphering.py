#!/usr/bin/env python3

# Copyright (c) 2025 HomomorphicEncryption.org
# All rights reserved.
#
# This software is licensed under the terms of the Apache v2 License.
# See the LICENSE.md file for details.

"""
verify_transciphering.py - correctness oracle for transciphering decryption
"""

import sys
from pathlib import Path
from utils import TextFormat


def find_mismatches(list1, list2):
    """
    Compares two lists of integers and returns a list of tuples
    containing (index, expected_value, got_value) where they differ.
    """
    mismatches = []
    min_len = min(len(list1), len(list2))
    for i in range(min_len):
        if list1[i] != list2[i]:
            mismatches.append((i, list1[i], list2[i]))
    for i in range(min_len, len(list1)):
        mismatches.append((i, list1[i], None))
    for i in range(min_len, len(list2)):
        mismatches.append((i, None, list2[i]))
    return mismatches


def verify_files(expected_file: Path, result_file: Path, label: str = "Transciphering") -> int:
    """Compare integer sequences in expected_file and result_file; return 0 on match, 1 otherwise."""
    try:
        exp = list(map(int, expected_file.read_text().split()))
        res = list(map(int, result_file.read_text().split()))
    except Exception as e:
        print(f"[harness] failed to read files: {e}")
        return 1

    if not exp:
        print(
            f"{TextFormat.RED}         [harness] FAIL {label} "
            f"(expected file {expected_file} is empty){TextFormat.RESET}"
        )
        return 1

    if exp == res:
        print(f"{TextFormat.GREEN}         [harness] PASS {label} ({len(exp)} values){TextFormat.RESET}")
        return 0
    mismatches = find_mismatches(exp, res)
    preview = mismatches[:10]
    print(
        f"{TextFormat.RED}         [harness] FAIL {label} "
        f"({len(mismatches)} mismatches, first: {preview}){TextFormat.RESET}"
    )
    return 1


def main():
    """
    Usage: python3 verify_transciphering.py <expected_file> <result_file> [label]
    Returns exit-code 0 if equal, 1 otherwise.
    """
    if len(sys.argv) not in (3, 4):
        sys.exit("Usage: verify_transciphering.py <expected> <result> [label]")

    expected_file = Path(sys.argv[1])
    result_file = Path(sys.argv[2])
    label = sys.argv[3] if len(sys.argv) == 4 else "Transciphering"
    sys.exit(verify_files(expected_file, result_file, label))


if __name__ == "__main__":
    main()

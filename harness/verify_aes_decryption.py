#!/usr/bin/env python3

# Copyright (c) 2025 HomomorphicEncryption.org
# All rights reserved.
#
# This software is licensed under the terms of the Apache v2 License.
# See the LICENSE.md file for details.

"""
verify_aes_decryption.py - correctness oracle for AES decryptions
"""

import sys
from pathlib import Path
from verify_transciphering import find_mismatches, verify_files  # noqa: F401


def main():
    """
    Usage:  python3 verify_aes_decryption.py  <expected_file>  <result_file>
    Returns exit-code 0 if equal, 1 otherwise.
    """
    if len(sys.argv) != 3:
        sys.exit("Usage: verify_aes_decryption.py <expected> <result>")

    sys.exit(verify_files(Path(sys.argv[1]), Path(sys.argv[2]), "AES Decryption"))


if __name__ == "__main__":
    main()

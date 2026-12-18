"""Bind the full flat package set to the producing job across artifact transport."""
import hashlib
import os
from pathlib import Path
import sys


def digest(directory):
    files = sorted(directory.iterdir())
    if not files:
        raise ValueError("Empty package set")
    result = hashlib.sha256()
    for file in files:
        if not file.is_file() or file.is_symlink():
            raise ValueError("Unexpected package entry")
        result.update(file.name.encode() + b"\0")
        with file.open("rb") as stream:
            result.update(hashlib.file_digest(stream, "sha256").digest())
    return result.hexdigest()


if __name__ == "__main__":
    value = digest(Path(sys.argv[1]))
    if len(sys.argv) == 2:
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="ascii") as output:
            print("digest=" + value, file=output)
    elif value != sys.argv[2]:
        raise ValueError("Package digest mismatch")

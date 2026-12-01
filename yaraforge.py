"""Build a YARA rule from features shared by a directory of samples."""

import argparse
import re
from pathlib import Path

TEXT = re.compile(rb"[a-zA-Z0-9_./:\\ -]{8,120}")
MAX_FILE = 8 * 1024**2


def files(directory):
    if not directory.is_dir():
        raise ValueError(f"{directory} is not a directory")
    result = sorted(
        p for p in directory.iterdir() if p.is_file() and not p.is_symlink()
    )
    if not result or len(result) > 128:
        raise ValueError("expected 1..128 regular files")
    return result


def read(path):
    with path.open("rb") as stream:
        data = stream.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise ValueError(f"{path.name} exceeds 8 MiB")
    return data


def build(paths, negatives=(), name="Common_sample"):
    if not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", name):
        raise ValueError("invalid rule identifier")
    first = read(paths[0])
    candidates = {}
    for hit in TEXT.finditer(first):
        value = hit.group().strip()
        if len(value) >= 8 and len(set(value)) >= 5:
            candidates[value] = "text"
        if len(candidates) >= 256:
            break
    # Sample eight-byte windows on a stride of four in the first file.
    for p in range(0, len(first) - 7, 4):
        value = first[p : p + 8]
        if len(set(value)) >= 6 and any(c > 126 or c < 32 for c in value):
            candidates[value] = "hex"
        if len(candidates) >= 512:
            break
    for path in paths[1:]:
        data = read(path)
        candidates = {v: k for v, k in candidates.items() if v in data}
    for path in negatives:
        data = read(path)
        candidates = {v: k for v, k in candidates.items() if v not in data}
    lines = []
    for kind in ("text", "hex"):
        selected = [v for v, k in candidates.items() if k == kind]
        for i, v in enumerate(sorted(selected, key=lambda v: (-len(v), v))[:4]):
            literal = (
                '"' + v.decode("ascii").replace("\\", "\\\\") + '"'
                if kind == "text"
                else "{ " + v.hex(" ").upper() + " }"
            )
            lines.append(f"    \u0024{kind}{i} = {literal}")
    if not lines:
        raise ValueError("no shared features survived the filters")
    return "\n".join(
        [
            f"rule {name} {{",
            "  strings:",
            *lines,
            "  condition:",
            "    all of them",
            "}",
        ]
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    cmd = parser.add_subparsers(required=True).add_parser("build")
    cmd.add_argument("samples", type=Path)
    cmd.add_argument("--exclude", type=Path)
    cmd.add_argument("--name", default="Common_sample")
    args = parser.parse_args()
    try:
        print(
            build(
                files(args.samples),
                files(args.exclude) if args.exclude else (),
                args.name,
            )
        )
    except (OSError, ValueError) as error:
        parser.exit(1, f"yaraforge: {error}\n")


if __name__ == "__main__":
    main()

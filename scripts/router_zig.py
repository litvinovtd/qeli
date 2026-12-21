#!/usr/bin/env python3
"""Compatibility adapter for the pinned native Zig 0.13 router toolchain.

Rust adds -Wl,-O1 to optimized links. Zig ignores it with a deprecation warning;
removing that exact linker option leaves Rust optimization and LTO unchanged.
Keep diagnostics and process status intact by replacing this process with Zig.
"""
import os
from pathlib import Path
import sys


def zig_arguments(arguments):
    if not arguments or arguments[0] not in ("cc", "c++"):
        return arguments
    result = []
    for argument in arguments:
        if argument == "-Wl,-O1":
            continue
        # cargo-zigbuild 0.23 rewrites rustc's GNU response file as one
        # argument per line. Filter in place, keeping paths/escaping intact
        # and avoiding ARG_MAX for large links. Other @-files pass through.
        if argument.startswith("@") and argument.endswith("linker-arguments"):
            path = Path(argument[1:])
            original = path.read_bytes()
            filtered = b"\n".join(line for line in original.split(b"\n")
                                  if line not in (b"-Wl,-O1", b'"-Wl,-O1"'))
            if filtered != original:
                path.write_bytes(filtered)
        result.append(argument)
    return result


if __name__ == "__main__":
    os.execvp("zig", ["zig", *zig_arguments(sys.argv[1:])])

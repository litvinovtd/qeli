"""Opt-in AArch64 link regression with real pinned Cargo/Zig and QEMU."""
import os
from pathlib import Path
import shutil
import subprocess
import unittest

from router_toolchain import router_build_command


@unittest.skipUnless(os.name == "posix" and os.environ.get("QELI_ROUTER_ZIG_RUNTIME") == "1",
                     "requires explicit pinned Zig/QEMU Linux runtime")
class RouterZigRuntimeTests(unittest.TestCase):
    def test_warning_removed_without_changing_optimized_static_executable(self):
        root = Path(subprocess.check_output(["mktemp", "-d",
                    "/var/tmp/qeli-router-openwrt-XXXXXX"], text=True).strip())
        try:
            (root/"src").mkdir()
            (root/"Cargo.toml").write_text('[package]\nname="qeli"\nversion="0.0.0"\nedition="2021"\n'
                '[features]\nclient-bin=[]\nexperimental-peer-client=[]\n'
                '[[bin]]\nname="qeli-client"\npath="src/main.rs"\n')
            (root/"Cargo.lock").write_text('version = 4\n[[package]]\nname = "qeli"\nversion = "0.0.0"\n')
            main = root/"src/main.rs"
            main.write_text('fn main() { let n: u64 = (1..=10).sum(); assert_eq!(n,55); println!("{n}"); }\n')
            command = router_build_command(str(root), "aarch64-unknown-linux-musl")
            baseline = command.replace("CARGO_ZIGBUILD_ZIG_PATH="+str(root)+"/router-zig",
                                       "CARGO_ZIGBUILD_ZIG_PATH=zig")
            binary = root/"target/aarch64-unknown-linux-musl/release/qeli-client"
            before = subprocess.run(["/bin/sh", "-c", baseline], capture_output=True, text=True, timeout=120)
            self.assertEqual(before.returncode, 0, before.stdout+before.stderr)
            self.assertIn("ignoring deprecated linker optimization setting '1'", before.stdout)
            original = binary.read_bytes()
            os.utime(main, None)  # Force relinking identical sources rather than reuse Cargo's artifact.
            after = subprocess.run(["/bin/sh", "-c", command], capture_output=True, text=True, timeout=120)
            self.assertEqual(after.returncode, 0, after.stdout+after.stderr)
            self.assertNotIn("warning:", after.stdout+after.stderr)
            self.assertEqual(binary.read_bytes(), original)
            self.assertEqual(subprocess.check_output(["qemu-aarch64", "-cpu", "cortex-a53", str(binary)],
                                                    text=True, timeout=30), "55\n")
            # Genuine linker failures must still be visible and nonzero.
            failed = subprocess.run([str(root/"router-zig"), "cc", "missing-qeli-object.o", "-o", str(root/"bad")],
                                    capture_output=True, text=True, timeout=30)
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn("missing-qeli-object.o", failed.stderr)
        finally:
            shutil.rmtree(root)


if __name__ == "__main__":
    unittest.main()

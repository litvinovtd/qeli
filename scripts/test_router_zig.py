"""Preserve the linker contract while dropping Zig's ignored optimization flag."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from router_zig import zig_arguments
import router_toolchain


class RouterZigTests(unittest.TestCase):
    def test_only_exact_deprecated_linker_flag_is_removed(self):
        for mode in ("cc", "c++"):
            arguments = [mode, "-O1", "-O3", "-flto", "-Wl,-O1", "-Wl,-O2",
                         "-Wl,-O1,--gc-sections", "a b.o", "", "-Wl,-O1"]
            self.assertEqual(zig_arguments(arguments),
                             [arg for arg in arguments if arg != "-Wl,-O1"])
        for arguments in ([], ["version"], ["ar", "-Wl,-O1"], ["env"]):
            self.assertEqual(zig_arguments(arguments), arguments)

    def test_response_file_preserves_escaping_and_stays_a_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)/"long linker-arguments"
            original = (b'-Wl,-O1\n"/objects/a b.o"\n-Wl,-O2\n-O1\n'
                        b'"-Wl,-O1"\n"escaped\\\\path\\\".o"\n')
            path.write_bytes(original)
            arguments = ["cc", "@"+str(path), "-o", "a b"]
            self.assertEqual(zig_arguments(arguments), arguments)
            self.assertEqual(path.read_bytes(), original.replace(b'-Wl,-O1\n', b'')
                             .replace(b'"-Wl,-O1"\n', b''))
            before = path.stat().st_mtime_ns
            zig_arguments(arguments)
            self.assertEqual(path.stat().st_mtime_ns, before)
            other = Path(temporary)/"other.rsp"
            other.write_bytes(b'-Wl,-O1\n')
            self.assertEqual(zig_arguments(["cc", "@"+str(other)]), ["cc", "@"+str(other)])
            self.assertEqual(other.read_bytes(), b'-Wl,-O1\n')

    def test_missing_linker_response_file_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(FileNotFoundError):
                zig_arguments(["cc", "@"+str(Path(temporary)/"linker-arguments")])

    @unittest.skipUnless(os.name == "posix", "requires executable POSIX fixture")
    def test_canonical_installer_and_exec_preserve_output_and_exit_status(self):
        # Install through the real remote recipe, then exercise the executable
        # adapter with a fake Zig, including paths/arguments containing spaces.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            tools = root/"fixture bin"
            tools.mkdir()
            zig = tools/"zig"
            zig.write_text("#!"+sys.executable+"\nimport json,sys\n"
                           "print(json.dumps(sys.argv[1:]))\n"
                           "print('real linker diagnostic',file=sys.stderr)\n"
                           "sys.exit(23)\n")
            zig.chmod(0o700)
            wrapper = root/"router zig"
            subprocess.run(["/bin/sh", "-c", router_toolchain.router_zig_setup(str(wrapper))],
                           check=True, capture_output=True)
            self.assertEqual(wrapper.read_bytes(), Path(__file__).with_name("router_zig.py").read_bytes())
            env = dict(os.environ, PATH=str(tools)+os.pathsep+os.environ["PATH"])
            result = subprocess.run([str(wrapper), "cc", "-Wl,-O1", "-O3", "a b.o"],
                                    capture_output=True, text=True, env=env)
            self.assertEqual(result.returncode, 23)
            self.assertEqual(json.loads(result.stdout), ["cc", "-O3", "a b.o"])
            self.assertEqual(result.stderr, "real linker diagnostic\n")


if __name__ == "__main__":
    unittest.main()

"""Guard runnable CONFIG.md server fragments; runtime admission is checked separately."""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def ini_examples(text: str) -> list[str]:
    return re.findall(r"^[ \t]*```ini[^\n]*\n(.*?)^[ \t]*```[ \t]*$", text, re.MULTILINE | re.DOTALL)


def check_examples(text: str) -> None:
    examples = ini_examples(text)
    if not examples:
        raise AssertionError("missing INI examples")
    for example in examples:
        keys = set(re.findall(r"^\s*([a-z][a-z0-9_.]*)\s*=", example, re.MULTILINE))
        if "bind_static" in keys and "bind_static_to_session" in keys:
            raise AssertionError("server auth and client binding settings need separate INI blocks")
        for line in example.splitlines():
            if line.lstrip().startswith(("#", ";")) or "=" not in line:
                continue
            key, value = line.split("=", 1)
            # Shell commands may contain an intentional '#', and passwords may
            # contain any printable punctuation. Never sanitize those values.
            if key.strip() in {"routing.post_up", "routing.post_down", "post_up", "post_down",
                               "password_command", "pass", "password_hash", "obf.obfs_key", "key"}:
                continue
            if re.search(r"(?:^|[ \t])[#;][ \t]", value):
                raise AssertionError(f"unsupported INI inline comment: {line}")


class ServerConfigExampleTests(unittest.TestCase):
    def test_all_user_manual_ini_examples_use_whole_line_comments(self):
        for lang in ("ru", "eng"):
            for path in (ROOT / "docs" / lang / "manuals").glob("*.md"):
                text = path.read_text(encoding="utf-8")
                if ini_examples(text):
                    with self.subTest(path=path.relative_to(ROOT).as_posix()):
                        check_examples(text)

    def test_inline_allowlist_comment_is_rejected(self):
        with self.assertRaisesRegex(AssertionError, "inline comment"):
            check_examples('```ini\n[web]\nallowed_ips = 203.0.113.4 # my IP\n```\n')

    def test_ru_and_english_examples_are_unambiguous_ini(self):
        for lang in ("ru", "eng"):
            text = (ROOT / f"docs/{lang}/manuals/CONFIG.md").read_text(encoding="utf-8")
            examples = ini_examples(text)
            check_examples(text)
            guide = (ROOT / f"docs/{lang}/manuals/DIRECT-PEER.md").read_text(encoding="utf-8")
            peer_examples = [example for example in ini_examples(guide)
                             if re.search(r"(?m)^\s*routing\.peer_direct\s*=", example)]
            self.assertEqual(len(peer_examples), 2, lang)
            vpn_examples = []
            subnet_examples = []
            for example in peer_examples:
                for key in ("routing.client_to_client", "routing.peer_direct"):
                    self.assertRegex(example, rf"(?m)^\s*{re.escape(key)}\s*=\s*true\s*$", lang)
                if re.search(r"(?m)^\s*routing\.peer_direct_lan\s*=", example):
                    self.assertRegex(example, r"(?m)^\s*routing\.peer_direct_lan\s*=\s*true\s*$", lang)
                    subnet_examples.append(example)
                else:
                    vpn_examples.append(example)
            self.assertEqual(len(vpn_examples), 1, f"{lang}: VPN-address-only Direct Peer")
            self.assertEqual(len(subnet_examples), 1, f"{lang}: Direct Peer between subnet gateways")
            self.assertTrue(examples)
            check_examples(guide)

    def test_valid_secret_and_shell_punctuation_are_preserved(self):
        check_examples('```ini\n[qeli]\npass = x # secret\n'
                       'password_command = printf "x # secret"\n'
                       'post_up = echo "x # literal"\n```\n')


if __name__ == "__main__":
    unittest.main()

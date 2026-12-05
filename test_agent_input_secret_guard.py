#!/usr/bin/env python3
"""Offline self-tests for agent-input-secret-guard.py.

The "seed phrases" below are the published BIP39 test vectors (derived
from all-zero / all-0x7f / all-0xff entropy) — public test data, not
anyone's wallet. The "private key" is a repeated-character fixture.
"""
import importlib.util
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).parent
spec = importlib.util.spec_from_file_location(
    "guard", HERE / "agent-input-secret-guard.py")
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)

FAILURES = []


def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond:
        FAILURES.append(name)


# --- wordlist ------------------------------------------------------------
words = g.load_wordlist()
check("wordlist loads with 2048 words", len(words) == 2048)
check("wordlist endpoints", words[0] == "abandon" and words[-1] == "zoo")

# --- checksum validation against published BIP39 test vectors ------------
# entropy 0x00*16
VEC_ZERO_12 = " ".join(["abandon"] * 11 + ["about"])
# entropy 0x7f*16
VEC_7F_12 = ("legal winner thank year wave sausage worth useful "
             "legal winner thank yellow")
# entropy 0xff*16
VEC_FF_12 = " ".join(["zoo"] * 11 + ["wrong"])
# entropy 0x00*32 (24 words)
VEC_ZERO_24 = " ".join(["abandon"] * 23 + ["art"])

check("checksum: zero-entropy 12-word vector valid",
      g._checksum_valid(VEC_ZERO_12.split()))
check("checksum: 0x7f 12-word vector valid",
      g._checksum_valid(VEC_7F_12.split()))
check("checksum: 0xff 12-word vector valid",
      g._checksum_valid(VEC_FF_12.split()))
check("checksum: zero-entropy 24-word vector valid",
      g._checksum_valid(VEC_ZERO_24.split()))
check("checksum: abandon x12 is NOT valid",
      not g._checksum_valid(["abandon"] * 12))

# --- detection ------------------------------------------------------------
check("detects vector phrase in prose",
      g.detect_mnemonic(f"my backup words are {VEC_7F_12} keep safe"))
check("detects 24-word phrase", g.detect_mnemonic(VEC_ZERO_24))
check("ordinary sentence is clean",
      not g.detect_mnemonic(
          "the quick brown fox jumps over the lazy dog near the river"))
check("12 common words, bad checksum: not confirmed",
      not g.detect_mnemonic(" ".join(["abandon"] * 12)))
found = g.find_mnemonics(" ".join(["abandon"] * 12))
check("bad-checksum run still reported as unconfirmed",
      len(found) == 1 and found[0]["confirmed"] is False)

FAKE_KEY = "0x" + "11" * 32
check("detects 0x-prefixed 64-hex key", g.detect_private_key(FAKE_KEY))
check("detects bare 64-hex key", g.detect_private_key("ab" * 32))
check("short hex is not a key", not g.detect_private_key("0x" + "11" * 16))
check("64-hex window inside a longer hex run is not a key",
      not g.detect_private_key("ab" * 64))

# --- redaction -------------------------------------------------------------
text = f"note: {VEC_ZERO_12} and key {FAKE_KEY} — end of note"
clean = g.redact_secrets(text)
check("redaction replaces the phrase", g.SEED_MARKER in clean)
check("redaction replaces the key", g.KEY_MARKER in clean)
check("redaction preserves surrounding text",
      clean.startswith("note: ") and clean.endswith("— end of note"))
check("no vector words survive redaction",
      "sausage" not in g.redact_secrets(VEC_7F_12)
      and VEC_7F_12 not in clean)
suspect = " ".join(["abandon"] * 12)
check("unconfirmed run kept by default", g.redact_secrets(suspect) == suspect)
check("unconfirmed run redacted in strict mode",
      g.redact_secrets(suspect, strict=True) == g.SEED_MARKER)
check("clean text passes through unchanged",
      g.redact_secrets("nothing to hide here") == "nothing to hide here")

# --- scan_and_warn ----------------------------------------------------------
ok, out = g.scan_and_warn("a perfectly ordinary message")
check("scan_and_warn: clean input ok", ok and out == "a perfectly ordinary message")
ok, out = g.scan_and_warn(f"words: {VEC_FF_12}")
check("scan_and_warn: phrase blocked and redacted",
      not ok and g.SEED_MARKER in out)

# --- CLI ---------------------------------------------------------------------
def run_cli(args, stdin=""):
    return subprocess.run(
        [sys.executable, str(HERE / "agent-input-secret-guard.py"), *args],
        input=stdin, capture_output=True, text=True)

r = run_cli(["just", "a", "normal", "message"])
check("CLI clean argv exits 0", r.returncode == 0)
r = run_cli([], stdin=f"here you go: {VEC_ZERO_12}")
check("CLI phrase via stdin exits 1", r.returncode == 1)
check("CLI stdout carries the redaction", g.SEED_MARKER in r.stdout)
check("CLI warning went to stderr", "SECURITY WARNING" in r.stderr)
r = run_cli([], stdin="nothing suspicious")
check("CLI clean stdin exits 0", r.returncode == 0)

print()
if FAILURES:
    print(f"{len(FAILURES)} FAILURES: {FAILURES}")
    sys.exit(1)
print("ALL TESTS PASSED")

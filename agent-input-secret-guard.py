#!/usr/bin/env python3
"""Inbound secret guard for agent chat / brief input.

Scan text *coming into* an agent — a chat message, a pasted task, a
subagent brief — for seed-phrase-shaped and private-key-shaped material,
warn loudly, and replace the detected secret with a redaction marker
before the text is processed, logged, or forwarded.

Why this boundary matters: a secret that enters through the conversation
lands in transcripts, tool logs, and memory files, and from there in
backups. Scanning files and git diffs (the other two surfaces) does
nothing for the phrase somebody pastes into a chat box.

Detection
---------
Mnemonics are checked against the real BIP39 English wordlist (vendored
as bip39-english.txt, the official list from BIP-0039) *and* the BIP39
checksum is verified. A run of 12/15/18/21/24 words that are all in the
wordlist but fail the checksum is reported as a *possible* mnemonic —
warned about, but not redacted unless --strict is given, because an
ordinary sentence can be built from common words that happen to be in
the list. A checksum-valid phrase is a real seed phrase with
overwhelming probability and is always redacted.

Private keys are detected as standalone 64-hex tokens (optional 0x
prefix). That shape is also a transaction hash — at a chat boundary
this guard errs on the side of redacting; see the README's limits.

Honest framing: shape detection is a tripwire, not a proof. It cannot
prove a string is a live secret, and it cannot prove a text is clean
(split, encoded, or obfuscated secrets sail through). It exists to stop
the common accident, loudly, before the text goes anywhere.

Usage:
    python3 agent-input-secret-guard.py "text to scan"
    cat brief.txt | python3 agent-input-secret-guard.py
    python3 agent-input-secret-guard.py --strict < brief.txt

Exit codes: 0 clean, 1 secret detected (redacted text still printed),
2 wordlist unavailable. Clean text goes to stdout, warnings to stderr.

Wordlist lookup order: $BIP39_WORDLIST, then bip39-english.txt next to
this script. A different-language BIP39 list (also 2048 words) can be
supplied the same way.
"""
import hashlib
import os
import re
import sys
from pathlib import Path

MNEMONIC_LENGTHS = (24, 21, 18, 15, 12)  # longest first
SEED_MARKER = "[REDACTED-SEED-PHRASE]"
KEY_MARKER = "[REDACTED-PRIVATE-KEY]"

_WORDLIST = None
_WORD_INDEX = None


def load_wordlist(path=None):
    """Load the BIP39 wordlist (2048 words) and build the index map."""
    global _WORDLIST, _WORD_INDEX
    if _WORDLIST is not None and path is None:
        return _WORDLIST
    candidates = []
    if path:
        candidates.append(Path(path))
    env = os.environ.get("BIP39_WORDLIST")
    if env:
        candidates.append(Path(env))
    candidates.append(Path(__file__).parent / "bip39-english.txt")
    for cand in candidates:
        if cand.is_file():
            words = [w.strip() for w in
                     cand.read_text(encoding="utf-8").splitlines()
                     if w.strip()]
            if len(words) != 2048:
                raise ValueError(
                    f"{cand}: expected 2048 words, found {len(words)}")
            _WORDLIST = words
            _WORD_INDEX = {w: i for i, w in enumerate(words)}
            return words
    raise FileNotFoundError(
        "BIP39 wordlist not found (looked at $BIP39_WORDLIST and "
        "bip39-english.txt next to the script)")


def _checksum_valid(words):
    """Verify the BIP39 checksum of a word sequence."""
    idx = _WORD_INDEX
    bits = "".join(f"{idx[w]:011b}" for w in words)
    checksum_len = len(bits) // 33
    entropy_bits, checksum_bits = bits[:-checksum_len], bits[-checksum_len:]
    entropy = int(entropy_bits, 2).to_bytes(len(entropy_bits) // 8, "big")
    digest = hashlib.sha256(entropy).digest()
    digest_bits = "".join(f"{b:08b}" for b in digest)
    return digest_bits[:checksum_len] == checksum_bits


_TOKEN_RE = re.compile(r"[A-Za-z]+")
_KEY_RE = re.compile(r"(?<![0-9A-Fa-f])(0x)?[0-9A-Fa-f]{64}(?![0-9A-Fa-f])")


def _word_tokens(text):
    """(word, start, end) for every alphabetic token, lowercased."""
    return [(m.group(0).lower(), m.start(), m.end())
            for m in _TOKEN_RE.finditer(text)]


def find_mnemonics(text, verify_checksum=True):
    """Find seed-phrase-shaped runs in text.

    Returns a list of dicts: {start, end, words, confirmed}.
    'confirmed' means wordlist membership AND a valid BIP39 checksum.
    With verify_checksum=False, membership alone confirms.
    """
    load_wordlist()
    tokens = _word_tokens(text)
    words_only = [t[0] for t in tokens]
    found = []
    covered_until = -1  # token index already claimed by a longer match
    for length in MNEMONIC_LENGTHS:
        for i in range(0, len(words_only) - length + 1):
            if i < covered_until:
                continue
            window = words_only[i:i + length]
            if all(w in _WORD_INDEX for w in window):
                confirmed = (not verify_checksum) or _checksum_valid(window)
                found.append({
                    "start": tokens[i][1],
                    "end": tokens[i + length - 1][2],
                    "words": length,
                    "confirmed": confirmed,
                })
                if confirmed:
                    covered_until = i + length
    found.sort(key=lambda f: f["start"])
    return found


def find_private_keys(text):
    """Find standalone 64-hex tokens (optional 0x prefix)."""
    return [{"start": m.start(), "end": m.end()}
            for m in _KEY_RE.finditer(text)]


def detect_mnemonic(text):
    """True if a checksum-confirmed BIP39 phrase is present."""
    return any(f["confirmed"] for f in find_mnemonics(text))


def detect_private_key(text):
    return bool(find_private_keys(text))


def redact_secrets(text, strict=False):
    """Replace detected secrets in place with redaction markers.

    Surrounding text is preserved. Unconfirmed (checksum-failing)
    mnemonic-shaped runs are left alone unless strict=True.
    """
    spans = []
    for f in find_mnemonics(text):
        if f["confirmed"] or strict:
            spans.append((f["start"], f["end"], SEED_MARKER))
    for f in find_private_keys(text):
        spans.append((f["start"], f["end"], KEY_MARKER))
    if not spans:
        return text
    spans.sort()
    out, pos = [], 0
    for start, end, marker in spans:
        if start < pos:  # overlap: earlier span wins
            continue
        out.append(text[pos:start])
        out.append(marker)
        pos = end
    out.append(text[pos:])
    return "".join(out)


def scan_and_warn(text, strict=False):
    """Scan input; print a loud warning to stderr for every finding.

    Returns (ok, clean_text): ok is False when anything was detected
    (confirmed mnemonics, possible mnemonics, or private keys).
    """
    mnemonics = find_mnemonics(text)
    keys = find_private_keys(text)
    ok = True
    for f in mnemonics:
        if f["confirmed"]:
            ok = False
            print("\n" + "=" * 60, file=sys.stderr)
            print("SECURITY WARNING: SEED PHRASE DETECTED IN INPUT",
                  file=sys.stderr)
            print("=" * 60, file=sys.stderr)
            print("A checksum-valid BIP39 phrase must NEVER be shared "
                  "in chat.\nIt has been redacted. Store secrets in a "
                  "secret manager or a local .env you control — never "
                  "in a message.", file=sys.stderr)
            print("=" * 60 + "\n", file=sys.stderr)
        else:
            ok = False
            print("\n" + "=" * 60, file=sys.stderr)
            print("SECURITY WARNING: POSSIBLE SEED PHRASE IN INPUT",
                  file=sys.stderr)
            print("=" * 60, file=sys.stderr)
            print(f"A {f['words']}-word run of BIP39 wordlist words "
                  "with an\ninvalid checksum. Probably an ordinary "
                  "sentence — but if it was\nmeant to be a seed phrase, "
                  "do not send it in chat.", file=sys.stderr)
            print("=" * 60 + "\n", file=sys.stderr)
    if keys:
        ok = False
        print("\n" + "=" * 60, file=sys.stderr)
        print("SECURITY WARNING: PRIVATE-KEY-SHAPED HEX IN INPUT",
              file=sys.stderr)
        print("=" * 60, file=sys.stderr)
        print("A standalone 64-hex string must NEVER be shared in "
              "chat.\nIt has been redacted. (The shape is also a "
              "transaction hash;\nthis guard errs on the side of "
              "redacting.)", file=sys.stderr)
        print("=" * 60 + "\n", file=sys.stderr)
    return ok, redact_secrets(text, strict=strict)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    strict = "--strict" in argv
    argv = [a for a in argv if a != "--strict"]
    try:
        load_wordlist()
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    text = " ".join(argv) if argv else sys.stdin.read()
    ok, clean = scan_and_warn(text, strict=strict)
    print(clean)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

# agent-input-secret-guard

A pre-processing guard that scans text *coming into* an agent — a chat
message, a pasted task, a subagent brief — for seed-phrase-shaped and
private-key-shaped material, warns loudly, and replaces the detected
secret with a redaction marker before the text is processed, logged,
or forwarded.

The other secret scanners watch files and git diffs. This one watches
the third surface: the conversation itself. A seed phrase pasted into
a chat lands in transcripts, tool logs, and memory files, and from
there in backups — permanently. (This guard exists because its author
learned that the expensive way, in May 2026, when a seed phrase shared
in chat was drained within minutes.)

## How detection works

**Seed phrases — wordlist + checksum, not vibes.** A run of
12/15/18/21/24 words is checked against the real BIP39 English
wordlist (vendored as `bip39-english.txt`, the official BIP-0039 list,
SHA-256 `2f5eed53…b24dbda`), and the BIP39 checksum is verified:

- All words in the list **and** checksum valid → a real seed phrase
  with overwhelming probability. Always redacted.
- All words in the list, checksum **invalid** → reported as a
  *possible* mnemonic and warned about, but not redacted unless
  `--strict` is passed — an ordinary sentence can be built entirely
  from common words that happen to be in the list, and the old
  word-count heuristic this replaces false-positived on exactly that.

**Private keys — shape only.** A standalone 64-hex token (optional
`0x` prefix) is redacted. That shape is also a transaction hash; at a
chat boundary this guard errs on the side of redacting, and says so in
its warning.

## Quick start

```bash
python3 agent-input-secret-guard.py "text from the user"   # argv mode
cat brief.txt | python3 agent-input-secret-guard.py        # stdin mode
python3 agent-input-secret-guard.py --strict < brief.txt   # also redact unconfirmed runs
python3 test_agent_input_secret_guard.py                   # offline self-tests
```

Exit codes: `0` clean, `1` something detected (the redacted text is
still printed to stdout), `2` wordlist unavailable. Warnings go to
stderr; only the (redacted) text goes to stdout, so the guard pipes
cleanly in front of whatever processes the message next.

As a library: `scan_and_warn(text) -> (ok, clean_text)`,
`redact_secrets(text, strict=False)`, `find_mnemonics(text)`,
`find_private_keys(text)`.

## Wordlist

Lookup order: `$BIP39_WORDLIST`, then `bip39-english.txt` next to the
script. Any BIP39 language list (2048 words) can be supplied the same
way. The loader refuses a list that isn't exactly 2048 words.

## Limits

- Shape detection is a **tripwire, not a proof**: it cannot prove a
  string is (or isn't) a live secret, and secrets that are split
  across messages, encoded, screenshotted, or retyped with typos sail
  through. Pair it with the actual rule — secrets live in a secret
  manager or a local `.env` you control, never in a message — and with
  file/diff scanning for the other surfaces.
- English wordlist only, as shipped.
- Stdlib-only Python 3.10+.

## License

MIT — see `LICENSE`. The wordlist is from BIP-0039 (Bitcoin
Improvement Proposal 39), public standard data.

---
<!-- manteclaw-funnel -->
**More from Manteclaw:** free MCP server with 100 tools (no API key) — add `https://manteclaw-mcp-lite.fly.dev/mcp` to your MCP client. Paid per-call x402 APIs (signed receipts, five chains): https://manteclaw-x402.fly.dev/ · Offline dev-tool bundles: [Signatures, Hashes & Encoding Toolkit](https://payhip.com/b/jqvT4) and more at https://payhip.com/Manteclaw

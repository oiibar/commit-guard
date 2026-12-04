# Semgrep scan setup

Semgrep 1.183.0 (Docker), `semgrep-rules` @ a5ad1714, filtered to `category: security` (641 rules).

- Docker is used because native Windows Semgrep skips 55 of 11,284 paths longer than 260 characters.
- The scan tree is copied into a long-lived container (`cg-semgrep`). A bind mount made each run too slow.
- Flags: `--no-git-ignore --project-root .` with an empty `.semgrepignore`, so default ignores do not drop `tests/`. `--verbose` lists skipped paths.
- Mode: `--x-parmap --jobs 2`. The default threads mode silently lost alerts.
- Files with hard errors are rescanned with a 120 s timeout. PartialParsing is not a hard error.
- Test samples must avoid classic exploit patterns, which Windows Defender quarantines.

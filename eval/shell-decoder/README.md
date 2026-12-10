# Prefetch, LNK, jump list and Recycle Bin decoder evaluation

Evaluation only, not part of WLP. Dumps each sample with each candidate crate in one JSON line
per file, and runs a deterministic mutation pass (truncations, byte flips, `0xFF` runs) to look
for panics and slow inputs. The findings are in
[docs/shell-decoder-evaluation.md](../../docs/shell-decoder-evaluation.md).

```
bash scripts/fetch-samples.sh .samples-shell tests/fixtures/shell-samples.lock
cargo build --release --manifest-path eval/shell-decoder/Cargo.toml
B=eval/shell-decoder/target/release/shell-decoder-eval
$B pf-sootmark $(find .samples-shell -name '*.pf') > pf-sootmark.jsonl
$B fuzz lnk-sootmark $(find .samples-shell/ez-lnk .samples-shell/plaso/lnk -type f ! -name '$I*')
```

Kinds: `pf-sootmark`, `pf-core`, `lnk-sootmark`, `lnk-core`, `lnk-parser`, `jl-sootmark`,
`jl-core`, `jl-parser`, `rb-sootmark`.

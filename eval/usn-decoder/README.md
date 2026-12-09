# USN decoder evaluation harness (not part of WLP)

Dumps a `$J` with each candidate decoder (`mft` 0.11.0's `usn` module, `sootmark-usn` 0.1.0) in
one JSON-lines schema, and fuzzes both. Findings: [docs/usn-decoder-evaluation.md](../../docs/usn-decoder-evaluation.md).

```
cargo build --release
./target/release/usn-decoder-eval mft <$J> > a.jsonl
./target/release/usn-decoder-eval sootmark <$J> > b.jsonl
python3 -I compare.py a.jsonl b.jsonl
./target/release/usn-decoder-eval fuzz <$J> 3000
```

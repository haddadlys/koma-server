# Vendored crates

`lru` is version 0.16.4 with the upstream fix for RUSTSEC-2026-0253 backported from 0.18.2: `pop()` detaches the node before dropping the key. `async-graphql` requires `lru ^0.16.2`, and the fix has no 0.16 release. Remove this copy once `async-graphql` accepts `lru >= 0.18.2`.

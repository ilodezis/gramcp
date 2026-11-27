## What and why

## How it's tested

- [ ] `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --all-targets` pass
- [ ] `cd web && npm run check` passes (if `web/` changed)
- [ ] Bug fixes include a regression test that fails without the fix
- [ ] No real chat IDs, usernames, phone numbers, or tokens in code or fixtures

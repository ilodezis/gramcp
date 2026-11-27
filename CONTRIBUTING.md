# Contributing

Thanks for looking. A few things make reviews fast.

## Before you start

For anything bigger than a bug fix or a doc change, open an issue first. gramcp says no to some features on purpose (bulk messaging, a `switch_account` tool, anything that weakens a default), and it's better to find that out before you write the code.

## Building and testing

You need Rust stable and Node.js 24.

```bash
(cd web && npm ci && npm run check)     # web panel: type check, tests, build
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

CI runs the same commands plus `cargo audit`. Tests use `MockBackend`, so you don't need a Telegram account to run them.

## Rules for changes

- **Bug fixes start with a failing test.** Write the test that reproduces the bug, watch it fail, then fix it. For anything touching `src/security/`, `src/oauth/`, `src/settings/auth.rs`, or a tool's policy checks, this is required.
- **Fail closed.** When a check can't decide (unknown tool, unknown account, storage error), the answer is a refusal, never a fallback to a default.
- **New tools** need an entry in `src/tools/catalog.rs` with exactly one tier, a typed argument struct with `#[serde(deny_unknown_fields)]`, and tests for the policy checks that apply to its tier.
- **Telegram content stays data.** Anything read from Telegram goes out through the `[external data]` rendering path.
- Code, comments, and commit messages in English. Commits follow [Conventional Commits](https://www.conventionalcommits.org/) (`fix(policy): ...`, `feat(tools): ...`).
- Never commit real chat IDs, phone numbers, usernames, tokens, or session files, including in test fixtures.

## Security issues

Don't open public issues or pull requests for vulnerabilities. See [SECURITY.md](SECURITY.md).

## License

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).

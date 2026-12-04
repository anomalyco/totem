# Working in this repo

The mechanical rules are enforced by checks, so run them before you hand work back:
`cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace`
(for the app, the same two with `--manifest-path apps/totem-ui/Cargo.toml`).

What no check can catch:

1. This repo is public. Never commit private conversations, meeting content or anyone's
   personal data. Summarise ideas instead of pasting them.
2. Clean room. Never copy code from another project, whatever its licence. Write it yourself
   and link what you learned from.
3. Other people's agents work here at the same time. Do not rewrite a file you did not create:
   add your own, or ask its owner.

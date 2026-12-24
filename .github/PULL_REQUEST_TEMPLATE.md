## Summary

<!-- Describe what this PR changes and why. Link any related issue(s). -->

## Affected Areas

- [ ] Apple (`packages/TsubasaCore`, `packages/YamabikoShared`, `ios/`, `macos/`)
- [ ] Android (`android/tsubasa-core`, `android/app`)
- [ ] Windows (`windows/crates/*`, `windows/installer/`)
- [ ] Server / Scripts (`third_party/tsubasa`, `scripts/`)
- [ ] Docs / CI (`README*.md`, `docs/`, `.github/`)

## Verification

<!-- List the commands you ran and their results. -->

- [ ] `cd third_party/tsubasa && go test -count=1 ./...`
- [ ] `cd packages/TsubasaCore && swift run -c release TsubasaVerify`
- [ ] `cd macos && swift build`
- [ ] `cd android && ./gradlew :tsubasa-core:test :app:compileDebugKotlin`
- [ ] `cd windows && cargo test --locked -p tsubasa-core && cargo test --locked -p yamabiko-daemon`
- [ ] `bash -n scripts/install-node.sh && python3 -m py_compile scripts/update-rules.py`

## License & Hygiene Checklist

- [ ] I confirm my contribution is submitted under the repository's **PolyForm Noncommercial License 1.0.0** (`LICENSE`), preserving the upstream `Required Notice` in `NOTICE`.
- [ ] No secrets, PSKs, certificates, personal IPs, or personal identifiers are included.
- [ ] Any new third-party dependencies or datasets are license-compatible with `PolyForm-Noncommercial-1.0.0` (no GPL/AGPL/CC-BY-SA code/data) and documented in `THIRD_PARTY_NOTICES.md`.

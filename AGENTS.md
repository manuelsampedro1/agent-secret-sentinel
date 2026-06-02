# AGENTS.md

## Goal

Keep `agent-secret-sentinel` a small, dependency-free CLI that scans unified diffs for likely secrets before agent-generated work is committed, published, or turned into examples.

## Constraints

- Prefer Python standard library only.
- Keep detection conservative and explainable; findings are review prompts, not proof of compromise.
- Do not add real secrets, credentials, API keys, tokens, or private fixture material.
- Test examples may use fake-looking tokens only when they are clearly non-real fixtures.
- Keep CLI text and JSON output stable unless tests and README examples are updated together.

## Verification

Run before closing changes:

```sh
make test
make lint
make build
make smoke
git diff --check
```

## Commit Expectations

- Commit behavior changes with tests.
- Do not publish dirty trees or generated cache files.
- If a new detector pattern is added, include one positive test and one safe-example or threshold test when relevant.

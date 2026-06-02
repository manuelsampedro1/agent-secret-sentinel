# Agent Secret Sentinel

Scan agent-generated diffs for likely secrets before they become commits, pull requests, or public examples.

Coding agents are good at moving fast and bad at knowing which copied value was a token, webhook, private key, or production credential. `agent-secret-sentinel` is a small local gate that reads a unified diff and fails when added lines look like secrets.

## What It Detects

- Private key blocks.
- GitHub, OpenAI, Slack, Stripe, AWS, and generic API tokens.
- Assignment patterns such as `API_KEY=...`, `secret: ...`, and `token = ...`.
- High-entropy added values.
- Optional allowlist comments for known-safe examples.

The tool is conservative: it reports likely leaks and asks for review. It does not claim to replace a full secret-scanning platform.

## Install

```sh
python3 -m pip install --upgrade pip
python3 -m pip install -e .
```

Or run without installing:

```sh
PYTHONPATH=src python3 -m agent_secret_sentinel examples/leaky.diff
```

## Usage

Scan the current diff:

```sh
git diff -- . | agent-secret-sentinel -
```

Scan staged changes:

```sh
git diff --cached -- . | agent-secret-sentinel -
```

Return JSON for automation:

```sh
agent-secret-sentinel examples/leaky.diff --format json
```

Fail only at or above a minimum confidence:

```sh
agent-secret-sentinel examples/leaky.diff --min-confidence high
```

## Allowing Safe Examples

For docs and tests, add `sentinel: allow-secret-example` on the same added line:

```diff
+ OPENAI_API_KEY=sk-example-not-real sentinel: allow-secret-example
```

Use this sparingly. Keep examples obviously fake and auditable.

## Example Output

```text
Agent Secret Sentinel: examples/leaky.diff
Status: fail
Findings: 5

- high src/config.py:12 OpenAI API key pattern
- medium src/config.py:12 Generic secret assignment
- medium src/config.py:13 Generic secret assignment
```

## Development

```sh
make test
make lint
make build
make smoke
```

`make smoke` proves the safe example passes and the leaky fixture fails with exit code `1`.

## Fit With The Agent Workflow Stack

- `agent-task-contract`: is the task specific enough before the agent starts?
- `repo-flightcheck`: is the repo ready for agent work?
- `agent-secret-sentinel`: did the diff accidentally add secrets?
- `verify-by-change`: did closeout verification match the diff?
- `diff-to-eval`: did this run produce a reusable eval case?
- `agent-run-ledger`: can the run be audited later?

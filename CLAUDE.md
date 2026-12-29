# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```bash
uv sync                                              # install deps and the pgw entry point
uv run pytest -q                                     # full test suite
uv run pytest tests/unit/test_validators.py -q -k luhn   # one test
uv run ruff check .                                  # lint (line length 100)

export PGW_VAULT_DB=/tmp/pgw/vault.db PGW_VAULT_KEY_FILE=/tmp/pgw/vault.key
export PGW_AUDIT_LOG=/tmp/pgw/audit.jsonl PGW_SKIP_USER_CONFIG=1
uv run pgw pseudonymize tests/fixtures/customer_letter_de.txt --session-file /tmp/pgw/sid
uv run pgw restore --session "$(cat /tmp/pgw/sid)" out.txt --mode lenient
uv run pgw validate tests/fixtures/invoice_de.txt    # exit 2 when anything is found
uv run pgw classes
uv run pgw vault list
```

```bash
uv sync --group proxy                                # starlette, uvicorn, httpx
uv run pgw-proxy serve --listen 127.0.0.1:8787       # local Anthropic API proxy
uv run pgw-proxy install-launchd                     # PGW_* + PATH go into the plist
uv run pgw-proxy status
export ANTHROPIC_BASE_URL=http://127.0.0.1:8787      # point Claude Code at the proxy
claude --model "sonnet[1m]"                          # else Claude Code assumes a 200k window
```

Other env vars: `PGW_RESTORE_MODE`, `PGW_CONFIG`, `PGW_PROXY_LISTEN`, `PGW_PROXY_UPSTREAM`,
`PGW_PROXY_SESSION_STRATEGY`, `PGW_PROXY_TRANSFORM_SYSTEM`, `PGW_PROXY_PLACEHOLDER_NOTICE`,
`PGW_PROXY_DEBUG_DIR`, `PGW_PROXY_DEBUG_ORIGINALS`, `PGW_AUDIT_LOG_DIR`,
`PGW_PROXY_RESCAN_BUDGET`, `PGW_PROXY_PASSTHROUGH_PATHS`, `PGW_PROXY_AUTH_TOKEN`,
`PGW_PROXY_AUTH_TOKEN_FILE`, `PGW_PROXY_ALLOW_UNAUTHENTICATED`, `PGW_PROXY_UNCHECKED_FIELDS`.

## Architecture

- `detect/__init__.py` normalizes the text before the first stage (NFC per grapheme cluster, every
  `Zs` separator to a plain space, every `Cf` character dropped) and keeps an offset map that
  remaps all spans back onto the original text.
- `detect/__init__.py` owns the stage order: `StructuredStage → PatternStage → DictionaryStage →
  ContextStage`, then `correlate()`, then a `min_confidence` filter, then `resolve_overlaps()`.
- Each stage receives the accumulated findings read-only and returns **only its new findings**
  (`detect/base.py`). The shared interfaces in the plan are a contract — do not change a signature
  without updating the plan's "Shared interfaces" section.
- `correlate()` gives every occurrence of the same value one `entity_id`. The pseudonymizer emits
  one token per (entity, exact span text), so each spelling restores byte for byte; `restore_text`
  always replaces a token by its `entry.value`.
- Replacement and leak check share one search for known values (`known_occurrences` /
  `KnownMatcher` in `detect/session.py`); `SubstringSweep` is the independent second search that
  re-replaces and blocks only when something remains. Do not add a second matcher to `leakage.py`.
- A pattern with the named groups `label` and `value` skips the class validator and
  `context_required`, and `value` is the span (`TAX_ID` behind `Steuer-ID:`).
- `context.LABEL_NAME_RE` takes names behind person labels; behind the generic label `name`
  (group `generic`) a match needs a word from the first-name list. Deriving single name parts
  from a full name was tried twice and removed: it made the leak check block valid requests.
- The proxy replaces and rescans the keys of objects inside `tool_use.input` (audit paths
  `input{0}#key`, `coverage.checked_keys`), answers a malformed body, a query outside
  `QUERY_NAMES` or a finding in a path segment with HTTP 400 `invalid_request_error`, and writes
  `verdict: ok_with_unchecked_findings` when only unchecked fields have findings and
  `PGW_PROXY_UNCHECKED_FIELDS=allow`; by default (`block`) a rescan hit of a class in
  `audit_trail.UNCHECKED_BLOCKING_CLASSES` in an unchecked field blocks with 422 before the
  upstream call, except the exact Claude Code `metadata.user_id`
  (`session_key.CLAUDE_CODE_USER_IDS`) and billing line in `system[0]` (`BILLING_LINE_RE`).
- `api.py` fails closed: any exception or `LeakageError` is re-raised and no output is produced.
  `Gateway.pseudonymize` purges its session; a `GatewaySession` rolls back only the failed text.
  `tests/integration/test_no_network.py` statically forbids importing `socket`, `http`,
  `urllib.request`, `requests`, `httpx`, `aiohttp`, `ssl`, `ftplib`, `smtplib`.
- Gender comes only from an explicit salutation word or from config, never from a first name.
- Policies, patterns, validators, context words and dictionaries live in
  `privacy_gateway/data/default_config.yaml`; user YAML overrides it field by field.
- Network code lives **only** in `privacy_gateway_proxy/` (`transform` and `streaming` are pure,
  `server`/`cli` own `httpx`/`uvicorn`). Nothing there may be imported from `privacy_gateway/`.
- The proxy never modifies `thinking` / `redacted_thinking` blocks or a `signature`: Anthropic
  signs them, so a changed byte invalidates the turn. Same for `tools`, `metadata` and images.
- Streaming restores `text_delta` with a holdback: any trailing fragment that could start a token
  is kept back until the next delta or `content_block_stop`, so a token is never split.
- Besides the old `PGW_AUDIT_LOG` events, `server.py` writes one `proxy_request` v2 line per
  `/v1/messages` request via `audit_trail.py` into `PGW_AUDIT_LOG_DIR` (`audit-YYYY-MM-DD.jsonl`,
  UTC, 180-day rotation in `audit.RequestAuditLog`): checked fields with findings (no value, no
  value hash, no salt file), unchecked fields with a read-only `observed` scan, `outgoing`
  sha256/bytes and a rescan of the sent body (`GatewaySession.rescan`); a rescan hit in a
  checked field blocks the request. `verdict: ok` only means the rules found nothing.
- No log and no debug dump name carries the session key (plain, shortened or hashed): it
  restores a session through the proxy. The v2 `session` is `audit_trail.audit_id(key)`, a
  random 12-hex id held in memory per process; the old `proxy_request` event has no session
  field. `tests/proxy/test_audit_data_minimization.py` checks this.
- `tests/conftest.py` points `HOME`, the XDG directories, the vault, the key and both audit
  logs into `tmp_path` for every test, so a test that drops a `PGW_*` path still never
  writes the user's real files (`tests/unit/test_test_isolation.py`).
- `GatewaySession` drops its result cache whenever the set of known values changes, and
  `pseudonymize_report_many` repeats the pass over a request's texts until no text adds a value.
  Inside one text `pseudonymize_report` repeats while the known values change (`MAX_PASSES`, 4),
  so `/Users/anna/` also covers `-Users-anna-`, `~anna` and `anna_x` in the same text; a failed
  attempt rolls back every token of all passes (`appended` is restored in reverse order).
- A user name in `/Users/<n>/`, `/home/<n>/` or `C:\Users\<n>\` is `PERSON_USERNAME` (two
  patterns on that class in `default_config.yaml`, capture group 1 is the span).
- `GatewaySession.rescan` skips values under `example.com/.org/.net`, `json-schema.org` and `w3.org`
  (`detect/public.py`); checked fields are still tokenized, only the report ignores them.
  `LeakageError.text_index` and `audit_trail.Recorder` put `leaks` (kind, cls, offsets, no values)
  on the failing field of a blocked request.
- `detect/runs.py` scans `ADDRESS_RE`, `ORGANIZATION_RE` and `EMAIL_RE` with one start per
  character run, and the default `FQDN` pattern with a memoized label-chain pre-check (linear
  instead of quadratic; `patterns.LINEAR_FINDERS` matches the exact pattern string, so a
  changed pattern falls back to `finditer`). `tests/unit/test_runs.py` proves equal matches.
- One gateway session per conversation, keyed by the `session_<uuid>` in `metadata.user_id`;
  `server.py` caches the `GatewaySession` instances so a conversation reuses one in-memory mapping.

## Conventions

- TDD: write the failing test first, then the smallest change that makes it pass.
- `ruff` defaults, line length 100, type hints everywhere. No comments that explain *what*;
  docstrings one line.
- Values never appear in findings, reports, audit events or exception messages — only class names,
  spans and counts.
- Commit per task with a conventional message; end the body with a `Co-Authored-By:` line that
  names the Claude model actually used for the change.

## Documentation

- Spec: `docs/superpowers/specs/2026-09-22-local-privacy-gateway-design.md`
- Plan: `docs/superpowers/plans/2026-09-22-local-privacy-gateway.md`
- Proxy spec: `docs/superpowers/specs/2026-09-23-api-proxy-design.md`
- Proxy plan: `docs/superpowers/plans/2026-09-23-api-proxy.md`
- User-facing docs: `README.md`

# Local Privacy Gateway

**International by Design. Local by Policy. Privacy by Default.**

Replace personal data and secrets with placeholders on your own machine before text goes to an
external LLM, and put the real values back into the answer.

```
You type:            Please pay 120 EUR to DE89 3704 0044 0532 0130 00, regards, Mr John Miller
The provider sees:   Please pay 120 EUR to <IBAN_001>, regards, Mr <PERSON_MALE_001>
You read:            the answer with the real values restored
```

It comes as a Python library, as the `pgw` command line tool, and as `pgw-proxy`, a local HTTP proxy
between Claude Code (or any Anthropic SDK client) and `api.anthropic.com`.

- **Local.** Detection uses fixed rules, without a model or a cloud service. The core package has no
  network code, and a test enforces that.
- **Reversible where you need it.** The mapping is stored in a local vault, with the original values
  encrypted with AES-256-GCM. Passwords, keys and PINs the rules find are redacted for good and not
  stored, unless you change their policy.
- **Fail closed.** The outgoing text is scanned a second time. If a known value is left in the part
  the gateway changed, nothing is sent.
- **Traceable.** Each proxy request leaves a log line with classes and counts, never values.

The gateway finds what its rules describe. It does not find names in lower case, unusual formats or
free prose about a person, and images and PDFs pass unchanged. This is pseudonymization, not
anonymization, and using it does not make a workflow compliant with GDPR or any other law. Read the
[known limits](#known-limits) first.

| | |
|---|---|
| Status | Alpha, version 0.2.5 |
| Python | 3.12 or newer |
| Systems | macOS, Linux and, new in 0.2.1, Windows ([differences](#windows)) |
| Languages | Global formats everywhere; names, addresses and labels in German and English |
| Provider | Library and CLI: any. Proxy: Anthropic Messages API |
| License | MIT |

## Quick start

```bash
uv tool install privacy-gateway --with starlette --with uvicorn --with httpx
pgw-proxy serve                                    # listens on 127.0.0.1:8787
```

In a second terminal:

```bash
export ANTHROPIC_BASE_URL=http://127.0.0.1:8787
claude --model "sonnet[1m]"
```

[Installation](#installation) has the steps for each system, and
[Pointing a client at it](#pointing-a-client-at-it) explains the `[1m]` suffix.

## Design principles

These principles guide the project. The second column says how far each one is implemented
in 0.2.5; the [roadmap](https://github.com/j911si/local-privacy-gateway/blob/main/ROADMAP.md) has the planned work.

| Principle | In 0.2.5 |
|---|---|
| International by Design | Every rule runs on every text; no detector depends on the language of the text. Global formats (IBAN, cards, e-mail, IP addresses, phone numbers with a country code, cloud keys, labelled secrets) work everywhere. Country-specific identifiers and the vocabulary for names, labels and addresses cover German and English only. Country and language packs are planned. |
| Local by Policy | Detection, the vault and all logs stay on your machine. The core package has no network code, and a test enforces that. The proxy sends only the pseudonymized request to the upstream you configure. |
| Privacy by Default | Fail closed when a known value survives. Sensitive findings in fields the proxy cannot change block the request. Tool calls get placeholders unless a rule allows a value. A proxy off loopback needs a token. None of this is a guarantee for data the rules do not describe. |
| Provider Independent | The library and the CLI work on any text for any model. The proxy speaks the Anthropic Messages API only. |
| Extensible by Design | Classes, patterns, context words and dictionaries can be added in a YAML layer without code changes. New check-digit validators still need code. |
| Transparent by Design | A value-free log line per request shows what was replaced and what went out unchecked. The [coverage register](https://github.com/j911si/local-privacy-gateway/blob/main/docs/COVERAGE.md) and the [known limits](#known-limits) say what is not found. |
| Open Source | MIT license. Contributions for new countries and languages: [CONTRIBUTING.md](https://github.com/j911si/local-privacy-gateway/blob/main/CONTRIBUTING.md#contributing-a-recognizer). |

The configuration defines 148 entity classes. Many of them are only found behind a label or
through your own dictionary, and some have no default rule at all. The
[coverage register](https://github.com/j911si/local-privacy-gateway/blob/main/docs/COVERAGE.md) sorts them by evidence.

---

## Table of contents

- [Quick start](#quick-start)
- [Design principles](#design-principles)
- [How it works](#how-it-works)
- [Installation](#installation)
- [CLI usage](#cli-usage)
- [Library usage](#library-usage)
- [Proxy for Claude Code and the Anthropic API](#proxy-for-claude-code-and-the-anthropic-api)
- [Configuration](#configuration)
- [Security model and known limits](#security-model-and-known-limits)
- [Troubleshooting](#troubleshooting)
- [Automated installation with a coding agent](#automated-installation-with-a-coding-agent)
- [Development](#development)
- [License](#license)

---

## How it works

![Request path from the client through the local proxy to the model provider, and the way back](https://raw.githubusercontent.com/j911si/local-privacy-gateway/main/docs/architecture.svg)

What happens to one request:

1. The client sends the request to the proxy on your machine. With the library or the CLI, your own
   code passes the text in.
2. The rules find values, and each one is replaced by a placeholder. The mapping goes into the vault.
3. The outgoing body is scanned again. A value left in a field the gateway changes stops the request
   with HTTP 422. So does a finding of a [blocking class](#unchecked-fields-blocking-classes) in a
   field it may not change.
4. Only then does the proxy open a connection to the provider.
5. Placeholders in the text of the answer are replaced by the real values. Tool calls keep them
   unless [a rule](#tool-calls-restore-policy) releases a value.

| Component | Job | Network |
|---|---|---|
| `privacy_gateway` | detection, replacement, leak check, vault, audit log, `pgw` | none |
| `privacy_gateway_proxy` | HTTP proxy, streaming, request log, `pgw-proxy` | listens locally, connects to the configured upstream |

The core never opens a network connection itself. A test in
`tests/integration/test_no_network.py` statically forbids `privacy_gateway` from importing
`socket`, `http`, `urllib.request`, `requests`, `httpx`, `aiohttp`, `ssl`, `ftplib` or `smtplib`.
Network code exists only in the separate `privacy_gateway_proxy` package.

### Detection pipeline

Text runs through a fixed stage order, defined in exactly one place
(`privacy_gateway/detect/__init__.py`):

| Step | What it does |
|---|---|
| **Normalization** | NFC per grapheme cluster, `Cf` format characters (zero-width, soft hyphen) dropped, `Zs` separators folded to a plain space. An offset map carries every span back to the original text, so spans stay valid. |
| **StructuredStage** | Parses first, classifies components second: URLs (host, path, query parameters, embedded credentials, signature parameters), e-mail addresses, JWTs, PEM private-key blocks, database connection strings, HTTP headers and cookies. |
| **PatternStage** | One regex set per class where a format exists: IBAN, BIC, credit card, IPv4/IPv6, MAC, GPS, phone numbers, dates, tax and social-security IDs, VIN, vehicle registration, German court file numbers, tax numbers (`Steuernummer`), commercial and land register numbers, cloud keys (`AKIA…`, `ghp_…`, `glpat-…`, `sk-ant-…`, `xox…`). Each candidate must pass its validator (Luhn, IBAN MOD-97, `ipaddress`, VIN check digit, calendar date) or it is dropped. |
| **DictionaryStage** | Exact and case-insensitive multi-word matching against configured lists plus bundled first/last-name and city lists. Bundled name hits are low-confidence candidates; they only become findings when a context rule or correlation confirms them. |
| **ContextStage** | Deterministic markers: salutations (`Frau`, `Herr`, `Mr`, `Mrs`, `Ms`), `Kundennummer:`, `Konto`, `Vertrag`, `Ticket`, `namespace:`, `pod/`, `password`, `pin`, person labels (`Name:`, `Kontoinhaber`, `Customer:`), a birth date in front of `geboren`/`born`, address grammar, job and department markers. |
| **`correlate()`** | Gives every occurrence of the same value one `entity_id`, so repeated occurrences share a token. Each spelling of an entity gets its own token (`Anna`, `ANNA` and `anna` are one entity with three tokens), so every occurrence is restored byte for byte. |
| **`min_confidence` filter** | Drops everything below the configured threshold (default `0.5`). |
| **`resolve_overlaps()`** | Resolves overlapping findings by class priority, then span length, then stage order. |

### Tokens

Format `<{LABEL}_{NNN}>`, zero-padded to three digits, counted per label per session:
`<ACCOUNT_ID_001>`, `<IBAN_002>`. All `PERSON_*` classes share the label `PERSON`; when an explicit
salutation supplied a gender, the label carries it: `<PERSON_FEMALE_001>`, `<PERSON_MALE_002>`,
otherwise `<PERSON_001>`. Gender is **only** taken from a salutation word or from configuration,
never inferred from a first name.

### Vault

A SQLite file whose values are encrypted with AES-256-GCM. The 32-byte key lives in its own file,
created with `O_CREAT|O_EXCL` and mode `0600` inside a `0700` directory; a key file readable by
group or others is rejected with `VaultError`. The associated data of each ciphertext binds
`session_id | token`, so ciphertexts cannot be swapped between tokens. `purge` removes bytes, not
just rows: the connection runs with `PRAGMA secure_delete=ON` and every purge is followed by
`VACUUM`.

Only the original values and their spellings are encrypted. Readable without the key are the session
id, its creation time and session key, the tokens with their data classes, and attributes such as
the gender taken from `Frau` or the scope of an IP address. So `vault.db` alone shows that a
conversation contained a woman's name and an IBAN, but not which. Technical fields are readable too:
a hash of the configuration, the number of spellings, nonces, owner ids and revision counters. Do
not use a name or a customer number as a session key.

### Sessions

Every `pseudonymize()` call creates a fresh session (counters restart at `001`), so two documents
produce no cross-linkable tokens. A named session (`Gateway.session(key)`, `pgw pseudonymize
--session-key`, or one conversation in the proxy) keeps its mapping across calls: a value that
already has a token keeps it, new values continue the counter.

### Policies

| Policy | Effect |
|---|---|
| `tokenize` | Reversible. Value encrypted into the vault, replaced by `<CLASS_NNN>`. |
| `redact` | Irreversible. Replaced by `<CLASS_REDACTED>`, nothing is stored. Default for every `SECRET` class. |
| `ignore` | Detected and reported, left in the text unchanged. |

### Fail closed

Before any output is returned, the pseudonymized text is re-scanned with the full pipeline and
searched for every value stored in the session: exact, case-insensitive, whitespace-collapsed and,
for values with at least six digits, digits-only. Every `<…_NNN>` token in the output must exist in
the session mapping. Any hit raises `LeakageError` and **no text is returned**. Any other exception
in any stage aborts the same way. The proxy then sends nothing upstream and answers with HTTP 422
for a `LeakageError`, usually with HTTP 500 for other exceptions.

What stays in the vault afterwards depends on the call. `gateway.pseudonymize()` and `pgw` without
`--session-key` open a session for this one call and delete it if the processing fails. In a session
from `gateway.session()`, with `--session-key` or in a proxy request with a session key, only the
new mappings of the text that failed are removed, so earlier answers can still be restored. A
mapping that another call has confirmed meanwhile stays. If the vault cannot be written, this
cleanup fails too. If only the audit line after a successful processing cannot be written,
everything stays. With a session key the proxy handles each text of a request separately. If it
refuses a request, new mappings from the other texts stay, and so do those of a request it blocks
after the replacement. To delete a session, use `pgw vault purge --session <id>`; `pgw vault list`
shows the ids.

### Example

`tests/fixtures/customer_letter_de.txt` with the bundled defaults:

```bash
uv run pgw pseudonymize tests/fixtures/customer_letter_de.txt \
  --session-file /tmp/sid --report text --out /tmp/letter.safe.txt
```

stderr:

```
session: e62175d58fb7417682a17ff43ea54e6c
ACADEMIC_TITLE: 1
ACCOUNT_ID: 1
ADDRESS: 1
CUSTOMER_ID: 1
DATE_OF_BIRTH: 1
EMAIL: 1
IBAN: 1
ORGANIZATION_NAME: 1
PERSON_FULL_NAME: 1
PERSON_LAST_NAME: 2
PHONE: 1
PLACE_OF_BIRTH: 1
SALUTATION: 2
tokens: 12
leakage: ok
```

Input (excerpt):

```
Musterbank AG
Kundenbetreuung
Lindenstraße 12, 40210 Düsseldorf

Sehr geehrte Frau Petersen,

Ihre Kundennummer: 884512
Ihr Konto 4711 bleibt unverändert bestehen.

Die Gutschrift über 240,00 EUR haben wir auf die IBAN DE89370400440532013000
angewiesen.

Sie erreichen uns telefonisch unter Tel. +49 211 5559021 oder per Mail an
betreuung@musterbank-beispiel.example.

Für unsere Unterlagen: geboren am 04.07.1979 in Bremen.

Bei Fragen zur Anlage wenden Sie sich bitte an Herrn Dr. Waldmann.

Mit freundlichen Grüßen

Anna Petersen
```

`/tmp/letter.safe.txt`:

```
<ORGANIZATION_NAME_001>
Kundenbetreuung
<ADDRESS_001>

Sehr geehrte Frau <PERSON_FEMALE_001>,

Ihre Kundennummer: <CUSTOMER_ID_001>
Ihr Konto <ACCOUNT_ID_001> bleibt unverändert bestehen.

Die Gutschrift über 240,00 EUR haben wir auf die IBAN <IBAN_001>
angewiesen.

Sie erreichen uns telefonisch unter Tel. <PHONE_001> oder per Mail an
<EMAIL_001>.

Für unsere Unterlagen: geboren am <DATE_OF_BIRTH_001> in <PLACE_OF_BIRTH_001>.

Bei Fragen zur Anlage wenden Sie sich bitte an Herrn <ACADEMIC_TITLE_001> <PERSON_MALE_002>.

Mit freundlichen Grüßen

<PERSON_FEMALE_001>
```

The sentence structure survives, the grammatical gender survives in the label, and the same person
gets the same token in the salutation and in the signature. Restoring gives back the same bytes,
line endings included. The [known limits](#known-limits) list the exceptions: redacted secrets, and some files
in which a line ends inside a replaced value.

```bash
uv run pgw restore --session "$(cat /tmp/sid)" /tmp/letter.safe.txt --out /tmp/letter.restored.txt
diff tests/fixtures/customer_letter_de.txt /tmp/letter.restored.txt   # no output
```

---

## Installation

You need Python 3.12 or newer. The steps use [`uv`](https://docs.astral.sh/uv/), which can also
install Python for you. The library needs `cryptography` and `pyyaml`; the proxy also needs
`starlette`, `uvicorn` and `httpx`.

### Linux and macOS

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh    # or, on macOS: brew install uv
uv tool install privacy-gateway --with starlette --with uvicorn --with httpx
pgw --help
pgw-proxy serve
```

To start the proxy at login, macOS has [an installer](#as-a-background-service-macos-launchd) and
Linux [a systemd unit](#as-a-background-service-linux-systemd-user-unit) to copy. Both start it from
a clone of the repository, see [From source](#from-source).

### Windows (PowerShell)

```powershell
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
uv tool install "privacy-gateway>=0.2.1" --with starlette --with uvicorn --with httpx
pgw --help
pgw-proxy serve
```

Versions before 0.2.1 do not run on Windows. There is no service installer, and the files are
protected differently: read [Windows](#windows) first.

### From source

```bash
git clone https://github.com/j911si/local-privacy-gateway.git
cd local-privacy-gateway

uv sync                  # library, pgw and the development tools (pytest, ruff)
uv sync --group proxy    # additionally starlette, uvicorn, httpx for pgw-proxy

uv run pytest -q         # must end in "passed" with no "failed"
uv run pgw --help
```

Without `uv`, a virtual environment works too:

```bash
python3.12 -m venv .venv && . .venv/bin/activate
pip install -e .                      # library and pgw
pip install starlette uvicorn httpx   # only if you want the proxy
```

The examples below use `uv run` in a clone. Leave it out if you installed the package.

### What is tested

CI runs the test suite with Python 3.12 on `ubuntu-latest`, `macos-latest` and `windows-latest` for
every pull request. A separate Windows job runs the file permission tests as a
standard user, with the Guest account renamed as on a German Windows. PLUCNT, who wrote the Windows
port, ran 0.2.1 on Windows 11 with a domain account, without administrator rights and with a German
display language. FAT and exFAT drives, a running OneDrive client, other Python versions and other
Unix systems are not tested.

### Where the state lives

These are the compiled-in defaults from `privacy_gateway/data/default_config.yaml`. They are
literal paths, not `XDG_*`-derived, but they follow the XDG layout:

| What | Default path | Overridden by |
|---|---|---|
| Vault database | `~/.local/share/privacy-gateway/vault.db` | `vault.db_path`, `PGW_VAULT_DB` |
| Vault key (32 random bytes, mode `0600`) | `~/.config/privacy-gateway/vault.key` | `vault.key_file`, `PGW_VAULT_KEY_FILE` |
| Audit log (JSON Lines, mode `0600`) | `~/.local/share/privacy-gateway/audit.jsonl` | `audit.path`, `PGW_AUDIT_LOG` |
| Proxy request log (one file per UTC day, kept 180 days) | `~/.local/state/privacy-gateway/audit/` | `PGW_AUDIT_LOG_DIR` |
| User configuration | `~/.config/privacy-gateway/config.yaml` | `--config` / `PGW_CONFIG` add another layer |

Both parent directories are created with mode `0700`. The key file is created on first use; back it
up together with the database, because without the key the original values cannot be recovered from
their tokens.

### Where private files may be

The vault, its key, the proxy auth token file, the audit logs, debug dumps and files written with
`--out` or `--session-file` have to be on a local disk of this machine. On a normal installation the
defaults above are. Elsewhere the gateway refuses them with an error, and the proxy does not start.
Existing files are not moved or deleted. Except for network drives on [Windows](#windows), this
happens before anything is created or read.

- **Cloud-synced folders** (all systems). Recognized are the default folder names of OneDrive,
  Dropbox, Google Drive, iCloud Drive, Nextcloud and ownCloud, everything below
  `~/Library/CloudStorage` and `~/Library/Mobile Documents` on macOS, the folders in the `OneDrive*`
  variables, and folders with a Dropbox or Syncthing marker.
- **Network drives.** On Linux only known local file system types are accepted, so NFS, SMB, SSHFS
  and unknown types are refused. On macOS only the startup disk is accepted, because the file system
  type cannot be read there. External disks and mounted disk images are therefore refused too, even
  when they are local. For Windows see [below](#windows).
- **Not recognized:** other sync clients, renamed folders without such a marker, macOS Desktop and
  Documents synced by iCloud, backup software, and on Linux network block devices (iSCSI, NBD) or an
  overlay on top of a network share. Keep the defaults if you are not sure.

A shell redirect (`pgw restore ... > file`) is not checked, because the shell opens the file.

### Windows

The library, the `pgw` CLI and `pgw-proxy serve` run on Windows since 0.2.1. `~` is
`%USERPROFILE%`, so the paths above end up below `C:\Users\<name>\`.

What protects the key differs from macOS and Linux:

- **An ACL check instead of the mode check.** Windows has no POSIX file modes, so `0600`/`0700`
  above have no effect there. Instead the owner and every allow entry of the file must be your own
  account, `SYSTEM` or the local Administrators group. Any other account, an unknown kind of entry
  or an ACL that cannot be read means the file is refused. This covers the vault, its key, the
  `PGW_PROXY_AUTH_TOKEN_FILE`, the audit logs, debug dumps and files written with `--out` or
  `--session-file`; nothing is written into a refused file. The proxy checks its log folders and
  the vault folder before it uses them, and does not start when a log folder is open to others.
- **Local drives only.** The files of the ACL check are refused on a network share, on a mapped drive
  and wherever Windows cannot name a local drive. The check follows links to the real location. It
  runs on the opened file, so Windows does contact the server, and an empty file can stay there.
- **The profile ACLs protect it.** By default only the user, `SYSTEM` and the local
  Administrators group can open files below `%USERPROFILE%`, and new files inherit that. Keep the
  vault, the key and the token file inside the profile: a key moved to another local drive gets that
  location's ACLs.
- **Limits.** Local administrators and software running as an administrator or as `SYSTEM`
  (backup, endpoint agents) can read the key. Use BitLocker so a lost or stolen device does not
  expose it.
- **Symbolic links.** Windows has no `O_NOFOLLOW`. The files above are refused when the path itself
  is a symbolic link.
- **No service installer.** `pgw-proxy install-launchd` is macOS only, and `pgw-proxy status` only
  checks the port. Run the proxy in a terminal or as a Task Scheduler task at logon. In PowerShell
  the client is pointed at it with `$env:ANTHROPIC_BASE_URL = "http://127.0.0.1:8787"`.
- **Tests.** Tests that need POSIX modes, `O_NOFOLLOW`, launchd or `SIGALRM` are
  marked `posix_only` and skipped; fixtures that only add a `SIGALRM` time limit run without it.
  The regex timing checks run at one input size with a limit of 2 s instead of 1 s, and compare two
  sizes only when a scan takes 0.25 s or more, because Windows counts CPU time in steps of about
  15.6 ms. CI on macOS and Linux keeps covering the rest.

### Environment variables

| Variable | Default | Effect |
|---|---|---|
| `PGW_VAULT_DB` | `~/.local/share/privacy-gateway/vault.db` | Path of the SQLite vault with the encrypted values. |
| `PGW_VAULT_KEY_FILE` | `~/.config/privacy-gateway/vault.key` | Path of the 32-byte AES key file. |
| `PGW_AUDIT_LOG` | `~/.local/share/privacy-gateway/audit.jsonl` | Path of the JSONL audit log. Set `audit.path: null` in YAML to disable auditing. |
| `PGW_AUDIT_LOG_DIR` | `~/.local/state/privacy-gateway/audit/` | Directory of the proxy's daily `proxy_request` v2 log, see [Request log](#request-log-v2). |
| `PGW_RESTORE_MODE` | `strict` | Default restore mode, `strict` or `lenient`. |
| `PGW_CONFIG` | unset | Extra configuration file, applied after the user config. |
| `PGW_SKIP_USER_CONFIG` | unset | `1`/`true`/`yes` ignores `~/.config/privacy-gateway/config.yaml`. Useful for reproducible runs and tests. |
| `PGW_PROXY_LISTEN` | `127.0.0.1:8787` | `host:port` the proxy binds to. Any address other than `127.0.0.1`, `localhost` or `[::1]` needs an auth token, else the proxy does not start. Besides loopback only explicit private addresses are accepted (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10` as used by Tailscale, `fc00::/7`); `0.0.0.0`, `[::]`, public, link-local addresses and host names need `PGW_PROXY_ALLOW_PUBLIC_BIND`. |
| `PGW_PROXY_UPSTREAM` | `https://api.anthropic.com` | Upstream base URL. Only `https://` or `http://127.0.0.1` / `http://localhost` are accepted; anything else is a `ConfigError`. |
| `PGW_PROXY_SESSION_STRATEGY` | `metadata` | How the vault session key is derived: `metadata`, `header` or `single`. |
| `PGW_PROXY_TRANSFORM_SYSTEM` | `1` | `0`/`false`/`no`/`off` forwards the `system` prompt unchanged. Not needed for an OAuth login, see below. |
| `PGW_PROXY_PLACEHOLDER_NOTICE` | `1` | `0`/`false`/`no`/`off` suppresses the short notice that explains the placeholder format to the model. |
| `PGW_PROXY_DEBUG_DIR` | unset | Directory for one JSON dump per transformed request (mode `0600` in a `0700` directory). Contains the **pseudonymized** body. |
| `PGW_PROXY_RESCAN_BUDGET` | `10` | Seconds the rescan of one request may take; must be finite and above zero. Past it the request fails with 503 and nothing is sent. |
| `PGW_PROXY_MAX_BODY_BYTES` | `33554432` (32 MiB) | Largest request body the proxy reads, see [Availability limits](#availability-limits). Must be above zero. |
| `PGW_PROXY_MAX_CONCURRENT` | `4` | Requests that may hold a slot at the same time (bodies are read in parallel, detection runs in one worker thread, one request at a time), see [Availability limits](#availability-limits). Must be above zero. |
| `PGW_PROXY_ADMISSION_WAIT` | `60` | Seconds a request waits for a free slot before it gets 503; finite and above zero. |
| `PGW_PROXY_PASSTHROUGH_PATHS` | unset (empty) | Comma-separated exact paths that may receive `POST`/`PUT`/`PATCH`/`DELETE` and are forwarded unchanged. Every other such request outside `/v1/messages` and `/v1/messages/count_tokens` gets 422. |
| `PGW_PROXY_AUTH_TOKEN` | unset | When set, every request except `GET /health` needs the header `x-pgw-auth` with this value, else 401. The header is never forwarded or logged. `install-launchd` refuses this variable; use the file variant. |
| `PGW_PROXY_AUTH_TOKEN_FILE` | unset | Path to a file holding the token. The file must not be readable by group or others (mode `0600`), else the proxy does not start (on Windows its ACL is checked, see [Windows](#windows)). Cannot be combined with `PGW_PROXY_AUTH_TOKEN`. |
| `PGW_PROXY_UNCHECKED_FIELDS` | `block` | What happens when the rescan finds something in a field the proxy does not transform (`tools`, `thinking`, an untransformed `system`, unknown fields and blocks): `block` refuses the request with 422 `privacy_gateway_leak` before anything is sent when the finding belongs to a [blocking class](#unchecked-fields-blocking-classes); other classes are only reported. `allow` forwards everything unchanged with `verdict: ok_with_unchecked_findings` and a warning at startup (**unsafe**: the found values go upstream in clear text). Any other value stops the start. |
| `PGW_PROXY_ALLOW_UNAUTHENTICATED` | unset (off) | **Unsafe.** `1`/`true`/`yes`/`on` lets the proxy start on a non-loopback address without an auth token, with a warning in the startup log. Anyone who reaches the port and knows a session key gets that session's original values back. |
| `PGW_PROXY_ALLOW_PUBLIC_BIND` | unset (off) | **Unsafe.** `1`/`true`/`yes`/`on` lets the proxy bind to a wildcard, public or link-local address or a host name, still only with an auth token. The proxy has no TLS: token, prompts with real values and restored answers cross the network as plain HTTP. The startup log warns. |
| `PGW_PROXY_TOOL_RESTORE_POLICY` | unset (empty allowlist) | YAML file with the rules for restoring placeholders inside tool calls, see [Tool calls](#tool-calls-restore-policy). Without it nothing inside `tool_use.input` is restored. An unreadable or invalid file stops the start. |
| `PGW_PROXY_TOOL_RESTORE_ON_DENY` | `keep_token` | What happens to a placeholder no rule releases: `keep_token` leaves it in the tool call, `block` refuses the answer (HTTP 422, or an `error` event in a stream). Any other value stops the start. |
| `PGW_PROXY_DEBUG_ORIGINALS` | unset (off) | `1`/`true`/`yes`/`on` additionally dumps the **original, untransformed** body of a request that failed the leak check. Clear text. |

---

## CLI usage

Every command reads a `FILE` or stdin (`-`) and accepts `--config PATH`.

| Exit code | Meaning |
|---|---|
| `0` | Success. |
| `1` | Error (bad configuration, unreadable file, unknown token in `strict` restore, vault problem). |
| `2` | Fail-closed: `pseudonymize` detected a leak, or `validate` found something. |

### `pgw pseudonymize`

```
pgw pseudonymize [FILE|-] [--config PATH] [--out PATH] [--session-file PATH]
                          [--session-key KEY] [--report json|text]
```

Writes the pseudonymized text to stdout or `--out`. The session id always goes to stderr;
`--session-file` additionally writes it to a file. On Linux and macOS a new file gets mode
`0600` (less what the umask removes) and an existing file keeps its mode. An output that is the
input file is refused, also through a link or `>> file`, and so is an audit log that is the input or
an output. The [known limits](#known-limits) name what `pgw` cannot protect.

```bash
uv run pgw pseudonymize letter.txt --out letter.safe.txt --session-file sid.txt --report text
```

`--report json` prints one value-free JSON object to stderr:

```bash
$ printf 'Kundennummer: 884512, IBAN DE89370400440532013000\n' | uv run pgw pseudonymize - --report json
session: a90842d46f704d35938b7ba36c090b49
{"counts": {"CUSTOMER_ID": 1, "IBAN": 1}, "duration_ms": 46, "leakage": "ok", "tokens": ["<CUSTOMER_ID_001>", "<IBAN_001>"]}
Kundennummer: <CUSTOMER_ID_001>, IBAN <IBAN_001>
```

`--session-key KEY` continues a named session instead of creating a new one. The same value then
keeps its token across runs, and `--report` produces no output, because a continued session has
no per-run summary:

```bash
$ printf 'IBAN DE89370400440532013000\n' | uv run pgw pseudonymize - --session-key demo
session: 1c968610822e4311a854492ef099059b
IBAN <IBAN_001>
$ printf 'IBAN DE89370400440532013000 again\n' | uv run pgw pseudonymize - --session-key demo
session: 1c968610822e4311a854492ef099059b
IBAN <IBAN_001> again
```

Redaction is irreversible and produces no vault entry:

```bash
$ printf 'password: "Hunter2-secret"\napi_key=AKIAIOSFODNN7EXAMPLE\n' | uv run pgw pseudonymize -
session: e384d012bbec419f9e517e1eebae2db9
password: "<PASSWORD_REDACTED>"
api_key=<API_KEY_REDACTED>
```

### `pgw restore`

```
pgw restore --session ID [FILE|-] [--config PATH] [--mode strict|lenient] [--out PATH]
```

Maps the tokens in the model's answer back to the stored values. Every spelling has its own
token, so a token restores to exactly the text it replaced. The
[known limits](#known-limits) name the exceptions for line breaks inside a value.

- **`strict`** (default, configurable via `restore.mode` / `PGW_RESTORE_MODE`): every token must be
  known. An unknown token is an error and aborts with exit code 1. Use it when you must be certain
  the answer contains no invented placeholder.
- **`lenient`**: also matches tokens the model altered cosmetically: lowercase, without angle
  brackets, wrapped in backticks or quotes. Unknown tokens stay in the text and are listed on
  stderr as `unknown tokens: …`. The proxy always restores responses in `lenient` mode so a
  hallucinated placeholder cannot abort an answer.

```bash
$ cat answer.txt
Answer about <PERSON_FEMALE_001> and <IBAN_009>.

$ uv run pgw restore --session "$(cat sid.txt)" answer.txt --mode lenient
unknown tokens: <IBAN_009>
Answer about Petersen and <IBAN_009>.

$ uv run pgw restore --session "$(cat sid.txt)" answer.txt --mode strict
error: unknown token: <IBAN_009>
# exit code 1
```

### `pgw validate`

Detection report only, nothing is rewritten and nothing is stored. Exit code `2` when anything was
found, `0` when the text is clean. That makes it usable as a pre-commit or CI check.

```bash
$ uv run pgw validate tests/fixtures/invoice_de.txt
ADDRESS: 1
BIC: 1
CARD_EXPIRY: 1
CREDIT_CARD: 1
CUSTOMER_ID: 1
IBAN: 1
INVOICE_ID: 1
PAYMENT_REFERENCE: 1
TAX_ID: 1
# exit code 2

$ printf 'The build finished in twelve seconds.\n' | uv run pgw validate -
no sensitive data detected
# exit code 0
```

### `pgw classes`

Every registered class as `name`, `policy`, `priority`, tab-separated. 148 classes with the bundled
defaults; your own configuration adds to and overrides that list.

```bash
$ uv run pgw classes | head -8
PERSON_FIRST_NAME	tokenize	140
PERSON_LAST_NAME	tokenize	140
PERSON_FULL_NAME	tokenize	140
PERSON_ALIAS	tokenize	140
PERSON_USERNAME	tokenize	140
PERSON_INITIALS	tokenize	140
SALUTATION	ignore	100
TITLE	tokenize	100
```

A higher priority wins overlap resolution. Note that `pgw classes` lists every registered class,
including ones you set to `enabled: false`.

### `pgw vault`

```bash
$ uv run pgw vault list          # session id, creation time, token count
e62175d58fb7417682a17ff43ea54e6c	2026-09-23T07:12:45.026227+00:00	12
1c968610822e4311a854492ef099059b	2026-09-23T07:13:03.090092+00:00	1

$ uv run pgw vault purge --session "$(cat sid.txt)"
purged 1 session(s)

$ uv run pgw vault purge --older-than 30
purged 0 session(s)
```

`--session` and `--older-than` are mutually exclusive and one of them is required. A purge writes a
`vault_purge` audit event and runs `VACUUM`, so the bytes are gone from the database file.

---

## Library usage

```python
from privacy_gateway import ConfigError, Gateway, LeakageError, RestoreError, VaultError

document = (
    "Sehr geehrte Frau Petersen,\n"
    "Ihre IBAN DE89370400440532013000 wurde am 12.03.2026 gutgeschrieben.\n"
)

try:
    with Gateway() as gateway:                      # or Gateway("config.yaml") / Gateway(cfg)
        # 1. Detect only, no rewriting, nothing stored.
        print(gateway.scan(document).counts_by_class())
        # {'SALUTATION': 1, 'PERSON_LAST_NAME': 1, 'IBAN': 1}

        # 2. Pseudonymize. Raises LeakageError instead of returning unsafe text.
        result = gateway.pseudonymize(document)
        print(result.text)
        # Sehr geehrte Frau <PERSON_FEMALE_001>,
        # Ihre IBAN <IBAN_001> wurde am 12.03.2026 gutgeschrieben.
        print(result.session_id, result.report.tokens)
        # a5b79f8229a84adaac0e804e91f5a606 ['<PERSON_FEMALE_001>', '<IBAN_001>']

        # 3. ... send result.text to the model, receive an answer ...
        answer = "Die Gutschrift für <PERSON_FEMALE_001> auf <IBAN_001> ist gebucht."

        # 4. Restore.
        restored = gateway.restore(answer, result.session_id, mode="lenient")
        print(restored.text, restored.unknown_tokens)
        # Die Gutschrift für Petersen auf DE89370400440532013000 ist gebucht. []

        # 5. A named session keeps its mapping across turns.
        chat = gateway.session("conversation-42")
        print(chat.pseudonymize("Frau Petersen ruft an."))
        # Frau <PERSON_FEMALE_001> ruft an.
        print(chat.pseudonymize("Petersen bestätigt IBAN DE89370400440532013000."))
        # <PERSON_FEMALE_001> bestätigt IBAN <IBAN_001>.
        print(chat.restore_text("<PERSON_FEMALE_001> ist informiert."))
        # Petersen ist informiert.
except LeakageError as exc:
    raise SystemExit(f"fail-closed: {len(exc.leaks)} potential leak(s)") from exc
except (ConfigError, VaultError, RestoreError) as exc:
    raise SystemExit(f"gateway error: {type(exc).__name__}") from exc
```

### API surface

| Call | Returns | Notes |
|---|---|---|
| `Gateway(config=None)` | none | `config` is a path, a `Config` object, or `None` for the layered default. Use it as a context manager or call `close()`. |
| `gateway.scan(text)` | `DetectionReport` | Detection only. `.counts_by_class()`, `.findings`, `.entities`. |
| `gateway.pseudonymize(text)` | `PseudonymizeResult` | `.text`, `.session_id`, `.report` (`counts`, `tokens`, `leakage`, `duration_ms`). Creates a fresh session. |
| `gateway.restore(text, session_id, mode=None)` | `RestoreResult` | `.text`, `.restored_count`, `.unknown_tokens`. `mode` defaults to `restore.mode`. |
| `gateway.session(key=None)` | `GatewaySession` | A named, continued session. `key=None` creates an anonymous one. |
| `session.pseudonymize(text)` | `str` | Reuses the tokens this session already assigned. |
| `session.pseudonymize_many(texts)` | `list[str]` | Same, in order, sharing counters. |
| `session.restore(text, mode=None)` | `RestoreResult` | |
| `session.restore_text(text)` | `str` | Convenience wrapper. |
| `session.entries()` | `Mapping[str, VaultEntry]` | Every token mapping this session knows. |
| `gateway.vault` | `Vault` | `list_sessions()`, `purge()`, `purge_older_than()`. Opened lazily. |

### Fail-closed exceptions

All of them derive from `PrivacyGatewayError`, so one `except PrivacyGatewayError` catches
everything.

- **`LeakageError`**: the pseudonymized text still contained something sensitive. `pseudonymize()`
  returns nothing. `gateway.pseudonymize()` deletes its session; `session.pseudonymize()` removes
  only the new mappings of this text (details under [Fail closed](#fail-closed)). `exc.leaks` is a
  list of `Leak(kind, data_class, start, end)`: class names and positions, never values.
- **`RestoreError`**: a token could not be restored in `strict` mode, or the mode name is unknown.
- **`VaultError`**: the vault or its key cannot be read or written: wrong key, key file with
  group/world permissions, wrong key length, decryption failure.
- **`ConfigError`**: invalid configuration: unknown key, unknown class category or policy, wrong
  type, `min_confidence` outside `0..1`, dictionary for a class that does not exist.

Any other exception while the text is processed also aborts without producing output and, if the
audit log is on and the cleanup worked, writes an `error` audit event. The session is treated as
after a `LeakageError`. If the audit line itself cannot be written, `pseudonymize()` fails as well;
after successful processing the mappings then stay.

---

## Proxy for Claude Code and the Anthropic API

`pgw-proxy` runs the gateway as a local HTTP service between an Anthropic API client and
`api.anthropic.com`. Requests are pseudonymized before they leave the machine; answers, streaming
or not, are restored before the client sees them.

```
Claude Code ──(real values)──► proxy ──(tokens)──► api.anthropic.com
Claude Code ◄──(real values)── proxy ◄──(tokens)── api.anthropic.com
```

### Running it

```bash
uv sync --group proxy
uv run pgw-proxy serve --listen 127.0.0.1:8787     # foreground
```

The startup log prints the settings the process actually runs with, which is the fastest way to
check that an environment variable arrived:

```
2026-09-23 09:14:21,594 INFO privacy_gateway_proxy: settings listen=127.0.0.1:8799 upstream=http://127.0.0.1:9 transform_system=True placeholder_notice=True debug_dir=None debug_originals=False
INFO:     Uvicorn running on http://127.0.0.1:8799 (Press CTRL+C to quit)
```

`GET /health` answers `{"status":"ok"}` without touching the upstream.

### As a background service (macOS, launchd)

```bash
uv run pgw-proxy install-launchd                  # writes the plist and bootstraps the job
uv run pgw-proxy status
uv run pgw-proxy uninstall-launchd                # boots the job out and deletes the plist
```

`install-launchd` writes `~/Library/LaunchAgents/com.privacy-gateway.proxy.plist` with `RunAtLoad`
and `KeepAlive`, logs to `~/Library/Logs/privacy-gateway/`, and runs
`uv run --project <repo> pgw-proxy serve`. Use `--label` for a different label and `--log-dir` for
a different log directory.

It copies **every `PGW_*` variable that is set in the installing shell** into the plist's
`EnvironmentVariables`, plus the current `PATH` so launchd finds `uv`. The environment of the
installing shell is therefore the configuration of the service:

```bash
PGW_PROXY_AUTH_TOKEN_FILE=~/.config/privacy-gateway/proxy-auth-token uv run pgw-proxy install-launchd
```

The command prints the variables it took over. Re-run it after changing one: the plist is
rewritten from the new environment; it is not merged.

```bash
$ uv run pgw-proxy status
label: com.privacy-gateway.proxy
plist: /Users/you/Library/LaunchAgents/com.privacy-gateway.proxy.plist
loaded: no
listening on 127.0.0.1:8787: no
```

`status` exits `0` when the port answers and `1` when it does not, so it works in a health check.

### As a background service (Linux, systemd user unit)

There is no installer for this; write the unit yourself. Replace `/home/you` with your home
directory and use the **absolute** path of `uv` (`command -v uv`), because systemd does not read
your shell profile.

`~/.config/systemd/user/privacy-gateway.service`:

```ini
[Unit]
Description=Local Privacy Gateway proxy
After=network.target

[Service]
Type=simple
WorkingDirectory=/home/you/local-privacy-gateway
ExecStart=/home/you/.local/bin/uv run --project /home/you/local-privacy-gateway pgw-proxy serve
Restart=always
RestartSec=2

Environment=PATH=/home/you/.local/bin:/usr/local/bin:/usr/bin:/bin
Environment=PGW_PROXY_LISTEN=127.0.0.1:8787
Environment=PGW_PROXY_UPSTREAM=https://api.anthropic.com
# Auth token (mode 0600 file, never the token itself in this unit):
# Environment=PGW_PROXY_AUTH_TOKEN_FILE=%h/.config/privacy-gateway/proxy-auth-token

[Install]
WantedBy=default.target
```

```bash
systemctl --user daemon-reload
systemctl --user enable --now privacy-gateway.service
systemctl --user status privacy-gateway.service
journalctl --user -u privacy-gateway.service -f
```

`loginctl enable-linger $USER` keeps the unit running when you are not logged in.

#### Hardened variant without `uv run`

[`docs/systemd/privacy-gateway-proxy.service.example`](https://github.com/j911si/local-privacy-gateway/blob/main/docs/systemd/privacy-gateway-proxy.service.example)
starts `.venv/bin/pgw-proxy serve` directly after a one-time `uv sync --group proxy`, so nothing is
resolved or downloaded when the service starts. It sets the data paths through `PGW_*` variables,
uses `UMask=0077` and the sandboxing options a user manager allows (`NoNewPrivileges`,
`PrivateTmp`, `RestrictNamespaces` and others), and restarts on failure. It binds to loopback.

If another machine has to reach the proxy, bind it only to an address that nothing but trusted
devices can reach, such as a private VPN interface, never to `0.0.0.0`. On a non-loopback address
the `Host` header check is off (the proxy logs a warning at startup), and the proxy only starts
with `PGW_PROXY_AUTH_TOKEN_FILE` set.

### Pointing a client at it

```bash
export ANTHROPIC_BASE_URL=http://127.0.0.1:8787
claude --model "sonnet[1m]"
```

**The `[1m]` suffix is not optional.** With `ANTHROPIC_BASE_URL` set, Claude Code assumes a 200k
context window regardless of the model and starts autocompacting early; with a large tool set that
turns into repeated compaction of the same conversation. `--model "sonnet[1m]"`, `--model
"opus[1m]"` or `"model": "sonnet[1m]"` in `~/.claude/settings.json` restores the 1M window and
stops the thrashing. This is a property of the client, not of the proxy: it reproduces against an
unmodified passthrough.

A shell function keeps the private setup separate from your normal `claude`:

```bash
claude-private() {
  ANTHROPIC_BASE_URL=http://127.0.0.1:8787 \
  command claude --model "sonnet[1m]" "$@"
}
```

Note that `PGW_*` variables belong to the **proxy process**, not to the client. Putting
`PGW_PROXY_UNCHECKED_FIELDS=allow` into this function has no effect on a proxy that launchd or systemd
already started; it belongs in the service environment (see above).

### What is transformed

Transformed on `POST /v1/messages` and `POST /v1/messages/count_tokens`:

- **Request:** `system` (string, or the `text` of `type: "text"` blocks), `messages[].content`
  (string or `text` blocks), every string leaf inside `tool_use.input`, `source.data` of a
  `document` block whose `source.type` is `text`, and `tool_result` content, where the same block
  types are handled the same way at any depth.
- **Response:** `content[].text`. Placeholders inside `tool_use.input` are restored only where
  the [tool restore policy](#tool-calls-restore-policy) allows it; by default nowhere.

Never changed. The rescan reads their text and blocks the request on a
[blocking class](#unchecked-fields-blocking-classes); values of any other class in them go out in
**clear text** and are only reported in the request log:

- `thinking` and `redacted_thinking` blocks and their `signature`: Anthropic signs them, so a
  single changed byte invalidates the turn.
- Server-side and MCP tool blocks (`server_tool_use`, `mcp_tool_use` and their results),
  `search_result`, `document` blocks with a `content`, `url` or `file` source, and the `title`,
  `context` and `citations` of a block.
- `tools` definitions, `metadata` and `model`.

Never changed and **not readable for the rescan**: base64 data in an `image` or `document` block. It
is never decoded, `text/plain` included, so any value inside it goes out.

A user name inside a home-directory path is personal data too. `/Users/<name>/`, `/home/<name>/`
and `C:\Users\<name>\` give a `PERSON_USERNAME` finding for the `<name>` part, so the path comes
out as `/Users/<PERSON_002>/...` and is restored on the way back in text. In tool calls it is
restored only when a policy rule allows the class `PERSON_USERNAME` for that argument. Claude
Code puts such paths into every request (working directory, memory directory, instruction files).

Fields that are never changed are still read: the rescan of the outgoing body covers `tools`,
`metadata` and an unchanged system prompt, and the request log reports what it finds there.

`GET`, `HEAD` and `OPTIONS` requests to other paths are forwarded without a body. Their path is
scanned first: if the rules find something in a segment, the request gets HTTP 400 and is not
forwarded. UUIDs and plain numbers count as ids and are skipped. `POST`, `PUT`, `PATCH` and `DELETE`
to another path need that path in `PGW_PROXY_PASSTHROUGH_PATHS`, otherwise they get HTTP 422.

A `POST` to `/v1/messages` that the proxy cannot transform never reaches the upstream, because
forwarding it unchanged would mean forwarding clear text. A body with `Content-Encoding` gets
HTTP 422. A body that is not a JSON object of the expected form gets HTTP 400.

### Streaming

SSE is parsed event by event. `text_delta` is restored incrementally with a holdback: any trailing
fragment that could be the beginning of a token is kept back until the next delta or
`content_block_stop`, so a token is never split across deltas. `input_json_delta` is buffered per
content block and emitted as one delta at `content_block_stop`, after the tool restore policy has
decided on every placeholder in it, which makes tool calls appear slightly later in the stream
(typically under a second). Input that does not parse as JSON is forwarded with every placeholder
kept. Every other event,
`message_start`, `ping`, `thinking_delta`, `signature_delta`, `message_delta`, `message_stop`,
`error`, is forwarded byte-identical.

### Tool calls: restore policy

A placeholder inside a tool call is not restored unless a rule allows it. This closes a direct
path for prompt injection: text the model reads (a web page, a file, a tool result) can tell it
to put `<IBAN_001>` into `Bash`, `WebFetch` or an MCP tool, and without the policy the client
would receive and run the real value. Placeholders in text blocks are restored.

Without `PGW_PROXY_TOOL_RESTORE_POLICY` the allowlist is empty. Claude Code then writes the
placeholders, not the values, into files it creates with `Write` or `Edit`, and shell commands
see the placeholders too. If you want real values in files, allow exactly those arguments:

```yaml
# PGW_PROXY_TOOL_RESTORE_POLICY=~/.config/privacy-gateway/tool-restore.yaml
rules:
  - tool: Write
    argument: content
    classes: [IBAN, EMAIL, PERSON_FULL_NAME]
    target:
      argument: file_path
      under: /home/me/projects/letters
  - tool: Edit
    argument: new_string
    classes: [IBAN]
    target: {argument: file_path, under: /home/me/projects/letters}
  - tool: MultiEdit
    argument: edits[*].new_string
    classes: [IBAN]
```

Each rule needs all three of:

- `tool`: one exact, case-sensitive tool name (letters, digits, `_`, `-`). There are no patterns:
  `Write` does not cover `write`, `Write_evil`, `mcp__x__Write` or a name with a hidden character.
- `argument`: the path of a string inside the input. Object keys are joined with `.`, `[*]` stands
  for any element of a list. The path has to reach the string itself: `items` does not reach into
  a list, `items[*]` does.
- `classes`: the data classes that may be restored there, as listed by `pgw classes`
  (the class of the value, for example `PERSON_FULL_NAME`, not the token label `PERSON`).

The optional `target` applies the rule only when another argument holds an absolute path under
the directory `under`. The path is checked as a string: `//` and `/./` are normalized. A path with
`..`, a relative path, a path holding a placeholder, or a missing or non-string argument fails
the check, and the placeholder stays.

Object keys inside a tool input are never restored. A rule without `argument` or `classes`, an
unknown key, an unknown class, a tool name with a pattern, or a file that is not valid YAML stops
the proxy with an error message that names the position, not the content.

With `PGW_PROXY_TOOL_RESTORE_ON_DENY=block` a placeholder that no rule releases makes the proxy
refuse the answer. A non-streaming answer becomes HTTP 422 `privacy_gateway_tool_restore_denied`
and the client gets nothing of the tool call. In a stream, tool calls before it have already
been sent; the blocked call's input is replaced by an `error` event of the same type and the
stream ends there. The default `keep_token` leaves the placeholder in place and lets the agent
continue.

Each decision is logged in `tool-restore-YYYY-MM-DD.jsonl` next to the request log, one
`tool_restore` record per answer with placeholders in tool calls. A streamed answer gets one record
for each piece with decisions, all with the same `request_id`. A record is written before the client
gets the tool call it is about:

```json
{"v": 2, "event": "tool_restore", "ts": "...", "request_id": "<same as the proxy_request line>",
 "streaming": false, "on_deny": "keep_token",
 "entries": [{"tool": "other", "path": "content[0].input{0}", "cls": "IBAN", "decision": "kept"}]}
```

`decision` is `restored`, `kept` or `blocked`. `path` addresses object members by position like the
request log, so no key text appears. The tool name comes from the model and could hold a value, so
only names from your own rules are written, every other one as `other`. No
value, no token and no hash of either is written. The file has its own name so readers of
`audit-*.jsonl` do not see an unknown event.

Limits: the policy decides per argument, not per effect. A value released into `Write.content`
can still leave the machine if the model later runs that file, uploads it, or reads it back into
a tool argument that has no rule. Keep rules narrow and use `target` for file tools. A symbolic
link under `under` that points elsewhere is not detected, because the check sees only the string. In block mode a stream
has already sent the start of the blocked call, its id and tool name, before the proxy ends it.

### Sessions

One vault session per conversation, so a value keeps its token across turns and prompt caching
keeps working. Strategies (`PGW_PROXY_SESSION_STRATEGY`):

| Strategy | Key |
|---|---|
| `metadata` (default) | The `session_id` field of a JSON `metadata.user_id` as Claude Code sends it; otherwise the `session_<uuid>` part of `metadata.user_id`; otherwise the `X-PGW-Session` header; otherwise a session for this request only. |
| `header` | The `X-PGW-Session` header, else a session for this request only. |
| `single` | One fixed key for everything. |

A request session is purged from the vault before the request goes upstream. Its answer is restored
from a copy of the mappings in memory, so a client without a key never sees another client's values.
If the vault is locked by another program, nothing is sent and the proxy retries the purge before the
next check, once a minute and on shutdown. If these attempts fail too, the session stays in the
vault until `pgw vault purge --older-than <days>`, which removes sessions with a key of that age too.
The next turn of a client without a key gets new placeholders. Before 0.2.0 all such requests shared one key per process.

The key must match `[A-Za-z0-9._-]{1,64}`; anything else is refused with HTTP 400
(`privacy_gateway_session`) before anything is scanned or forwarded. This holds for every request,
not only `/v1/messages`: a `GET`, `HEAD`, `OPTIONS`, `DELETE` or passthrough request with an
unusable key never reaches upstream, so a bad `X-PGW-Session` header cannot skip the path scan.
The audit line records the audit id of `-`, never the key that was sent. The server keeps
the 64 most recently used `GatewaySession` objects in memory; a conversation that falls out is
reloaded from the vault.

A session caches each pseudonymized text and drops that cache as soon as it learns a new value.
All texts of one request are pseudonymized again until no text adds a value, so a name that is
only recognized in a later field (`Frau Müller`) is also replaced where it stood alone earlier
(`Bitte Müller zurückrufen.`), within the same request.

The same holds inside one text. A value is only known to the session once it has been found, so
`/Users/anna/Notes` is found first and `-Users-anna-Work`, `~anna` or `anna_notes.md` later in the
same text would stay as they are. The pass therefore repeats while it learns new values (at most
four passes) before the leak check gives its verdict.

### Placeholder notice

A model that sees `<IBAN_001>` tends to answer with an invented IBAN instead of the placeholder.
The proxy therefore prepends one short text block to the **first user message** of every
transformed request:

```
<privacy-gateway>
Some values in this conversation are pseudonymized placeholders: an uppercase class name and a
three-digit number in angle brackets, written <CLASS_NNN>. They stand for real values that are
restored locally after your reply. Always reproduce placeholders verbatim, exactly as written,
including angle brackets and numbers. Never guess, invent or replace them with example values,
and never remove them.
</privacy-gateway>
```

A string `content` becomes a block list for this. The block is inserted at most once per request,
is visible to the model as ordinary conversation content, counts as one more field in the audit
line, and never goes into `system`. It sits in the messages because an OAuth client's system
prompt cannot be changed (see below). Disable it with `PGW_PROXY_PLACEHOLDER_NOTICE=0`.

### OAuth / Claude subscription

A client logged in with OAuth (a Claude Pro/Max subscription instead of an API key) works with the
default `PGW_PROXY_TRANSFORM_SYSTEM=1`, so the system prompt is pseudonymized like the messages.
Tested on 2026-11-27 with Claude Code 2.1.332 and a subscription login, in `claude -p` and in an
interactive session with tool calls, against an isolated proxy. Claude Code 2.1.355 was tested on
2026-12-29 in interactive sessions with a made-up API key against a local stand-in for the API.

Claude Code sends a billing line as the first system block
(`x-anthropic-billing-header: cc_version=...; cc_entrypoint=...;`). The proxy forwards exactly this
line unchanged; it holds only the client version and entry point. Before 0.2.0 the proxy replaced
it, and the upstream answered every subscription request with `429 rate_limit_error`. That is why
older versions of this README recommended `PGW_PROXY_TRANSFORM_SYSTEM=0`. Anything else in the first
system block is transformed as usual. The billing line is Claude Code behaviour, not documented
Anthropic behaviour, so a later client version may need another check.

In an interactive session Claude Code also sends a top-level `safeguards` list whose
`classifier_context` carries the working directory and other context for Anthropic's safety
classifier. The proxy pseudonymizes that context like tool input, so the classifier sees the same
view as the model.

At the start of an interactive session Claude Code sends a small probe request (`max_tokens: 1`,
no system prompt). In the test above it got 429 in each of three sessions while every following
request got 200; the session was not affected. Whether the same probe gets 429 without the proxy
was not checked.

`PGW_PROXY_TRANSFORM_SYSTEM=0` still forwards the `system` field byte for byte. The audit line then
carries `system_transformed: false`, and everything the system prompt carries (project instruction
files, memory paths, skill descriptions) leaves the machine unchanged. With the default
`PGW_PROXY_UNCHECKED_FIELDS=block` the untransformed system prompt is rescanned, and a path such as
`/home/<name>/…` (the working directory or the auto-memory path) is a `PERSON_USERNAME` finding that
blocks every request with 422.

**Upgrade note (OAuth login with `PGW_PROXY_TRANSFORM_SYSTEM=0` from 0.1.0):** remove the setting
from the environment of the proxy process and restart the proxy.

### Unchecked fields: blocking classes

Fields the proxy does not transform (`tools`, `thinking` and `redacted_thinking`, `metadata`, an
untransformed `system`, unknown fields and blocks) are never changed, because some are signed. With
the default `PGW_PROXY_UNCHECKED_FIELDS=block` the rescan of the outgoing body blocks the request
(422 `privacy_gateway_leak`, `verdict: blocked`, nothing sent) when it finds one of these classes
in such a field:

- Secrets and credentials, every class with policy `redact`: `API_KEY`, `ANTHROPIC_API_KEY`,
  `OPENAI_API_KEY`, `STRIPE_SECRET_KEY`, `API_SECRET`, `CLIENT_SECRET`, `PASSWORD`, `PIN`, `TAN`,
  `OTP`, `ACCESS_TOKEN`, `REFRESH_TOKEN`, `JWT`, `OAUTH_CODE`, `SESSION_ID`, `SESSION_COOKIE`,
  `AUTH_COOKIE`, `CSRF_TOKEN`, `PRIVATE_KEY`, `SSH_PRIVATE_KEY`, `TLS_PRIVATE_KEY`,
  `AWS_ACCESS_KEY`, `AWS_SECRET_KEY`, `AZURE_SECRET`, `GCP_CREDENTIAL`, `KUBERNETES_SECRET`,
  `GITHUB_TOKEN`, `GITLAB_TOKEN`, `PERSONAL_ACCESS_TOKEN`, `DATABASE_CONNECTION_STRING`,
  `SIGNED_URL`, `SAS_TOKEN`.
- HTTP headers and cookies, which often carry credentials: `CUSTOM_HEADER`, `HEADER_VALUE`,
  `COOKIE`, `COOKIE_VALUE`.
- People: `PERSON_FIRST_NAME`, `PERSON_LAST_NAME`, `PERSON_FULL_NAME`, `PERSON_ALIAS`,
  `PERSON_USERNAME`, `CARDHOLDER`.
- Contact: `EMAIL`, `PHONE`, `MOBILE_PHONE`, `PHONE_INTERNATIONAL`, `FAX`.
- Payment: `IBAN`, `CREDIT_CARD`, `DEBIT_CARD`, `CVV`, `BANK_ACCOUNT`.
- Identity: `TAX_ID`, `SOCIAL_SECURITY_ID`, `PASSPORT_ID`, `NATIONAL_ID`, `DATE_OF_BIRTH`.

The rescan covers the keys of these objects too, except the field names of the Messages API and
of JSON Schema. In the request log a key outside that list appears as `<key>` in a path, and a
finding in the key itself has the path of its value plus `#key`. A `data` field is skipped only
as the base64 source of an `image` or `document` block in a message or `tool_result`, with an
allowed media type and well-formed base64; anywhere else it is scanned like any string.

The list is `UNCHECKED_BLOCKING_CLASSES` in `privacy_gateway_proxy/audit_trail.py`. Every other
class (for example `FQDN`, `URL`, `SOCIAL_MEDIA_HANDLE`, `ORGANIZATION_NAME`, `PERSON_INITIALS`,
addresses, IDs) is only reported in `observed` and `outgoing.rescan.findings`, never with a value,
and the request goes out with `verdict: ok_with_unchecked_findings`. Values under the public
example domains never count (`detect/public.py`), and neither do placeholders this session issued.

Two exact client values never block, and only in exactly this form:

- `metadata.user_id` as Claude Code sends it, either
  `{"device_id":"<64 lowercase hex>","account_uuid":"<uuid or empty>","session_id":"<uuid>"}`
  (these three keys in this order, no spaces) or `user_<64 hex>_account_<uuid or empty>_session_<uuid>`
  (lowercase UUIDs). The JSON form may end with a fourth key, `"cc_entrypoint":"<name>"`, if the name
  is in the proxy's fixed list of Claude Code entry points, for example `cli`. Any other key, character or text makes it an ordinary field. Other
  `metadata` fields are always checked.
- The billing line in the first system block when the system prompt is untransformed: a block
  `{"type": "text", "text": …}` without further keys whose text is exactly
  `x-anthropic-billing-header: cc_version=<version>; cc_entrypoint=<word>;`, with a version of
  digits, letters and dots and an entrypoint of lowercase letters, digits, `_` and `-`. Any
  further key, header or text in that block makes the whole block an ordinary field, and its
  `CUSTOM_HEADER` finding blocks.

`PGW_PROXY_UNCHECKED_FIELDS=allow` turns the block off. That is unsafe: everything the rules
find in these fields goes upstream in clear text, as in earlier versions.

### Access control

The proxy answers only requests whose `Host` header is loopback (`127.0.0.1`, `localhost`, `[::1]`,
with or without a port) as long as it is bound to a loopback address; anything else gets HTTP 403.
Binding to a non-loopback address turns the host check off and logs a warning at startup.

```bash
$ curl -s -H 'Host: evil.example' -X POST http://127.0.0.1:8787/v1/messages -d '{}'
{"type":"error","error":{"type":"privacy_gateway_forbidden","message":"host header is not loopback"}}
```

The proxy auth token is off by default on loopback. Without it, anything that can reach the port
and knows or guesses a session key can have that session's tokens restored. On a single-user
machine bound to loopback that is acceptable; on a shared machine, set `PGW_PROXY_AUTH_TOKEN_FILE`.
On any other address (`0.0.0.0`, `[::]`, a LAN or VPN address) the proxy refuses to start without
a token. The check covers every route except `GET /health`, which answers `{"status":"ok"}` and
nothing else. Claude Code also sends `HEAD /api/hello` without the `x-pgw-auth` header, so with a
token set that request gets 401 and nothing goes upstream. In a test on 2026-11-28 the session
went on normally after it. Each such 401 also writes a request log line (`refused`, see
[Request log (v2)](#request-log-v2)), at most one per minute. `PGW_PROXY_ALLOW_UNAUTHENTICATED=1` overrides the refusal; that setup is unsafe and
the startup log says so.

Besides loopback the proxy binds only to explicit private addresses (RFC 1918, `100.64.0.0/10`,
`fc00::/7`). A wildcard (`0.0.0.0`, `[::]`), a public or link-local address or a host name is
refused unless `PGW_PROXY_ALLOW_PUBLIC_BIND=1` is set, and then still needs a token. The proxy
speaks plain HTTP and has no TLS, so on such an address the token and every request and answer
travel unencrypted unless the network itself encrypts them.

The proxy holds no credentials of its own: `x-api-key` and `Authorization` are forwarded untouched.

Request headers: `Cookie`, `Forwarded`, `X-Forwarded-*`, `X-Real-IP` and `Via` are never
forwarded. The values of all other forwarded headers are scanned with the blocking classes
above; a finding blocks the request with 422 and the request log names the header by position
(`headers[3]`), never by name. Not scanned are `x-api-key`, `Authorization` and the id headers
`x-claude-code-session-id` and `x-client-request-id` when they hold a plain UUID.
`PGW_PROXY_UNCHECKED_FIELDS=allow` forwards headers unscanned.

### Sharing one proxy across machines

One proxy can serve several machines on a private network such as Tailscale or WireGuard. Run it
on one host, bind it to that host's address on the private network and point the
`ANTHROPIC_BASE_URL` of every client at it. The example unit
[`docs/systemd/privacy-gateway-proxy.service.example`](https://github.com/j911si/local-privacy-gateway/blob/main/docs/systemd/privacy-gateway-proxy.service.example)
ships with a loopback bind. Its commented Tailscale variant reads the Tailscale IPv4 address when
the service starts (`tailscale ip -4`), refuses to start when there is none and listens on that
address only. Prompt B in [`docs/AGENT-INSTALL.md`](https://github.com/j911si/local-privacy-gateway/blob/main/docs/AGENT-INSTALL.md) switches the unit to
that variant for you, and Prompt C connects a client. The proxy needs an auth token on that
address.

```bash
# on the proxy host
umask 077; openssl rand -hex 32 > ~/.config/privacy-gateway/proxy-auth-token
export PGW_PROXY_AUTH_TOKEN_FILE=~/.config/privacy-gateway/proxy-auth-token
uv run pgw-proxy serve --listen "$(tailscale ip -4 | head -n1):8787"

# on every client (the same token, sent as the x-pgw-auth header)
export ANTHROPIC_BASE_URL=http://<proxy-host>:8787
export ANTHROPIC_CUSTOM_HEADERS="x-pgw-auth: <token>"
claude --model "sonnet[1m]"
curl http://<proxy-host>:8787/health        # {"status":"ok"} when the proxy is reachable
```

Limits of this setup:

- The host check is off for a non-loopback bind; the auth token is the access control. Limit
  reachability further with the network's access rules (Tailscale ACLs, a firewall) to your own
  devices. A bind to `0.0.0.0` or a public address is refused unless you set
  `PGW_PROXY_ALLOW_PUBLIC_BIND=1`; on a host with a public interface, do not.
- Between client and proxy the prompts travel as plain HTTP with real values. The private network
  encrypts that hop, nothing else does.
- A client without a connection to the private network gets a connection error. There is no
  fallback to `api.anthropic.com`; going direct again is a decision you make by removing
  `ANTHROPIC_BASE_URL`.
- Vault, key file and audit log live on the proxy host and hold the mappings and the request
  history of every client. Protect and back up that host accordingly.
- All clients share one configuration and one set of dictionaries.

### Status codes the proxy produces itself

| Code | `error.type` | When |
|---|---|---|
| 400 | `privacy_gateway_session` | The session key does not match `[A-Za-z0-9._-]{1,64}`. |
| 400 | `invalid_request_error` | The body of a `POST /v1/messages` is not a JSON object of the expected form, the query string has a parameter outside the allowed list or carries a value found by the rules or known from the conversation, or the rules found something in a path segment. Nothing is sent upstream. |
| 400 | `privacy_gateway_rejected` | The path is not in normal form: dot segments, `//` or percent-encoded characters. Nothing is sent upstream. |
| 401 | `privacy_gateway_unauthorized` | `PGW_PROXY_AUTH_TOKEN` is set and `x-pgw-auth` is missing or wrong. Nothing is sent upstream, the body is not read. |
| 403 | `privacy_gateway_forbidden` | `Host` header is not loopback while bound to loopback. Nothing is sent upstream, the body is not read. |
| 408 | `privacy_gateway_request_timeout` | The request body stopped arriving for `PGW_PROXY_ADMISSION_WAIT` seconds. Nothing is sent upstream. |
| 413 | `privacy_gateway_too_large` | Request body larger than `PGW_PROXY_MAX_BODY_BYTES` (32 MiB). Nothing is sent upstream. |
| 422 | `privacy_gateway_rejected` | `POST` to `/v1/messages…` that cannot be transformed: `Content-Encoding` set, or a sub-path such as `/v1/messages/batches`. Also any `POST`/`PUT`/`PATCH`/`DELETE` to another path not listed in `PGW_PROXY_PASSTHROUGH_PATHS`, and a `GET`/`HEAD`/`OPTIONS` with a body. Nothing is sent upstream. |
| 422 | `privacy_gateway_tool_restore_denied` | `PGW_PROXY_TOOL_RESTORE_ON_DENY=block` and a tool call in a non-streaming answer holds a placeholder that no rule releases. The client gets none of the answer. In a stream the same type arrives as an `error` event. The message lists class names and a count. |
| 422 | `privacy_gateway_leak` | The leak check, or the rescan of the body about to be sent, found residue in a transformed field, or (with the default `PGW_PROXY_UNCHECKED_FIELDS=block`) a finding of a blocking class in an unchecked field. Nothing is sent upstream. The message lists class names and a count, never values. |
| 502 | `privacy_gateway_upstream` | The upstream connection failed. |
| 499 | `privacy_gateway_disconnected` | The client closed the connection before the upstream call. Nothing is sent upstream. |
| 503 | `privacy_gateway_timeout` | The rescan of the body exceeded `PGW_PROXY_RESCAN_BUDGET`. Nothing is sent upstream. |
| 503 | `privacy_gateway_busy` | No free slot within `PGW_PROXY_ADMISSION_WAIT`; the answer carries `Retry-After: 10`. Also, without that header, for a new request while the proxy shuts down. Nothing is sent upstream. |

Upstream status codes and error bodies are passed through unchanged.

```bash
$ curl -s -X POST http://127.0.0.1:8787/v1/messages -H 'content-type: application/json' -d 'not json'
{"type":"error","error":{"type":"invalid_request_error","message":"request body must be a JSON object"}}
```

### Availability limits

The proxy checks the body size against `Content-Length` and again while it reads, so a chunked
body without `Content-Length` is cut off at the same limit. The default of 32 MiB is the limit the
proxy had before it became a setting. It leaves room for Claude Code requests that carry about
830 KB of tool definitions alone plus a long history and images.

A request holds one of `PGW_PROXY_MAX_CONCURRENT` slots from reading its body until the upstream
call starts, so streamed answers do not hold one. `GET /health` never waits for a slot. A body
that stops arriving for `PGW_PROXY_ADMISSION_WAIT` seconds gets 408 and frees its slot. Every
408, 413, 499 and 503 in the table above, except the 503 during shutdown, writes a `proxy_request`
line with `verdict: error`, and all but the rescan timeout (`privacy_gateway_timeout`) also a warning without values in the service
log (`refused 413 on /v1/messages before the upstream call`).

Detection runs in one worker thread, one request at a time. While one large request is checked,
`/health` and streamed answers go on, but every other request that needs a check waits for it. The
slots limit how many bodies are read at the same time and how long a request waits for one; the
number of waiting requests is not limited. The slots do not make detection parallel. The connect
timeout to the upstream is 10 s and starts after detection.

The answers in between are slower, because the thread and the event loop share one interpreter and
a single pattern search over a long text cannot be interrupted. Longest wait in three runs on the
development machine, with one synthetic text of 800 KB per request and `PGW_PROXY_RESCAN_BUDGET`
raised to 900 (with the default of 10 s a large body can end in 503 instead):

| While 800 KB are checked (8 s) | Longest `/health` | Longest gap in the stream |
|---|---|---|
| no answer streams | 0.12 s | |
| one answer streams, 50 pieces per second | 0.14 s | 0.52 s |

Before 0.2.4 `/health` and the stream stood still for the whole check. Larger texts cause longer
waits.

The audit lines of the event loop are written by a second thread with room for 64 jobs. A request
that finds no room waits with its lines until there is some; no line is dropped for lack of room. If
the disk reports an error, each line is tried once, the answer is held back and the service log, if
it can be written, gets the number of failed writes; one write can hold several lines. A write that
ends in the middle of a line leaves an unreadable piece in the log; if the log is a regular file,
the next line starts on a new one. On Windows this can fail if `pgw` and the proxy write to the same
log at the same moment. On Linux and macOS, a write counts as failed if the filesystem reports that
the open regular log file has no remaining links after the write.

If the disk hangs instead, answers and refusals wait for their lines without a time limit. Neither
the number of waiting requests nor their memory is limited, so on a disk that hangs for good the
proxy can use up the memory of the machine. `/health` does not check the disk: it goes on answering
with status 200 as long as the service log can be written. If the service log is on the hanging
disk, the whole proxy can stop. Watch the disk separately, cap the memory of the service and restart
it in such a case.

Restored values wait for their audit line, unless you have switched that log off. The request does
not wait: it goes to the provider, with its placeholders, before its line in the request log is
written. After a crash at that moment it was sent and has no line.

After SIGTERM the proxy takes no new connections. Running requests get 30 s, then they are
cancelled; they still wait for their audit lines. For up to 10 s more the proxy closes the vault and
waits for what is left, then the service log names the number of open requests and of audit writes in
the queue. A write of the thread that checks shows there only as an open request. The process ends when these writes are done. On a disk that hangs for good it does not end by
itself, and what your service manager then kills can lack audit lines. The same holds for a crash or a
power failure: a line counts as written when the operating system has accepted it. Give the service
manager more than 40 s; systemd waits 90 s by default, and `install-launchd` sets 60 s. A launchd job
from an earlier version has to be installed again for this.

With systemd, `MemoryMax=` in the unit caps the memory of the service; see the commented line in
`docs/systemd/privacy-gateway-proxy.service.example`.

### Debug mode

`PGW_PROXY_DEBUG_DIR` points at a directory into which the proxy writes every transformed request
body as `<timestamp>-<audit_id>.json` with mode `0600`, in a directory created with mode `0700`.
`<audit_id>` is the random `session` id of the request log, never the session key.
That is exactly the pseudonymized JSON that goes upstream, so it answers "what really left the
machine".

A request that fails the leak check is written as
`<timestamp>-<audit_id>-FAILED-original.json` and contains the **original, untransformed body**,
because that is the only way to see which value tripped the check. Such a request is never sent
upstream. That second dump is clear text and therefore needs its own switch:

```bash
export PGW_PROXY_DEBUG_DIR=~/pgw-debug
export PGW_PROXY_DEBUG_ORIGINALS=1    # only while you are actually debugging
```

Both kinds contain full prompts and grow quickly. Use them for a single debugging run, delete the
dumps, and unset the variables afterwards. `install-launchd` copies both into the plist, so a
forgotten variable keeps writing dumps from the background service.

### Audit log

One JSON object per line, mode `0600`, never any content. The proxy adds `proxy_request` to the
core's `pseudonymize`, `session_pseudonymize`, `restore`, `vault_purge` and `error` events. A real
sequence for one non-streaming request:

```json
{"ts": "2026-09-23T07:14:58.905939+00:00", "event": "session_pseudonymize", "audit_id": "3f9a61c0d27e", "new_tokens": 0, "reused_tokens": 0, "leakage": "ok", "duration_ms": 47}
{"ts": "2026-09-23T07:14:58.908523+00:00", "event": "session_pseudonymize", "audit_id": "3f9a61c0d27e", "new_tokens": 2, "reused_tokens": 0, "leakage": "ok", "duration_ms": 2}
{"ts": "2026-09-23T07:14:58.929209+00:00", "event": "proxy_request", "path": "/v1/messages", "fields": 2, "tokens": 2, "leakage": "ok", "streaming": false, "duration_ms": 75, "system_transformed": true}
{"ts": "2026-09-23T07:14:58.929707+00:00", "event": "restore", "audit_id": "3f9a61c0d27e", "restored_count": 1, "unknown_token_count": 0, "mode": "lenient"}
```

`fields` is the number of transformed strings, `tokens` the number of mappings the session holds,
`leakage` is `ok`, `failed`, `rejected` or `upstream_error`. `audit_id` is a random id per vault
session, kept only in the process's memory, so it groups the events of one session but cannot be
used with `pgw restore`; after a restart the same session gets a new id. Follow it live with
`tail -f ~/.local/share/privacy-gateway/audit.jsonl`.

### Request log (v2)

In addition, the proxy writes one `proxy_request` line with `"v": 2` per `/v1/messages` request
into `PGW_AUDIT_LOG_DIR` (default `~/.local/state/privacy-gateway/audit/`, mode `0700`). Files are
named `audit-YYYY-MM-DD.jsonl` (UTC day, mode `0600`, append only). Once per process and day the
proxy deletes files of that name pattern dated 180 or more days back; other files stay.

Each line lists every field of the request:

- `status: checked` fields were pseudonymized. Each finding has class, offsets in the original
  field text, token, policy, confidence and stage. No value and no hash of a value is stored:
  a hash of a short value (CVV, date of birth, phone number, name) can be reversed by trying
  every candidate. Older versions wrote a per-value `hmac` with a salt file `audit.salt` next to
  the directory; the proxy no longer creates or reads that file, so after an update it is unused
  and can be deleted by hand. Lines with `hmac` from older versions stay valid `"v": 2` lines.
- `status: unchecked` fields are never changed (`reason`: `thinking`, `tools`, `metadata`,
  `image`, `signature`, `system`, `other`). `observed` lists classes and counts from the rescan.
  With `PGW_PROXY_UNCHECKED_FIELDS=block` (default) a finding of a blocking class in any of
  them blocks the request; with `allow` they are forwarded as they are. With `PGW_PROXY_TRANSFORM_SYSTEM=0` the system prompt (`system`, or each `system[i]`
  block) is such a field with `reason: system`.
- `outgoing` holds `sha256` and `bytes` of the body sent upstream (never the body itself),
  `leakage`, `upstream_status` (the HTTP status the upstream answered with, `null` when nothing
  was sent or the connection failed; the verdict does not depend on it) and a `rescan`: the full
  detection runs again over every string of that body. A hit
  in a checked field sets `verdict: blocked` and nothing is sent. So does a hit of a blocking class in
  an unchecked field under the default `PGW_PROXY_UNCHECKED_FIELDS=block`; other hits there, and
  all of them under `allow`, are only reported. Values under `example.com`, `example.org`, `example.net`, `json-schema.org` and
  `w3.org` (the `$schema` URLs of tool definitions, documentation addresses) are public by
  definition and are not reported (`detect/public.py`). With `verdict: blocked` the hash describes
  the body that was held back; after a failed leak check `sha256` is `null`. A rescan that exceeds `PGW_PROXY_RESCAN_BUDGET` stops
  with `status: skipped`, `reason: timeout` and `verdict: error`; nothing is sent. The budget is
  checked between strings, so one very long string can run past it before the request stops.
- The base64 `data` of images and documents is not rescanned. Detection is linear on it (about
  1.5 s per MB of base64 on the development machine), but the scan cache is dropped whenever a
  session learns a new value, so every image in the history would be scanned again on such
  requests.
- A checked field that failed the leak check carries `leaks`: a list of `kind`, `cls`, `start` and
  `end`, with offsets into the already replaced text of that field and never a value. `kind` is
  `original_value` (a value the session stored is still in the text), `residual_finding` (the
  detection finds something that is not a token) or `unknown_token` (a token this session never
  issued).
- `verdict` is `ok`, `ok_with_unchecked_findings`, `blocked` or `error` (upstream connection
  failed, rescan timeout, or a request was rejected, including 401 and 403). `ok_with_unchecked_findings` means nothing
  was blocked, but the rescan found something in at least one unchecked field that was forwarded
  (a non-blocking class, a known client value, or anything with
  `PGW_PROXY_UNCHECKED_FIELDS=allow`); look at the `observed` lists of the `unchecked` fields. A request with a body that is not a JSON object, a
  wrong basic form (`messages`, a message, `content`, a block, `system`) or a query string outside
  the allowed parameters gets HTTP 400 (`invalid_request_error`) and `verdict: blocked`.
- The keys of the objects inside `tool_use.input` are checked like values. A key field has the
  path of its object plus `{n}#key`; objects are addressed by position, so a key never appears in
  a path. If two keys of one object become equal after replacement, the later one gets a suffix
  (`#2`, `#3`). The restore removes it again when the key has a reversible token. A redacted key
  keeps the suffix, and a key that already ends in `#2` in your own data can lose it. `coverage` counts values and keys separately as
  `checked_fields` and `checked_keys`, next to `unchecked_fields`.
- A 401 or 403 adds `refused`: `status`, `reason` (`auth_missing`: no `x-pgw-auth` header or an
  empty one; `auth_invalid`: a wrong token; `host_refused`: the `Host` header is not loopback),
  `method` and `suppressed`. The line has `verdict: error`, a `path` shortened like every other
  path and no query. It never holds the token, a header value, the host, the body or the client
  address. Per reason and path group (`/v1/messages`, `/v1/messages/count_tokens`, everything
  else) at most one line is written per 60 seconds; the refusals in between are only counted and
  appear as `suppressed` in the next line of that group. The count after the last line of a flood
  shows only with the next refusal and is lost on restart. The same limit applies to the
  `refused 401 on …` warning in the service log and to the old `audit.jsonl` event. No other line
  has `refused`.
- Query strings are forwarded only with the parameters `beta`, `limit`, `before_id` and `after_id`
  and values of letters, digits and `_.:-` (up to 128 characters); anything else is refused with
  HTTP 400. The values are scanned before the body is processed, and for `POST /v1/messages` and
  `POST /v1/messages/count_tokens` again afterwards, with everything the conversation has taught the
  session. Only the exact query `beta=true`, which Claude Code sends every time, skips the second
  scan. The access log of uvicorn never shows the query.
- A request that is cancelled or fails before it has a line gets one with `verdict: error`, without
  fields. It may already have been sent when it was cancelled. Requests that are passed through
  unchanged have no line, as before. While the proxy shuts down it accepts no new connections. A
  request on a connection that is still open can get 503, with only a warning in the service log, or
  find the connection closed.

`session` is a random audit id of 12 hex characters (`secrets.token_hex(6)`). The proxy draws
it the first time it sees a session key and keeps the pair in memory only (the 4096 most recent
keys), so the lines of one conversation share it until the process restarts. It is never derived
from the key: the key restores a session's tokens through the proxy, so it counts as a credential
and appears in no log, neither plain nor shortened nor hashed. The old `audit.jsonl` no longer
has a `session_key` field. Values, parts of values and error texts never appear.

**`verdict: ok` only means the rules found nothing.** It is no proof that a request is free of
personal data: forms the patterns, dictionaries and context rules do not know pass unnoticed, and
unchecked fields go upstream as they are.

#### Checking what was sent

The daily files are plain JSON Lines, so `jq` answers most questions:

```bash
LOG=~/.local/state/privacy-gateway/audit/audit-$(date -u +%F).jsonl

# requests per verdict
jq -r .verdict "$LOG" | sort | uniq -c

# blocked requests: where the leak check or the rescan found something
jq -c 'select(.verdict=="blocked") | {ts, leakage: .outgoing.leakage, leaks: [.fields[] | select(.leaks) | {path, leaks}], rescan: [.outgoing.rescan.findings[] | {path, cls}]}' "$LOG"

# classes seen in fields that were forwarded unchanged
jq -r '.fields[] | select(.status=="unchecked") | .observed[]? | .cls' "$LOG" | sort | uniq -c | sort -rn

# requests whose final rescan found something, with the field paths
jq -c 'select(.outgoing.rescan.status=="findings") | {ts, paths: [.outgoing.rescan.findings[].path]}' "$LOG"
```

`rescan.status: clean` means the rules found nothing in any string of the body, checked or not.
A Claude Code request always carries unchecked fields (`tools`, `metadata`, and the system prompt
with an OAuth login). For those the log shows what the rules saw, not that it is harmless.

---

## Configuration

Load order: each layer overrides the previous one **field by field** and does not replace whole
sections:

1. Bundled `privacy_gateway/data/default_config.yaml`
2. `~/.config/privacy-gateway/config.yaml` (skipped when `PGW_SKIP_USER_CONFIG=1`)
3. `--config PATH`, then `PGW_CONFIG`
4. `PGW_VAULT_DB`, `PGW_VAULT_KEY_FILE`, `PGW_AUDIT_LOG`, `PGW_RESTORE_MODE`

So a class block that only sets `policy:` keeps the built-in category, patterns and context words.
Dictionary lists are appended, not replaced. Unknown keys are an error, never a silent no-op.

### A complete annotated example

`~/.config/privacy-gateway/config.yaml`:

```yaml
classes:
  # A new class. `category` is required for a class that does not exist yet.
  PROJECT_CODE:
    category: PROJECT           # one of PERSON ROLE ORGANIZATION CONTACT LOCATION BIRTH
                                # IDENTIFIER FINANCIAL HEALTH NETWORK DOMAIN URL APPLICATION
                                # KUBERNETES DATABASE TENANT PROJECT EDGE REPOSITORY TICKET
                                # SECRET HTTP
    policy: tokenize            # tokenize | redact | ignore
    patterns: ['\bPRJ-\d{5}\b'] # Python regex; a capturing group marks the part to replace
    context_words: [project, projekt]
    context_required: false     # true: only a match near one of the context words counts
    # priority: 90              # optional, higher wins overlap resolution
    # token_label: PROJECT      # optional, label used in the token instead of the class name

  # Override one field of a built-in class; everything else stays.
  EMAIL:
    policy: redact              # e-mail addresses are now irreversible <EMAIL_REDACTED>

  # Switch a built-in class off entirely.
  CARD_EXPIRY:
    enabled: false

dictionaries:
  # Inline terms, matched case-insensitively, multi-word aware.
  CUSTOMER_NAME: [Contoso GmbH, Fabrikam AG]
  INTERNAL_DOMAIN: [corp.example.internal]
  # Or one term per line from a text file; blank lines and `#` comments are ignored.
  # A relative path is resolved against the directory of this config file.
  files:
    CUSTOMER_NAME: ./customers.txt
    INTERNAL_DOMAIN: ./domains.txt
    HOSTNAME: ./hostnames.txt

vault:
  db_path: ~/.local/share/privacy-gateway/vault.db
  key_file: ~/.config/privacy-gateway/vault.key

audit:
  path: ~/.local/share/privacy-gateway/audit.jsonl   # `null` disables the audit log

restore:
  mode: strict                  # strict | lenient

person:
  record_gender_from_salutation: true   # false: never put a gender into a PERSON token

languages: [de, en]             # reserved: read, but has no effect on detection in 0.2.5

min_confidence: 0.5             # 0..1; findings below this are dropped
```

`customers.txt`:

```
# one term per line
Contoso GmbH
Fabrikam AG
```

Result:

```bash
$ printf 'Projekt PRJ-40711 für Contoso GmbH läuft auf corp.example.internal.\n' | pgw pseudonymize -
session: 54f2e120faca4668befd06265476bd72
Projekt <PROJECT_CODE_001> für <CUSTOMER_NAME_001> läuft auf <INTERNAL_DOMAIN_001>.
```

Dictionaries are the practical answer to the biggest gap in rule-based detection: customer names,
project names, internal domains and hostnames have no recognizable format, so nothing finds them
unless you list them. Keep those lists in files, keep the files next to the config, and keep both
out of any repository.

Use `pgw classes --config your.yaml` to see the effective class list, and `pgw validate` on a
representative document to check whether a new rule fires.

### Validation errors

Configuration problems raise `ConfigError` and exit with code 1, with a message that names the
offending key:

```bash
$ pgw classes --config bad.yaml
error: unknown keys for class 'FOO': ['categorie']

$ pgw classes --config bad2.yaml
error: 'min_confidence' must be between 0 and 1
```

Other cases: `unknown configuration keys in <path>`, `unknown category '…' for class '…'`,
`unknown policy '…'`, `'patterns' of class '…' must be a list`, `dictionaries for unknown classes:
[…]`, `restore mode must be one of ('strict', 'lenient')`, `config file not found`, `invalid YAML
in config file`. A typo is always an error and never a silently ignored setting. That is on
purpose, because a silently ignored class definition would mean silently disabled protection.

---

## Security model and known limits

### What this protects against

Sending clear-text personal data, credentials and internal identifiers to an external LLM provider.
The provider sees `<PERSON_FEMALE_001>` and `<IBAN_001>`; the mapping stays on your machine in a
vault with encrypted values; secrets classified as `SECRET` are redacted irreversibly and are not
stored at all.

Supporting properties:

- **Fail closed.** Any exception in any stage aborts `pseudonymize()` without producing output. The
  pseudonymized text is re-scanned and searched for every stored value; any hit raises
  `LeakageError`. What then stays in the vault is described under [Fail closed](#fail-closed).
- **Never logged.** Findings, detection reports, audit events and exception messages carry class
  names, spans and counts, never values. The audit log records classes, offsets, lengths and
  counts, not content. Audit records use random ids for correlation, never the session key or the
  vault session id.
- **No network in the core.** `privacy_gateway` imports no networking module; a test enforces this
  statically. All network code lives in `privacy_gateway_proxy`, which the core never imports.
- **Per-session tokens.** Two separate documents produce no cross-linkable tokens.
- **Gender** comes only from an explicit salutation or from configuration, never from a first name.

### What this does not protect against

- **A local attacker with access to both the key file and the database.** The values in the vault
  are encrypted at rest against someone who copies `vault.db` alone; what else that file shows is
  under [Vault](#vault). Someone who can read your home directory as your user reads both files and
  decrypts everything. There is no passphrase, no key rotation, no multi-user separation.
- **Prompt injection, in part.** A model instructed by text inside a file it read can put
  `<IBAN_001>` into a tool call. By default the proxy does not restore it there, so the tool gets
  the placeholder. A rule you add re-opens that path for its tool, argument and classes, and a
  released value can travel on: through a file the model later executes or uploads, or through
  text the model reads back. Text answers are restored, so whatever you copy from them by hand
  carries the real value. Placeholders are numbered in order and easy to guess.
- **Anything at the proxy port.** Without `PGW_PROXY_AUTH_TOKEN`, any local process that reaches
  `127.0.0.1:8787` and knows a session key can use the proxy as a restore oracle. A non-loopback
  bind without a token is refused unless `PGW_PROXY_ALLOW_UNAUTHENTICATED=1` is set; with it,
  every device that reaches the port is such a process.
- **Whatever the rules do not describe.** See below.

### Known limits

- **Rule-based only.** Regexes, validators, dictionaries and context rules. There is no NER model,
  so anything the rules do not describe is not found. Classes without a recognizable format
  (person aliases, customer names, department names) need a dictionary entry or a context marker.
- **Names need shape.** `Anna Müller` is detected, `anna müller` is not (lowercase), and a bare
  `Müller` without a salutation or a known full name is not. A single first name or a single city
  name on its own falls below `min_confidence` and is dropped, because treating every occurrence of
  a common first name as a person produces unusable false positives.
- **Name parts across turns.** A session recognizes only the surface forms it has stored. If turn 1
  contains `Frau Anna Müller` and turn 2 contains only `Müller`, turn 2 may go out in the clear or
  receive a second token. Within one document `correlate()` joins them; across turns it does not.
  (An automatic derivation of name parts was implemented twice and removed both times: it made the
  leak check reject legitimate requests such as `Termin Hollerbach-Petersen`.)
- **Names behind a label.** `Kontoinhaber`, `Customer:`, `Patient:` and similar labels turn the two
  or three capitalized words behind them into a person name. The generic label `Name:` (also
  `Display Name:`, `Model Name:`) does so only when one of the words is in the first-name list, so
  `name: Run Unit Tests` stays and a person with a first name outside the list stays too. A single
  word behind a label is not taken (`Kontoinhaber Müller`), and capitalized words behind a person
  label in technical text (`Customer: Order History`) are replaced like a person.
- **Labelled numbers.** `PIN`, `TAN` and `OTP` are redacted when the digits follow the word directly
  or after up to 40 characters and a `:` or `=` on the same line, so `PIN-Länge: 123456` is redacted
  too. An 11-digit number directly behind `Steuer-ID`, `Steuernummer`, `IdNr`, `TIN` or `Tax ID` is
  replaced without a valid check digit; without such a label the check digit decides. German tax
  numbers (`Steuernummer`) are the class `TAX_NUMBER`: the state formats with slashes on their own;
  the 13-digit format, the formats with spaces (Hessen, Bremen), Baden-Württemberg's `FFBBB/UUUUP`
  and Bavarian numbers without the office number only behind `Steuernummer` or `StNr.`.
- **German court file numbers.** `CASE_NUMBER` matches number/year file numbers with a register
  code from a fixed list (`IX ZR 123/24`, `1 BvR 2345/23`, `102 Js 12345/25`, `62 VI 1234/24`;
  the codes of the local and regional courts and prosecutors follow the official Aktenordnung,
  codes that read like ordinary words such as `EU` are left out), any register code behind a
  Roman senate number (`II R 12/22`), a single-letter code (`12 O 3456/25`, `4 K 1234/24`) only
  within 40 characters after a court word, `Kammer`, `Senat` or `Az.`, and any value behind `Az.`,
  `Aktenzeichen`, `Geschäftszeichen`, `Unser Zeichen` or `Ihr Zeichen`. A single-letter file number
  with no such word before it is not found, and a rare register code missing from the list is
  found only with a label. A citation of a published decision is replaced too.
  `FEDERAL_CASE_NUMBER` keeps file numbers readable when `BFH`, `BGH`, `BVerfG`, `BVerwG`, `BAG`,
  `BSG` or `BPatG` stands up to 60 characters before them. It ships disabled, because a firm's own
  pending case before one of these courts would then stay readable as well; enable it with
  `FEDERAL_CASE_NUMBER: {enabled: true}` under `classes` in your configuration.
- **Land register sheets and parcels.** `Blatt 4711` (only with `Grundbuch`, `Band` or
  `Gemarkung` nearby), `Grundbuchblatt 4711` and `Flurstück 123/4` are replaced together with their
  label, so a short number such as `Flurstück 12` does not spread to `Seite 12` or a date.
- **Images, PDFs and base64.** `image` blocks and `document` blocks with a base64 or PDF source
  pass through unchanged, and the `data` of a well-formed base64 source with an allowed media type
  is never scanned. Screenshots and scanned invoices are not protected.
- **`thinking` blocks keep their tokens.** They are signed by Anthropic, so the proxy cannot rewrite
  them. Extended-thinking text you see may contain `<IBAN_001>` instead of the value.
- **Redaction is irreversible.** A round trip is byte-identical only for documents that contain no
  `redact` class; everything else comes back with `<CLASS_REDACTED>`.
- **Line breaks inside a replaced value.** `pgw` keeps LF, CRLF and CR, also mixed in one file. Two
  kinds of files come back with LF instead, and `pgw pseudonymize` prints a warning: a mixed file with
  a line break inside a replaced value (a name split over two lines, for example), and a CRLF or CR
  file in which every line break is inside a replaced value. The vault stores such a value with LF,
  so that the same value gets the same token whatever its line ending is. A value the library or the
  proxy stored with other line breaks takes over those of the file when `pgw restore` writes a CRLF
  or CR file.
- **Files the shell opens.** `> file` empties the file before `pgw` starts. `1<>file` lets `pgw`
  write over the content, for example the text of `--help`. `>> file 2>&1` puts the session id into
  the same file as the output, and `--out pipe 2>pipe` sends both to the reader of that pipe: `pgw`
  compares files, not pipes. The id restores nothing without your vault and its key. `2<>file` on a
  file that is neither input nor output is written over by messages of `pseudonymize` and `restore`.
- **Dropped messages.** If standard error is a file, the message about a wrong call can be missing, for
  example with `pgw pseudonymize in.txt --report log 2>>log`, where `log` could be an input. The same
  goes for errors when `pgw` may not look at the input and cannot compare the two. The exit code
  remains.
- **Replacing files.** `--out` and `--session-file` are replaced in place, so that permissions and
  links stay. `pgw` secures the space of each file before it replaces it, but if the process is
  killed, the computer stops or a write fails during the replacement, an old file can end with a
  part of the new content, or hold a mixture of both. The same can happen if another program writes
  to the file at that moment. On copy-on-write or compressing file systems, and for files with
  holes, the disk can still fill up during the replacement.
- **Output that stays after an error.** Some systems report a failed write only when the file is
  closed. `pgw` then ends with exit code 1, but the file stays, possibly complete. After
  `pgw restore` it holds the original values, so delete it if you do not need it.
- **Session id written last.** `pgw` first replaces `--out`, then writes the session id to standard
  error and at last to `--session-file`. If that last step fails, `--out` is already replaced, and
  the session file can hold nothing, a part of the id or all of it; use the id from standard error.
  This happens with a full disk, with a device or pipe that takes no data, and on Linux with a named
  pipe of another user in a shared folder such as `/tmp`, which the system can refuse to open
  although it looks writable. After an error an empty session file can stay, for example behind a
  dangling link.
- **Audit log.** The check against input and outputs does not cover `2>>` on the audit log, which puts
  the session id there, nor a path through a folder that does not exist yet (`later/../in.txt`).
- **`pgw` inside a Python program.** If the program replaces the standard streams, the checks of
  redirected files do not always apply.
- **Damaged vault data.** Not every damage is detected: unexpected but valid JSON is accepted, damaged
  session data can appear in `vault list` or an error message, and a damaged revision number ends in a
  traceback. A traceback is not held back: with `2<>file` it writes over that file.
- **Python 3.12.0 on Windows** can refuse files on FAT32 or exFAT drives. Use 3.12.1 or later.
- **`ß`/`SS` case folding** is not covered by the leak check, so a value written `Straße` in the
  input and `STRASSE` in the output would not be flagged.
- **Large requests hold up other requests.** Detection runs in one worker thread, one request at a
  time. While a large request is checked, every other request that needs a check waits. `/health` and
  streamed answers go on, with pauses that grow with the size of a single text. 1 MiB of prose took
  between about 8 s and 29 s in our measurements (29 s with 0.2.0 and a cold vault), so a body near
  the 32 MiB limit holds other requests for minutes. The [availability limits](#availability-limits)
  bound the body size and the admitted requests, but pseudonymization has no time budget; the rescan
  stops after 10 s with 503. The default rules run in linear time. A pattern you change in your YAML
  uses the plain regex scan and has no such guarantee.
- **A disk that hangs for good stops the proxy.** Requests wait for their audit lines without a time
  limit and use memory without a limit, and the proxy does not end by itself after SIGTERM. What is
  killed then can lack audit lines or leave an unfinished one. See [availability
  limits](#availability-limits).
- **Numbers in forwarded JSON.** Detection reads strings. A JSON number, for example an ID stored
  as a number inside a tool input or in the `classifier_context` of Claude Code's `safeguards`,
  is neither replaced nor rescanned and goes out as it is.
- **VIN without a check digit.** A VIN is found only when its check digit (position 9) is valid.
  Many European VINs do not use one (`WVWZZZ1JZXW000001`) and go out unchanged.
- **Look-alike characters.** Fullwidth letters and digits are folded to ASCII and invisible
  format characters (Unicode category Cf, such as a zero-width space), variation selectors and
  the combining grapheme joiner are dropped before the rules run; a base character followed by
  more than 32 combining marks is left as it is. Letters of other scripts that only look Latin,
  such as a Cyrillic `А` inside an IBAN, are not mapped, so such a value is not found.
- **Generic markers are off by default.** Words like "reference", "number" or "name" are not
  context markers, because they produce too many false positives. Add them per class with
  `context_words` if your documents need them.
- **Streaming holdback.** The holdback covers token fragments of up to 80 characters after a `<`,
  and bracket-less uppercase fragments of up to 73 characters. A class name longer than that can
  break restoration in a stream.
- **One vault per process.** The proxy serves exactly one vault and one configuration. The auth
  token is one shared secret, not a per-user login.
- **No TLS.** The listener speaks plain HTTP. Over a VPN such as Tailscale or WireGuard the VPN
  encrypts the hop; on a plain LAN or any other network, token, prompts and answers are readable on
  the way. TLS on the listener is planned for a later version.
- **No client identity.** A session is chosen by what the client sends (`metadata.user_id` or
  `X-PGW-Session`). Whoever reaches the port, holds the token and knows a session key gets that
  session's values restored. Only a request without any key is isolated, by a session of its own.
- **Header scan.** Header values are checked by the same rules as unchecked fields. `x-api-key`,
  `Authorization` and UUID id headers are not scanned, and a value the rules do not find is
  forwarded as it came.
- **Unchecked fields are not repaired.** `tools` definitions, `metadata`, an unchanged system
  prompt (OAuth login) and signed blocks are never changed. By default a finding of a blocking class
  in one of them blocks the whole request; other classes (domains, URLs, handles, organization
  names) and everything under `PGW_PROXY_UNCHECKED_FIELDS=allow` are forwarded byte for byte and
  only reported. Values the rules do not find go out either way.
- **Spellings are separate placeholders.** `Anna`, `ANNA` and the `anna` in `/Users/anna/` each
  restore exactly, but the model sees three different tokens and cannot tell that they name the
  same person.
- **A locked vault can keep a request session.** If another process locks the vault for more than 10
  seconds, requests that write to it can fail with HTTP 500. The session of a request without a key
  stays in the vault if the lock also stops its deletion and the later attempts of the proxy to
  delete it: its values encrypted, its tokens, data classes and attributes [readable](#vault). `pgw
  vault list` shows it and `pgw vault purge --session <id>` removes it.
- **Names recognized too late.** A request is checked against what its session knows at that moment.
  `Schneider` without any context goes out in clear, in the text and in the query, if `Frau
  Schneider` comes only in a later request, or in a parallel one that has not taught the session the
  name yet. Handling the requests of a conversation one after the other cannot prevent this when the
  bare name comes first. Put names you know in advance into a
  [dictionary](#a-complete-annotated-example).
- **Learned names in a request path.** The path scan runs the rules, not the values a conversation
  has learned. A name that only a context rule found earlier is not recognized in a path.
- **Token-shaped text in your own input.** Text that already contains something like `<IBAN_001>`
  (docs about this gateway, for example) stays as literal text. A new token skips numbers that
  already appear in the text it is issued for, but a literal that first shows up in a later turn
  can still match a token issued earlier; a restored answer can then show that value where the
  model quoted the literal. The same happens to a file you pass to `pgw pseudonymize --session-key`:
  its literal comes back as the value, without a warning. In a session of its own, `pgw restore`
  stops with an unknown token instead (`strict`), or keeps the literal and reports it (`lenient`). Nothing leaves your machine through this.
- **Prompt caching.** A new known value changes older messages of the same conversation, which
  invalidates Anthropic's prompt cache for that one request.
- **Rescan budget.** `PGW_PROXY_RESCAN_BUDGET` is checked between strings; one very long string can
  run past it. A custom `FQDN` pattern in your YAML falls back to the slower regex scan.
- **Redacted values live in memory only.** Once a password, PIN or TAN is redacted, later copies in
  the same document or conversation are redacted too. That memory ends with the process and with
  each separate `pgw` call, so a copy in a later CLI call or after a proxy restart is caught only
  if a rule finds it again. A short PIN such as `2024` also replaces the same number as a year.
- **Parallel writers on one vault.** Several processes may share `vault.db` and a session key. A
  token is claimed inside one transaction; when two writers collide, the loser fails closed with
  `VaultError` and the next request gets a free token. Under heavy parallel use of one session
  many requests fail this way.
- **Detection edges.** An IBAN glued to capital letters (`IBANDE89…`) and a card number glued to a
  word other than a card word (`id4111…`) are not found. Escaped JSON is covered up to three
  escape levels, escaped password values up to 512 characters.
- **Countries and languages.** Identifiers of countries other than Germany and the United States
  (French NIR, Spanish DNI, UK National Insurance number and many more) are found only behind a
  label, and labels, salutations and address grammar exist in German and English only. Full list
  in the [coverage register](https://github.com/j911si/local-privacy-gateway/blob/main/docs/COVERAGE.md).
- **Plain dates.** A date on its own is not replaced, with or without a year (`14.03.2025`,
  `14.03.`, `2025-03-14`). Only a date in front of a birth marker (`geboren`, `born`,
  `Geburtsdatum`) or a health statement counts as a birth date.
- **Unknown names without a salutation.** Two capitalized words that are in no bundled list stay
  as they are unless a salutation (`Herr`, `Frau`, `Mr`) stands in front. A person label such as
  `Name:` helps only when the first name is in the bundled list.
- **Where files may be.** The check for cloud folders and network drives knows common cases only, see
  [Where private files may be](#where-private-files-may-be).

### Not supported

- Other provider APIs than the Anthropic Messages API in the proxy, and its Message Batches endpoint.
- Several users with separate rights on one proxy or vault, and key rotation.
- TLS on the listener.
- Text in images, scans, PDFs and other binary documents.
- ML or NER models.
- A Windows service installer, and Windows accounts such as LocalService or NetworkService.

### Further reading

- [`SECURITY.md`](https://github.com/j911si/local-privacy-gateway/blob/main/SECURITY.md): how to report a vulnerability.
- [`docs/reviews/2026-09-23-security-review.md`](https://github.com/j911si/local-privacy-gateway/blob/main/docs/reviews/2026-09-23-security-review.md): a
  full adversarial review with reproduced findings, written in German. Note that it describes the
  state at the time it was written; several findings have since been fixed, and the ones that
  remain are listed above.
- [`docs/superpowers/specs/2026-09-22-local-privacy-gateway-design.md`](https://github.com/j911si/local-privacy-gateway/blob/main/docs/superpowers/specs/2026-09-22-local-privacy-gateway-design.md)
  (core design spec)
- [`docs/superpowers/specs/2026-09-23-api-proxy-design.md`](https://github.com/j911si/local-privacy-gateway/blob/main/docs/superpowers/specs/2026-09-23-api-proxy-design.md)
  (proxy design spec)

---

## Troubleshooting

### HTTP 422 `privacy_gateway_leak`: a request was refused

This is the fail-closed path doing its job: something in the request still looked sensitive after
pseudonymization. The request was not sent upstream.

1. Open today's file in `PGW_AUDIT_LOG_DIR` and find the line with `"verdict": "blocked"`. If
   `outgoing.leakage` is `fail`, the leak check stopped it and the field with `leaks` names the
   field path, the kind of leak and the class, for example `original_value PERSON_USERNAME`. If
   it is `ok`, the final rescan stopped it and `outgoing.rescan.findings` lists path, class and
   offsets. A path in an unchecked field (`tools[…]`, `system` with
   `PGW_PROXY_TRANSFORM_SYSTEM=0`, a `thinking` block, an unknown field) means the default
   `PGW_PROXY_UNCHECKED_FIELDS=block` stopped it: the proxy cannot replace values there, see
   [Unchecked fields: blocking classes](#unchecked-fields-blocking-classes). The older `audit.jsonl` has the timestamp, but no session key.
2. If that is not enough, turn on `PGW_PROXY_DEBUG_DIR` **and** `PGW_PROXY_DEBUG_ORIGINALS=1`, reproduce, and read the
   `-FAILED-original.json` dump. It is clear text, so delete it afterwards.
3. Identify the class that fired. Usually one of two things is happening: a value appears in two
   spellings and only one was tokenized (a user name as `/Users/anna/` and as `-Users-anna-`, a
   name with a genitive `s`), or a rule matched a fragment of a longer value.
4. **Sharpen the rule, do not weaken the leak check.** Add the value to a dictionary, add a
   `context_word`, or add a pattern that covers the full value instead of a fragment. Lowering
   `min_confidence` or disabling a class to make the error go away removes protection instead of
   fixing the cause.

Note that the same 422 status with `"type": "privacy_gateway_rejected"` is a different problem: the
body was not transformable at all (see the status table above).

### HTTP 403 `privacy_gateway_forbidden`

The `Host` header is not loopback. Use `http://127.0.0.1:8787` or `http://localhost:8787` in
`ANTHROPIC_BASE_URL`, not a LAN address or a hostname that resolves elsewhere. If you really need
to bind to a non-loopback address, the check turns itself off and the proxy needs an auth token
to start. For several machines use the private-network setup in
[Sharing one proxy across machines](#sharing-one-proxy-across-machines).

### Claude Code reports a connection error with a shared proxy

The client cannot reach the proxy host. Check that the private network is connected on the client,
then `curl http://<proxy-host>:8787/health`. If that fails, check on the proxy host that the service
runs (`systemctl --user status privacy-gateway-proxy`) and that it listens on the private address
(`ss -ltn | grep 8787`). The unit exits when the host has no private-network address yet and tries
again every ten seconds.

### HTTP 429 with an empty body and no rate-limit headers

With an OAuth login, check that the proxy is 0.2.0 or later: older versions replaced Claude Code's
billing line in the system prompt, and the upstream answers such requests with 429 (see
[OAuth / Claude subscription](#oauth--claude-subscription)). A single 429 on the small probe at the
start of an interactive session does not stop the session. A real rate limit carries
`anthropic-ratelimit-*` headers and a JSON error body.

### Claude Code compacts the conversation over and over

`ANTHROPIC_BASE_URL` is set and the model has no `[1m]` suffix, so the client assumes a 200k
window. Start it as `claude --model "sonnet[1m]"` or put `"model": "sonnet[1m]"` into
`~/.claude/settings.json`.

### `decryption failed` / `VaultError`

The vault database and the key file do not belong together. Most often `PGW_VAULT_KEY_FILE` points
somewhere else than it did when the session was created, or the key file was deleted and silently
recreated: a fresh key cannot decrypt old sessions. Restore the original key file. Also check the
permissions: a key file readable by group or others is rejected on purpose (`chmod 600`).

### `error: unknown token: <X_001>` on restore

You are in `strict` mode and the text contains a token this session does not know, because the
model invented it, or because you passed the wrong session id. Check the session id first
(`pgw vault list`). If the answer legitimately contains invented placeholders, use `--mode lenient`;
unknown tokens then stay in the text and are listed on stderr.

### `error: address already in use` on `pgw-proxy serve`

Something already listens on the port, usually an installed launchd or systemd service.
`pgw-proxy status` tells you whether the job is loaded; `lsof -nP -iTCP:8787 -sTCP:LISTEN` tells you
which process it is. Either stop the service or start your foreground instance on another port with
`--listen 127.0.0.1:8799`.

### Nothing gets detected in my documents

Run `pgw validate document.txt` to see what the rules find. If the answer is "nothing", the values
have no format the rules recognize: customer names, internal project names, hostnames. Add them as
dictionary entries or give the class a `context_word` that actually appears in your documents. Check
`min_confidence` too; the default `0.5` is already permissive, and raising it drops more.

---

## Automated installation with a coding agent

[`docs/AGENT-INSTALL.md`](https://github.com/j911si/local-privacy-gateway/blob/main/docs/AGENT-INSTALL.md) holds three prompts for Claude Code, Codex, Cursor
or a similar agent. Prompt A installs and verifies the gateway on one macOS or Linux machine. Prompt
B installs one shared proxy on a server that only your private network can reach, and prompt C
connects another machine to it (see [Sharing one proxy across
machines](#sharing-one-proxy-across-machines)).

Read a prompt before you run it: it installs a background service and adds a function to your shell
profile.

---

## Development

```bash
uv sync --group proxy
uv run pytest -q                                   # full suite
uv run pytest tests/unit/test_validators.py -q -k luhn   # one test
uv run ruff check .                                # lint, line length 100
```

Conventions, in short ([`CONTRIBUTING.md`](https://github.com/j911si/local-privacy-gateway/blob/main/CONTRIBUTING.md) has the details):

- **TDD.** Write the failing test first, then the smallest change that makes it pass.
- `ruff` defaults, line length 100, type hints everywhere. Docstrings are one line. No comments that
  explain *what* the code does.
- Values never appear in findings, reports, audit events or exception messages; these hold only class names,
  spans and counts. A patch that puts a value into a log line will not be merged.
- Each detection stage receives the accumulated findings read-only and returns **only its new
  findings**. The shared interfaces in `docs/superpowers/plans/2026-09-22-local-privacy-gateway.md`
  are a contract; do not change a signature without updating that section.
- `detect/__init__.py` is the only place that knows the stage order.
- Network code lives **only** in `privacy_gateway_proxy/`. `transform` and `streaming` are pure
  functions; `server` and `cli` own `httpx` and `uvicorn`. Nothing there may be imported from
  `privacy_gateway/`.
- Commit per task with a conventional message.

Documentation:

- Core spec: `docs/superpowers/specs/2026-09-22-local-privacy-gateway-design.md`
- Core plan: `docs/superpowers/plans/2026-09-22-local-privacy-gateway.md`
- Proxy spec: `docs/superpowers/specs/2026-09-23-api-proxy-design.md`
- Proxy plan: `docs/superpowers/plans/2026-09-23-api-proxy.md`
- Security review: `docs/reviews/2026-09-23-security-review.md`
- Agent installation prompt: `docs/AGENT-INSTALL.md`

---

## License

MIT. See [`LICENSE`](https://github.com/j911si/local-privacy-gateway/blob/main/LICENSE).

Security reports: [`SECURITY.md`](https://github.com/j911si/local-privacy-gateway/blob/main/SECURITY.md). Contributions: [`CONTRIBUTING.md`](https://github.com/j911si/local-privacy-gateway/blob/main/CONTRIBUTING.md).

# Changelog

All notable changes to this project are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

### Added
- German legal identifiers, all tokenized: court file numbers (`CASE_NUMBER`), tax numbers
  including the state formats with slashes (`TAX_NUMBER`), numbers of the commercial, cooperative,
  partnership, association and civil-law partnership registers (`HRA`/`HRB`, `GnR`, `PR`, `VR`,
  `GsR`; `COMMERCIAL_REGISTER_ID`), land register sheets
  (`LAND_REGISTER_ID`), parcels (`PARCEL_ID`) and cadastral districts (`LAND_REGISTER_DISTRICT`).
- `FEDERAL_CASE_NUMBER` (policy `ignore`, disabled by default) keeps file numbers of decisions of
  the federal courts readable when enabled. Off by default because a firm's own pending case before
  these courts would stay readable too.

## 0.2.5 - 2026-12-29

### Fixed
- The proxy refused every request of current Claude Code with 422 (`SESSION_ID`, in some cases also
  `EMAIL`); nothing went out. Claude Code (seen with 2.1.355) now adds `"cc_entrypoint"` to
  `metadata.user_id`, and the proxy took the session id in this unknown form for a finding. It now
  accepts this one key at the end, with a name from the list of entry points it already uses for the
  billing line. Any other key or name is checked as before. Affected: 0.2.0 to 0.2.4.

## 0.2.4 - 2026-12-29

### Changed
- The proxy checks requests in one worker thread instead of on its event loop. While a large request
  is checked, `/health` and streamed answers of other conversations go on. Still only one request is
  checked at a time, and the others wait for it. The availability limits in the README have the
  measurements.
- The proxy writes the audit lines of streamed answers and refused requests in a second thread. The
  restore lines of a piece are in the file before the piece is sent; if they cannot be written, the
  piece is held back. This now holds for the lines about tool calls too: a streamed answer writes one
  `tool_restore` record per piece with decisions instead of one at the end, with the same
  `request_id`.
  That thread has room for 64 jobs; further requests wait with their lines, none is dropped for lack
  of room. Each of its writes is tried once, also for a cancelled request, and the service log gets
  the number of failed writes without their text. The lines of a check are written by the thread that
  checks.
- If the disk hangs for good, requests wait without a limit in time, number or memory, and the proxy
  does not end by itself. The README describes this as a [known limit](README.md#known-limits).
- After a write that ended in the middle of an audit line, the next line starts on a new one if the
  log is a regular file. The README names an exception on Windows. Before, both were unreadable.
- A request that is cancelled or fails before it has a line in the request log gets one with
  `verdict: error`.
- After SIGTERM running answers have 30 s, then they are cancelled. Before, the proxy waited for them
  without a limit. It then waits up to 10 s for open requests and names in the service log how many
  are left. The process ends only after its audit writes are done. `install-launchd` sets
  `ExitTimeOut` to 60 s.
- The tool restore log names only tools from your own rules, every other one is `other`. The model
  chooses the name, so it could hold a protected value.
- An answer is restored from the mappings the session had when its request was cleared for sending.
- A session without a key is purged from the vault before its request goes upstream. If the purge
  fails, nothing is sent, and the proxy tries again before the next check, once a minute and on
  shutdown. These attempts can fail too; the session then remains until
  `pgw vault purge --older-than` removes it. Before, an aborted stream could leave such a session in the vault.
- An error inside a check reaches the logs only as the name of a built-in, SQLite or own exception
  type, else as `other`, and without its text. If a second error follows, such as a failed purge
  after an audit line that could not be written, both are named.
- If a header carries a finding and the query string holds a name that only the body made
  recognizable, the answer is 422 as for the header alone. A value the rules find in the query on
  their own still gets 400 first.
- On shutdown the proxy closes its vault after the checks that are still running.
- `create_app` refuses a gateway whose vault is already open or that serves another application.
- `pgw pseudonymize` and `pgw restore` refuse an `--out` that is the input file, also through
  another path, a symbolic link, a hard link or `< file`; the same holds for `--session-file` of
  `pgw pseudonymize` and for standard output redirected with `>> file`. Before, they replaced or
  extended the original. Standard output and standard error may still share another file.
- The two commands also refuse to run when standard error goes into a file that is the input or a
  named output: exit code 1 and no message. If that shows only at the end, the messages are dropped
  and the exit code stays as it is. Pipes are not compared.
- With standard error in a file, messages of every `pgw` command arrive there when it ends, or before
  it waits for the reader of a named pipe given as `--session-file`. The message about a wrong call
  is dropped (exit code 2 stays) if it would overwrite bytes the file already has, for example with
  `2<>file`. Other errors of `validate`, `classes` and `vault` follow this rule too, and those of `validate`
  never go into its input. A file opened with `2>>file` gets the message about a wrong call, with one
  exception: for `pseudonymize`, `restore` and an unknown command it is dropped if that file may be
  the input, because it is standard input or a word of the call names it. After a wrong call of
  `validate`, `2>>file` on its own input appends the message there. Windows does not
  tell `pgw` whether a file was opened for appending; there the position in the file decides alone.
- `--out` and `--session-file` ending in a path separator (`file.txt/`, `file.txt/.`) are refused with
  exit code 2. Before, `file.txt` was replaced.
- `pgw pseudonymize` and `pgw restore` refuse an audit log (`audit.path`) that is the input or an
  output. Before, audit lines were appended to the input.

### Fixed
- If a session without a key cannot be created and its purge fails too, the proxy tries the purge
  again later and reports the first error.
- The proxy closes the upstream answer when the client left before the first byte was sent.
- The error for an unknown vault session no longer contains the session id, which could reach the
  service log.
- A full disk normally no longer costs the old content of `--out` or `--session-file`. What the new
  content needs beyond the size of the old one is written behind it and synced before the file is
  replaced. After an error it is cut off again, unless that fails too or another program has written
  to the file. The session id is written last, so `--out` is already replaced if its file has no
  room for the 32 characters. The README names the [limits](README.md#known-limits).
- `--session-file` and `--out` on the same file are refused; the session id replaced the output. A
  `--session-file` that is a regular file and cannot be opened is noticed before an existing `--out`
  file is replaced. For a named pipe only the write permission is checked then. A pipe is opened
  after the output is written and gets nothing if another file or pipe has taken its place.
- With standard error closed (`2>&-`), the session id of `pgw pseudonymize` no longer goes to standard
  output.
- Input that is not UTF-8 ends `pgw` with an error message instead of a traceback; with standard error
  closed there is only the exit code.
- A vault database that cannot be read, or a mapping that cannot be decrypted or parsed, ends `pgw`
  with an error message instead of a traceback.

## 0.2.3 - 2026-12-28

### Fixed
- **Security:** the proxy checks the query string again after it has processed the body. A name that
  only the body made recognizable, such as `Schneider` after `Frau Schneider`, was replaced in the
  body but forwarded in clear in a query like `?beta=Schneider`. The same happened after an earlier
  request with that name if the session is chosen by `metadata.user_id` in the body. Such a request
  now gets HTTP 400 and nothing is sent. 0.2.0 to 0.2.2 are affected. The query `beta=true` of
  Claude Code was never affected and passes as before. The README lists what the check still misses.
- `pgw pseudonymize` and `pgw restore` keep line endings. On Windows LF became CRLF, on Linux and
  macOS CRLF became LF, although the README promised a byte-identical round trip. All earlier
  versions are affected; the proxy is not. Detection works on LF text, as it always did for files
  and now also for piped text. Files that mix line endings keep them too. Two cases still come back
  with LF, with a warning: a mixed file with a line break inside a replaced value, and a CRLF or CR
  file with every line break inside a replaced value.
- Text piped into or out of `pgw` is UTF-8 on every system, like files. On Windows it was read in
  the ANSI code page, which failed on some letters and turned others into different characters.
- Links in the README work on PyPI.
- A lock on the vault by another process no longer blocks it after the lock has ended. In 0.2.0 to
  0.2.2 requests with a session key could keep failing with HTTP 500 until one without a key
  succeeded or the proxy was restarted. The README describes what a long lock can still leave
  behind.
- The README of 0.2.0 to 0.2.2 said that a leak or another error purges the session. That holds only
  for a session opened for one call. A session that is kept loses only new mappings of the text that
  failed, and only if the cleanup works and no other call has confirmed them. The behavior is the
  same in these versions and does not change.
- The README says which parts of the vault are not encrypted: session keys, tokens, data classes and
  attributes such as the gender from a salutation. Only the original values are, as in earlier
  versions.

### Changed
- The Windows tests no longer need administrator rights or an English display language. They skip a
  test only when Windows reports the missing right, and CI fails if one of them is skipped where the
  right is expected. A second CI job runs them as a standard user.
- Releases are built in a job in which no test has run. The content of both packages is compared
  with the tagged commit, and both are installed and used on Linux, macOS and Windows before they
  are published. Afterwards the wheel is installed from PyPI on the three systems.
- The JavaScript actions run on Node.js 24, and CI pins all actions to commits too.

### Thanks
- PLUCNT tested 0.2.1 on Windows 11 with a domain account without administrator rights and with a
  German display language. That report is the basis of the changes to the Windows tests.

## 0.2.2 - 2026-12-27

Packaging only, the code is the same as in 0.2.1. 0.2.1 was released on GitHub but not on PyPI.

### Fixed
- The source package no longer contains the cache of the test library (`.hypothesis/`), which the
  release job left behind when it ran the tests before the build. The 0.2.0 source package has
  38 of these files: constants from the public source code, no user data.
- The release job stops if the source package holds anything that is not in the repository.

## 0.2.1 - 2026-12-27

### Added
- Windows support for the library, the `pgw` CLI and `pgw-proxy serve` (PR #5, PLUCNT). The
  vault, its key, the auth token file, audit logs, debug dumps and CLI output files are refused when
  their ACL lets in anyone but the user, `SYSTEM` and Administrators, or cannot be read, and when
  they are on a network share, a mapped network drive or a location Windows cannot name.
- CI job on `windows-latest` that also checks these ACLs on real files, inside and outside the user
  profile.
- The vault, its key, the auth token file, audit logs, debug dumps and files written with `--out` or
  `--session-file` are refused in known cloud-synced folders (all systems) and on network mounts
  (Linux: every file system type not known to be local; macOS: everything outside the startup disk,
  external disks included). **If your files are at such a place, the proxy no longer starts: move
  them to a local disk first.** The README lists what is not recognized.
- Availability limits: `PGW_PROXY_MAX_BODY_BYTES` (default 32 MiB, now also enforced while a chunked
  body is read), `PGW_PROXY_MAX_CONCURRENT` (4 slots) and `PGW_PROXY_ADMISSION_WAIT` (60 s). New
  answers before any upstream call: 408 for a stalled body, 499 when the client has gone, 503
  `privacy_gateway_busy` with `Retry-After`. Detection still runs on the event loop, so one large
  request still delays every other request, `/health` included.
- 401 and 403 answers now write a `proxy_request` line with `verdict: error` and a new `refused`
  object (`status`, `reason` `auth_missing`/`auth_invalid`/`host_refused`, `method`,
  `suppressed`), so refused requests are visible in the request log. At most one line per reason,
  path group and minute, the rest is counted. No token, host or header value is logged.

### Changed
- README: shorter introduction, architecture diagram, installation steps per system, one list of
  unsupported cases. The agent prompt is now only in `docs/AGENT-INSTALL.md`.
- SECURITY.md describes what counts as a vulnerability.

### Fixed
- A `document` block with a text source inside a `tool_result` is now pseudonymized like one at
  message level. Before, it went out as an unchecked field: values of a blocking class led to 422,
  all other personal data in it went out in clear text. Binary documents and images are unchanged.
- `tool_result` and `tool_use` blocks nested inside a `tool_result` are now pseudonymized like those
  at message level. Before, blocking classes in them led to 422 and other classes went out in clear
  text.
- README, What is transformed: the list of unchanged fields said they are not scanned. They are read
  by the rescan; only the data of base64 images and documents is not.
- A digit run made only of zeros no longer counts as a valid card number. Zod writes the nil UUID
  `00000000-0000-0000-0000-000000000000` into the `pattern` of `format: uuid` schemas, the zeros
  passed the Luhn check, and with `PGW_PROXY_UNCHECKED_FIELDS=block` every request carrying such a
  tool definition was refused with 422 (`CREDIT_CARD`). Real card numbers are still detected and
  still block. Email addresses and tax IDs inside tool descriptions still block with 422; whether
  tool descriptions may be pseudonymized is an open decision, so the tool contract is unchanged.
- `docs/AGENT-INSTALL.md`: a `POST /v1/messages` with a non-JSON body returns 400
  `invalid_request_error`, not 422 (Prompt A).
- `docs/AGENT-INSTALL.md` and the example systemd unit no longer tell OAuth/subscription users to
  set `PGW_PROXY_TRANSFORM_SYSTEM=0`. Since 0.2.0 the default works with an OAuth login. With `0`
  and the default `PGW_PROXY_UNCHECKED_FIELDS=block`, a `/home/<name>/` path in the system prompt
  blocks every request with 422.
- README, Access control: Claude Code sends `HEAD /api/hello` without the `x-pgw-auth` header; with
  a token set it gets 401 and the session goes on.

## 0.2.0 - 2026-11-28

### Security
- A run of `github_pat_` followed by a non-ASCII letter made the GitHub token rule quadratic
  (171 KiB blocked the proxy for 22 s), and long runs of combining marks made normalization
  quadratic. Both are linear now.
- Values that went out in clear text are now replaced: Kubernetes Secret values with a comment on
  the `kind` or `data` line, quoted keys or CRLF line ends; an IBAN or card number followed by a
  word or number group (`IBAN ... EUR`, `4111 ... 1111 12/27`); a full name after an
  account-holder label when the first name is an ambiguous word (`Kontoinhaber: Max Mustermann`);
  short Basic credentials (`Basic dTpwdw==`); a ticket ID shaped like a token (`OPS_471`); a
  fullwidth IBAN; an IBAN glued to a word (`...3000USD`); a value with a variation selector
  inside (also U+E0100 and up); a card number followed by an expiry with a dot (`05.29`); a learned number written with other grouping after another number.
- The proxy scans numeric path segments and query values, so a card number there is no longer
  forwarded. Request audit lines and the access log no longer carry path segments that are not
  route words, and upstream errors are logged by status and error type without the body. The
  httpx and httpcore loggers, which wrote every upstream URL with its query at INFO, are set to
  WARNING; upstream errors are logged without headers, stream usage only as the four token
  counters of `message.usage`.
- The digit and first-word indexes of learned values and the per-field audit counts no longer grow
  with the product of input size and learned values or fields.
- The vault runs SQLite in WAL mode with `synchronous=NORMAL` instead of an fsync on every
  commit (256 KiB with about 6,700 new values: 25 s before, 4.6 s now). A power loss or an
  operating system crash can drop the mappings of the last moments, so a placeholder issued just
  before may not be restored afterwards; nothing goes out in clear text because of it. A purge
  still commits with a full fsync, and skips the VACUUM when the session held no mapping and
  no name.
- Breaking: a finding of a sensitive class in a field the proxy forwards unchanged (`tools`,
  `metadata`, a signed block, the system prompt with `PGW_PROXY_TRANSFORM_SYSTEM=0`, an unknown
  field) now blocks the request with 422 before anything is sent. Before, it went out in clear
  text and was only logged. `PGW_PROXY_UNCHECKED_FIELDS=allow` restores the old behaviour. The
  blocking classes and the two narrow exceptions (Claude Code's `metadata.user_id` and its billing
  line) are listed in [Unchecked fields: blocking classes](README.md#unchecked-fields-blocking-classes).
- Breaking: the proxy refuses to start on a non-loopback address without `PGW_PROXY_AUTH_TOKEN` or
  `PGW_PROXY_AUTH_TOKEN_FILE`. Before, it only warned. `PGW_PROXY_ALLOW_UNAUTHENTICATED=1` is the
  explicit opt-out.
- A second copy of a redacted password, PIN, TAN or other secret in the same text or a later turn
  went out in clear text. Every copy is now redacted, and the leak check looks for it. Redacted
  values are kept in memory only, never in the vault or a log.
- `pgw pseudonymize` without `--session-key` skipped the substring sweep, so a known name glued to
  digits (`Wendland2024`) went out. Documents now take the same path as sessions.
- The substring sweep let a longer known value that failed its boundary check hide a shorter one
  (`awendland` hid `Wendland` in `AnnikaWendland`).
- A short known value glued to a token (`<PHONE_001>li`) passed the leak check. It is now replaced
  or blocked; fragments of longer words still pass.
- Only tokens the gateway issued, and redaction markers, hide a value from the leak check. Before,
  any token-shaped text did.
- Two processes writing the same session into one `vault.db` could give two values the same
  token, so a restore showed the wrong name. Checking and writing a token now happen in one
  `BEGIN IMMEDIATE` transaction; a collision fails closed and reloads the session.
- Detection: IBAN, card and tax numbers next to `_` and in file names, IBAN behind lower-case
  letters, card numbers behind a card word, Kubernetes `stringData`, passwords containing `\"`,
  escaped JSON up to three levels, CSRF and XSRF token spellings, indented, proxy and inline
  `Basic` credentials.
- Detection no longer takes quadratic time on crafted input: PIN/TAN/OTP, ADO connection strings,
  PEM blocks, JWT, labelled tax IDs, postal codes, salutations, the password rules, overlap
  resolution and the leak check's token test. A crafted 0.25 MiB request took 46 s before; the
  same input at 1 MiB now takes 9 s.
- Placeholders inside tool calls are no longer restored by default. Before, the proxy put the
  real value back into every `tool_use.input`, so a prompt-injected `Bash`, `WebFetch` or MCP
  call received it. Now a value is restored only where a rule in `PGW_PROXY_TOOL_RESTORE_POLICY`
  names the tool, the argument and the data class, optionally limited to a target path. The
  allowlist is empty by default. See [Tool calls: restore policy](README.md#tool-calls-restore-policy).
- The request log no longer stores a salted HMAC of each value, and the gateway no longer
  creates `audit.salt`. With the salt, short values such as a CVV or a birth date could be
  recovered by trying all candidates.
- No log line carries the session key or the vault session id any more. The request log, the
  event log (`pseudonymize`, `session_pseudonymize`, `restore`) and debug dump names use random
  audit ids that are kept in memory only.
- An unusable session key (invalid header, too long, control characters) is refused with 400
  before the path scan. Before, the path scan was skipped and the request was forwarded.
- Breaking: besides loopback the proxy binds only to explicit private addresses (RFC 1918,
  `100.64.0.0/10`, `fc00::/7`), even with an auth token. `0.0.0.0`, `[::]`, public and link-local
  addresses and host names need `PGW_PROXY_ALLOW_PUBLIC_BIND=1`. The listener has no TLS.
- Requests without a session header or a usable `metadata.user_id` shared one session per
  process, so a placeholder from one client was restored in another client's answer. Each such
  request now gets a session of its own that is purged when it ends.
- Request headers went upstream unscanned. `Cookie`, `Forwarded`, `X-Forwarded-*`, `X-Real-IP` and
  `Via` are no longer forwarded, and the values of the other headers are scanned with the blocking
  classes of unchecked fields (not `x-api-key`, `Authorization` and UUID id headers).
- The rescan skipped every `data` field next to `type: base64`. It now skips only the base64
  source of an `image` or `document` block with an allowed media type.
- JSON keys outside `tool_use.input` were not rescanned and appeared in clear in request log
  paths. They are now rescanned, and a key outside the Messages API and JSON Schema field names is
  logged as `<key>`.
- certifi 2026.11.20 (PYSEC-2026-4320, GHSA-6q48-6c7w-9gw2: compromised emSign intermediate
  CAs in the bundled CA store).

### Added
- Request log v2: one line per `/v1/messages` request in `PGW_AUDIT_LOG_DIR` (daily file, UTC,
  180-day rotation) with checked and unchecked fields, findings per field, size and sha256 of
  the sent body, the rescan result and the upstream status. It holds no values.
- Rescan of the outgoing body before it is sent. A hit in a checked field blocks the request.
  Time budget `PGW_PROXY_RESCAN_BUDGET` (default 10 s, then 503).
- Verdict `ok_with_unchecked_findings` when a field that is forwarded unchanged contains a finding.
- Tool restore policy (`PGW_PROXY_TOOL_RESTORE_POLICY`, `PGW_PROXY_TOOL_RESTORE_ON_DENY` with
  `keep_token` or `block`) and a value-free decision log `tool-restore-YYYY-MM-DD.jsonl`.
- Optional shared secret `PGW_PROXY_AUTH_TOKEN` / `PGW_PROXY_AUTH_TOKEN_FILE`.
- Detection: international phone numbers without a context word, `(+49)` and `0049` prefixes,
  compressed IPv6 with zone id and prefix length, home-directory user names (`/Users/<name>/`,
  `/home/<name>/`), names behind person labels (`Kontoinhaber`, `Customer:`, `Name:` with a
  known first name), PIN/TAN/OTP with text before the value, labelled tax IDs, birth dates in
  front of a health statement, more secret and password forms.
- Keys of `tool_use.input` are replaced and rescanned. They are never restored.
- systemd user unit example and a variant for a shared proxy on a private network.
- Documentation: design principles in the README, a [coverage register](docs/COVERAGE.md) that
  sorts the 141 configured classes by evidence, a public [roadmap](ROADMAP.md) with country and
  language packs, and rules for contributed recognizers in CONTRIBUTING.md. The `languages`
  setting is documented as having no effect.

### Changed
- Every spelling of a known value gets its own token; restoring works by value only.
- The proxy rejects non-normal paths (400), unknown or non-plain query parameters (400), bodies
  that are not a Messages object (400), write requests outside the transformed and passthrough
  paths (422) and reads with a body.
- `x-pgw-session` and `x-pgw-auth` are never forwarded upstream.
- With `PGW_PROXY_TRANSFORM_SYSTEM=0` the system prompt is logged as an unchecked field.
- Address, organization, e-mail and FQDN patterns run in linear time.

### Fixed
- A Claude subscription (OAuth) login works with the default `PGW_PROXY_TRANSFORM_SYSTEM=1`: the
  proxy replaced Claude Code's billing line in the first system block, and the upstream answered
  every such request with 429. The exact billing line is forwarded unchanged now.
- Interactive Claude Code sessions are no longer blocked with 422: the classifier context in the
  top-level `safeguards` list is pseudonymized like tool input, and a package version such as
  `react@18.2.0` in a tool description is no longer taken for an e-mail address.
- Many cases where replacing and leak checking disagreed, so that legitimate requests were
  blocked or values could pass (commits `ac22819` to `6f08560`).
- Streaming restore across chunk boundaries and for quote-wrapped tokens, including a closing
  quote directly before `<`.
- Colliding redacted object keys no longer block a request.
- The test suite no longer writes to the real default audit log in your home directory.

### Removed
- Learning single first or last names from a full name (tried twice, reverted because of false
  blocks).

### Upgrading from 0.1.0
- A 0.1.0 vault stays readable. Tokens for which 0.1.0 stored several spellings restore in the
  first spelling.
- Logs written by 0.1.0 hold vault session ids and, from the proxy, session keys. Logs from
  unreleased development branches may also hold `hmac` fields next to an `audit.salt` file. The
  new version does not read or delete any of them; remove them yourself if you do not need them.
- If an agent should write real values into files, add rules to a policy file. Without one,
  every tool call gets placeholders.
- A proxy bound to a private address (Tailscale, LAN) needs a token now. Create one with
  `umask 077; openssl rand -hex 32 > ~/.config/privacy-gateway/proxy-auth-token`, set
  `PGW_PROXY_AUTH_TOKEN_FILE` in the service and send it from each client, for example with
  `ANTHROPIC_CUSTOM_HEADERS="x-pgw-auth: <token>"`.
- With a subscription login, remove `PGW_PROXY_TRANSFORM_SYSTEM=0` from the proxy's environment.
  Kept at `0`, the unchanged system prompt carries your user name in the working directory and
  the auto-memory path, and every request is blocked with 422.

## 0.1.0 - 2026-09-23

Initial release.

- Core gateway: staged detection (structured, pattern, dictionary, context), entity
  correlation, reversible pseudonymization and a fail-closed leakage check; `pgw`
  CLI with `pseudonymize`, `restore`, `validate`, `classes` and `vault`.
- Vault with encrypted values (AES-256-GCM, key file 0600) mapping tokens to values per session,
  plus an append-only audit log that records class names, spans and counts only.
- Configurable classes, patterns, validators, context words and dictionaries in
  `privacy_gateway/data/default_config.yaml`, overridable by user YAML.
- Local Anthropic API proxy (`pgw-proxy`) that pseudonymizes requests and restores
  responses, including streaming with token-safe holdback, with launchd installation
  for macOS; `thinking`, `signature`, `tools` and `metadata` stay untouched.
- Security review fixes: fail closed on undecodable proxy bodies, loopback host check,
  purged vault bytes wiped, private file modes, token conflict detection and a wider
  streaming holdback (see `docs/reviews/2026-09-23-security-review.md`).

# Roadmap

Everything on this page is planned and not implemented, unless a line says otherwise. There are
no dates. What exists today is described in the [README](README.md) and in the
[coverage register](docs/COVERAGE.md).

## Release plan

Positioning: international by design, local by policy, privacy by default.

The version numbers after 0.2.5 are planning targets, not commitments.

| Version | Focus |
|---|---|
| 0.2.0 | Public alpha: GitHub release, PyPI package |
| 0.2.1 | Windows support, resource limits, checks of where private files are, large tool lists |
| 0.2.2 | Packaging fix, same code as 0.2.1 |
| 0.2.3 | Line endings, Windows tests, release process, open points from 0.2.1 (see below) |
| 0.2.4 | `pgw` keeps its input file, checks in a worker thread, audit lines before the answer |
| 0.2.5 | Works with the metadata of current Claude Code |
| 0.3.0 | International detection and country packs |
| 0.9.0 | Release candidate |
| 1.0.0 | Stable, production-ready gateway |

### 0.2.3: open points from 0.2.1

What each version contains is in the [changelog](CHANGELOG.md). 0.2.3 has these points, and fixes a
name that could go out in the query string:

- `pgw` keeps line endings (the README lists two exceptions), and text through pipes is UTF-8 on Windows as well.
- Windows tests that run without administrator rights and in any display language.
- Release process: packages built apart from the tests, their content compared with the tagged
  commit, and an automatic installation from PyPI on Linux, macOS and Windows after each release.

Not part of 0.2.5 either. Each of these is decided on its own, without a version:

- PDF and image blocks: converting text-layer PDFs to text before pseudonymization, opt-in and fail
  closed (design discussion in issue #6). Today images and PDFs pass unchanged and unscanned.
- Tool descriptions: e-mail addresses and tax IDs in them refuse the whole request with 422. Whether
  descriptions may be pseudonymized is not decided.
- `search_result` blocks, `document` blocks with a `content` source, titles and metadata: values
  outside the blocking classes go out in clear text there and are only reported.
- An option to refuse requests with images and binary documents.
- Windows: check the vault and its key for network drives and rights when the proxy starts, not only
  in the first session.
- macOS: read the file system type, so that a local external disk can be accepted.

### Later

No version assigned yet.

- German legal identifiers (court file numbers, tax numbers, commercial and land register),
  announced by a contributor in issue #1 as a separate PR with synthetic test data.
- Known gaps inside the covered formats listed in [docs/COVERAGE.md](docs/COVERAGE.md#6-unsupported).

## Strategic focus: international detection

Detection today covers global formats (IBAN, payment cards, e-mail, IP addresses, phone numbers
with a country code, cloud keys, labelled secrets) and German and English rules for identifiers,
names, addresses and labels. The goal is to make the gateway useful in any country and language
while keeping the detection engine small, deterministic and local.

### What stays as it is

- The own rule-based engine stays: patterns, validators, context rules, dictionaries, a fixed
  stage order and a fail-closed leak check. No detection step calls a network service, paid or
  free.
- Every rule runs on every text. A pack adds rules; it never switches others off, and an unknown
  or mixed language does not disable a detector.

### Country packs and language packs

A country pack holds the identifiers of one country: patterns, normalization, a check-digit
validator, label words and test cases. A language pack holds the vocabulary of one language:
salutations, person labels, address grammar, context words and name lists. Several packs can be
active at once.

A recognizer in a pack will describe:

| Field | Purpose |
|---|---|
| `entity_type` | class it produces, for example `NATIONAL_ID` |
| `countries`, `languages` | where it applies; informational, never used to disable it |
| `patterns` | candidate shapes, each with a linear-time proof (see below) |
| `normalization` | separators and case folded before validation, with spans mapped back to the original text |
| `validator` | name of a check-digit function from a reviewed registry |
| `context_words`, `context_required` | label words and whether one is needed |
| `confidence` | score for a match that passes validation |
| `false_positive_controls` | negative patterns and deny lists, for example version numbers or order numbers |
| `tests` | positive and negative cases with synthetic values |
| `references` | the official specification of the format |

Today a user YAML layer can already add patterns, context words and dictionaries per class. What
is missing: the country and language fields, a validator registry that packs can use without
changing core code, per-recognizer confidence and normalization, and the test and reference
fields. The context grammar for salutations and addresses is still German and English code in
`detect/context.py`.

### Libraries under evaluation

Nothing here is a dependency yet. Each candidate is checked for license, size, offline operation
and runtime on large requests before it is adopted.

| Library | Intended use | Status |
|---|---|---|
| python-stdnum | check digits for national identifiers, tax and VAT numbers | first candidate; LGPL license to be checked against the MIT project |
| phonenumbers (libphonenumber) | phone validation and national lengths, replacing the built-in table | candidate; used as a validator for candidates, not as a scanner |
| Microsoft Presidio | design reference for the recognizer interface | reference only, not a dependency |
| spaCy, GLiNER | optional local name recognition | later and optional; must run offline and must not block the proxy on large requests |

### Security requirements for new recognizers

These are binding for contributed recognizers. [CONTRIBUTING.md](CONTRIBUTING.md#contributing-a-recognizer)
has the checklist.

- **Bounded runtime.** Patterns must not backtrack super-linearly. A fast run on a long input does
  not prove linearity; a pattern needs a construction argument (possessive quantifiers, no nested
  or overlapping repetition) or a linear finder, and a scaling test on crafted worst-case input.
  Detection is planned to get an overall time budget per request; today only the rescan of the
  outgoing body has one (`PGW_PROXY_RESCAN_BUDGET`).
- **No foreign code at runtime.** Packs are data. A validator is code and goes through review into
  the registry like any other change; a pack cannot load or execute code.
- **No network.** No recognizer, validator or pack opens a connection. The existing static test
  for network imports in the core applies.
- **Unicode.** Normalization happens before matching, and every span maps back to the original
  text, so a replacement never cuts or misses characters.
- **Tests.** Positive cases, negative cases with near-misses (wrong check digit, similar formats),
  and a false-positive run against code, logs and agent traffic.
- **References.** Each format links its official specification.
- **License.** Contributed data, such as name lists, and any library must have a license compatible
  with MIT.

### Coverage register from evidence

[docs/COVERAGE.md](docs/COVERAGE.md) is maintained by hand. The plan is to generate it
from recognizer metadata and test results: per entity type, country and language, the number of
test cases, and precision, recall and false-positive rate measured separately on synthetic data.
A row appears only when tests back it.

### Order

1. Recognizer interface and validator registry inside the existing engine, no new dependency.
2. Generated coverage register and the synthetic test corpus with per-cell metrics.
3. First country packs with python-stdnum validators, after the license check.
4. Phone validation with phonenumbers.
5. Language packs for labels, salutations and addresses, open to contributors.
6. Optional local name recognition layer, evaluated separately.

## Other planned work

- TLS between clients and a proxy on a private network, and per-client session separation.
- Detection inside the proxy off the event loop, so one large request does not hold other
  sessions.

## Vision

A gateway that works the same in any country, is provider independent beyond the Anthropic API
the proxy speaks today, and whose coverage anyone can read off a generated register.

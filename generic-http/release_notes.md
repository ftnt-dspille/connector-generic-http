#### 3.1.2

##### What's Changed

- **Four new use-case sample playbooks**, alongside the seven HTTP-method demos, in the same sample collection:
  - *Enrich: Resolve IP Context for an Indicator* — a record action on indicators: looks the record's value up at ipwho.is (no API key) through `http_get` and records the resolved country on the record and posts the full context (city, network operator, ASN) as a comment, with a graceful note when the lookup returns nothing.
  - *Notify: Deliver a Case Summary to a Webhook* — validates the inputs, POSTs a shaped JSON payload with `http_post`, and reports the HTTP status the receiver answered (2xx delivered, anything else reported, never thrown). With no webhook URL it delivers to a public echo endpoint so the sample runs on any box.
  - *Ingest: Pull a Threat Feed into Indicators* — fetches a public JSON blocklist (default: the abuse.ch Feodo Tracker C2 feed) with `http_get`, bounds and de-duplicates it, skips values the platform already holds, and creates the rest as IP indicators tagged with the malware family.
  - *Digest: Walk a Paginated API and Summarise It* — walks a paginated JSON-array API with `http_paginate` (page-parameter mode) and summarises the rows: total, open versus other, and the newest titles.
- **The method-demo playbooks no longer reference retired parameters.** They were authored against the 1.0.0 parameter set and still carried `json_format` (removed when body shaping replaced it) plus `data`/`parameter` on the HEAD and OPTIONS demos, which those verbs no longer accept. Every sample playbook now compiles against the current operation metadata with zero unknown parameters.
- **The demo steps no longer pin an authoring-box configuration UUID.** The samples now run against whatever configuration the target box resolves as the connector's default, like every other sample collection on the shelf.
- **`help_online` now points at the repository README** (it shipped as an empty string).
- **Output schemas rewritten in JSON Schema form** with the field set each operation really returns (`status_code`/`headers`/`body`/`content_base64`, plus `uploaded` for Upload File, `downloaded` for Download File, `items`/`pages_fetched`/`truncated` for HTTP Paginate and `records`/`count` for Fetch Records), verified against live responses on a FortiSOAR 8.0.1 box.
- The sample playbooks now ship with `playbooks/playbooks.yaml` as their source of truth, compiled with the fsr_playbooks compiler (`fsrpb compile`), so future edits diff cleanly.
- `tests/test_http_live_soar.py` moved to `tests/live/test_http_soar.py` (same read-only suite, home under the live-test folder). No behavioral change.

Playbook-visible changes: the sample collection grows from seven to eleven playbooks. Operation parameters, outputs and connection fields are otherwise identical to 3.1.1.

---

#### 3.1.1

##### What's Changed

- Typing-only fix for CI: restructure the `Content-Length` comparison in `download_file` so mypy can verify the non-None narrowing locally instead of through a boolean. No behavior change; parameters, outputs, and connection fields are identical to 3.1.0.

---

#### 3.1.0

##### What's Changed

- **Download File no longer leaves a copy of the file in TMP_FILE_ROOT** (which is `/tmp/` on a stock appliance). The staged bytes existed only to feed `upload_file_to_cyops`, which ingests from disk; after the attachment was created the copy stayed forever. The staging file is now removed on every path: after a successful upload, after a failed upload, when the helper module itself fails to load, on a mid-stream connection drop, and on a truncated response. When *Create FortiSOAR Attachment* is off, the published file is still left on disk under its resolved name by design (the step returns its path).
- **Concurrent downloads can no longer corrupt each other.** Bytes stream into a uniquely-named staging file and the upload reads that file directly, so two playbooks downloading the same attachment name at the same time no longer race on `<TMP_FILE_ROOT>/<filename>`. Publishing to the final name (attachment off) is an atomic rename.
- **Truncated downloads are detected.** For identity-encoded responses the received byte count is compared against `Content-Length`, and a mismatch fails the step instead of ingesting a partial file. Responses with `Content-Encoding` (gzip and friends) are exempt, because the decoded byte count legitimately differs from the wire length.
- **New optional parameter: Max Size (MB)** (`max_size_mb`, default 0 = unlimited). When set, a download larger than the cap is aborted mid-stream, the staged bytes are removed, and the step fails with a clear error. Disk-fill protection for untrusted URLs.
- Filename resolution hardened: a `.` or `..` filename (or null bytes in one) falls back to `download.bin` instead of attempting to write the directory itself.

Playbook-visible changes: `download_file` gains the `max_size_mb` parameter. The `downloaded` output shape is unchanged. No connection-field changes.

---

#### 3.0.2

##### What's Changed

- **The README now has a table of contents, and every section is linkable.** Section titles that were bold text are real headings, so each one has an anchor you can point someone at (for example `#oauth2-client-credentials-machine-to-machine`). Headings are ASCII only, which keeps those anchors stable and predictable.
- Documentation and connection-field tooltips were rewritten to drop em-dashes, so the prose reads the same without them.
- Fixed three corrupted replacement characters in the 2.1.0 release notes, left behind by a bad encoding round-trip and shipped in every release since.

No functional change: `name` (`generic-http`), `label` (`Generic HTTP`), operations, parameters, and connection fields are unchanged from 3.0.1. Tooltip wording is the only thing that moves in the product UI.

---

#### 3.0.1

##### What's Changed

- **Display label is now "Generic HTTP"** (was "HTTP"). The bare "HTTP" label read as though it owned the protocol namespace in the connector store and the playbook step picker, the same confusion the 3.0.0 `name` rename set out to fix. The sample playbook step labels and collection name follow the new label.
- Docs: the auth-pattern walkthroughs ("Static API key in a header", "OAuth2 client credentials (machine-to-machine)", etc.) are real headings now instead of bold text, so they get anchor links and appear in the README outline.

No functional change: `name` (`generic-http`), operations, parameters, and connection fields are unchanged from 3.0.0.

---

#### 3.0.0

##### Breaking changes

- **The connector's `name` has changed from `http` to `generic-http`.** The old name collided with the FortiSOAR namespace. FortiSOAR keys a connector by its `name`, so this installs as a *new* connector rather than upgrading the existing one:
  - The existing `http` connector configuration does **not** carry over, so re-create the configuration under `generic-http` after installing.
  - Any playbook step bound to the old `http` connector must be re-pointed at `generic-http`. Such steps fail rather than silently following the rename.
  - Uninstall the old `http` connector once every playbook has been migrated.
- The connector package directory is now `generic-http/` (was `http/`), and the release tarball is `connector-generic-http-<version>.tgz`. This also resolves the old directory shadowing Python's stdlib `http` module.

##### What's Changed

- No operation, parameter, or connection-field changes. Every action behaves exactly as in 2.1.0. This release is a rename only.

---

#### 2.1.0

##### What's Added

- **Typed configuration & operation params (pydantic v2).** The connector's configuration and every operation's `params` are now validated and normalized through pydantic models. Legacy shapes (JSON strings, `[{key, value}]` lists, string-y ints, the `'text'` body alias) are coerced into clean typed fields automatically, with no behavior change for existing playbooks, but invalid configs now fail fast with a clear validation message instead of a downstream `KeyError`.
- **`pydantic>=2.7` is now a runtime dependency** (see `requirements.txt`). The FortiSOAR 8.0 appliance runtime already ships pydantic v2; on 7.6.x it installs automatically when the connector is deployed.

##### What's Fixed

- Type annotations now use `Optional[X]`/`Union[X, Y]` (not PEP 604 `X | None`) in pydantic model fields, so the connector imports cleanly on the Python 3.9 appliance runtime (7.6.x). `from __future__ import annotations` does not defer pydantic field-resolution, so the union form is required.

##### Breaking changes

- None for existing configurations or playbooks. The 2.0.x connection-level fields and action parameters are unchanged; the pydantic layer is additive validation only.

---

#### The HTTP connector has been substantially expanded in version 2.0.0:

##### What's Added

- **Authentication Type configuration picklist** with conditional credential fields:
    - `None` (existing behavior)
    - `Basic` (username + password)
    - `Bearer Token`
    - `API Key Header` (configurable header name + masked value)
    - `API Key Query Param` (configurable param name + masked value)
    - `OAuth2 Client Credentials` (token URL + client ID + client secret + scope; access tokens are cached in-process keyed by `(token_url, client_id, scope)` and refreshed 30 seconds before expiry)
- **Per-action authentication override** on every action: if `Per-Call Auth Override` is set, that single call uses the supplied auth instead of the connection-level one. All matching credential fields are exposed.
- **Connection-level Default Custom Headers**: a JSON field whose contents are merged into every outgoing request. Per-action `Headers` win on collision.
- **Per-action knobs** added across all verb actions:
    - `Body Type` selector: `none` / `json` / `form` / `raw` / `multipart`.
    - `Timeout` override.
    - `Follow Redirects` toggle.
    - `Response Path`: pluck a sub-field from the response body via dot/bracket notation (e.g. `data.results[0].id`).
    - `Raw Response (binary-safe)`: return content as base64 instead of parsing.
- **Smart response parsing**: the connector now auto-detects the `Content-Type` and returns JSON as a parsed object, text/XML/HTML as a string, and binary content wrapped in a base64 envelope. Every response includes `status_code`, `headers`, and `body`.
- **Retry / backoff**: connection-level `Max Retries`, `Retry Backoff Factor`, and `Retry On Status` (defaults to `429,500,502,503,504`). Implemented with `urllib3`'s `Retry` and respects the `Retry-After` header.
- **Return On HTTP Error** toggle: when true (default), non-2xx responses are returned to the playbook so it can branch on `status_code`; when false, they raise.
- **New operation: HTTP Request (Any Method)**: a single freeform action with a method picklist, replacing the need to choose between seven verb-specific actions for ad-hoc calls.
- **New operation: HTTP Paginate**: walks paginated endpoints and concatenates results. Three modes:
    - `link_header`: RFC 5988 `next` rel link.
    - `next_url_path`: next URL plucked from a JSON path inside the response body.
    - `page_param`: bumps a numeric query parameter until the items list comes back empty.
    Returns `{items, pages_fetched, truncated}` with a configurable `Max Pages` cap and infinite-loop protection via a seen-URL set.
- **New operation: Fetch Records (Ingestion)**: calls a configured endpoint, optionally paginates, plucks records via a response path, and returns a flat list. Used by scheduled data ingestion.
- **Data ingestion support**: `ingestion_supported: true` with `scheduled` mode and an `ingestion_config_schema` covering fetch URL, method, response path, pagination mode, and pagination parameters. The `ingest_mapping_template` is intentionally minimal so playbooks can map fields per deployment.

##### What's Improved

- The Server URL is now optional, allowing the connector to be used purely with absolute URLs supplied per action.
- Health check now treats `401` / `403` / `404` responses as healthy (the server is reachable, even if the root URL requires auth).

#### Breaking changes

- The previous connection-level configuration only had `Server URL`, `Port`, and `Verify SSL`. Existing configurations continue to work unchanged: `Authentication Type` defaults to `None`, all new fields default to safe values, and the seven existing verb actions retain their original parameters with the new optional knobs added on top.

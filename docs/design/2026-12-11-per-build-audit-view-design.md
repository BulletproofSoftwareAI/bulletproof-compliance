# Per-build audit view (bp-audit): design

Status: draft, with the prototype in `src/bpc/audit/`. Every file:line below is at origin/main of the named BulletproofSoftwareAI repository on 2026-12-11: compliance `aeadfe2`, conductor-kernel `93f87d6`, conductor-dev `52e8d26`, governance-plugin `1dcc445`, validation-gate `0f2bee3`, authz-broker `9f2c655`, event-router `e20b8e7`, memory `f32b07e`, bulletproofsoftware `f8ad0a35`.

Goal: every prompt, tool call, decision and refusal of a build appears in one audit view, in order, and the trail is tamper-evident and exportable.

## 1. Decision in one paragraph

Every tool keeps its own trail and stamps three ids on each entry: `build_id`, `session_id` and, for tool steps, `tool_use_id`. Trails that keep no tamper evidence today adopt one shared format, **bp-chain v1** (§2): a SHA-256 hash chain over RFC 8785 canonical JSON, closed by RFC 6962 Merkle roots in C2SP signed checkpoints. That is the ledger compliance already ships, cut down to what a plugin needs. **bp-audit** reads whatever trails exist for one build, verifies each one, merges them by time and exports one hash-chained, optionally signed JSONL file plus a Markdown report. bp-audit lives in bulletproof-compliance (`bpc.audit`, command `bp-audit`), because compliance already owns the canonical encoder, the Merkle code, the signed-note checkpoints, DSSE and the offline verifier, and its base install needs only `cryptography` (`pyproject.toml:14-15`). The dashboard page and `bp audit <build-id>` are thin callers of it.

## 2. bp-chain v1: the hash-chain and checkpoint format every trail uses

This section is the contract for the trails without tamper evidence today: governance's `audit_events`, the validation gate's verdicts, the kernel's file sink and the event router's routing log. It reuses compliance's ledger mechanism (`src/bpc/core/record.py:74-91`, `canonical.py:1-14`, `merkle.py`, `note.py:1-15,68-72`) and invents nothing new.

### 2.1 Row

One JSON object per audited step. These fields are required (others may be added, all inside the hash):

| Field | Type | Meaning |
|---|---|---|
| `v` | int | `1` |
| `chain` | string | the trail's name: `governance`, `validation-gate`, `conductor-kernel`, `event-router` |
| `seq` | int | 1, 2, 3, … with no gaps, in append order |
| `ts` | string | UTC `YYYY-MM-DDTHH:MM:SS.ffffffZ` (exactly 6 fraction digits, so string order is time order; `bpc/core/timefmt.py:8-9`) |
| `build_id` | string or null | §3 |
| `session_id` | string or null | Claude Code's `session_id` from the hook payload |
| `tool_use_id` | string or null | from the PreToolUse or PostToolUse payload |
| `type` | string | the trail's event type (`policy_deny`, `gate_block`, …) |
| `prev_hash` | 64 hex | `hash` of row `seq-1`; for `seq` 1, 64 zeros |
| `hash` | 64 hex | `SHA-256("bp.chain.v1" ‖ 0x00 ‖ canonical(row without "hash"))` |

Rules:
- **Canonical JSON** is RFC 8785 restricted to objects, arrays, strings, true/false/null and integers within ±(2^53−1). Floats are refused, not coerced (carry them as decimal strings). Keys sort by UTF-16 code units. The stdlib-only reference is 60 lines: `bpc/core/canonical.py`. A plugin that must stay stdlib-only copies it together with the test vectors in §2.4.
- **No personal data or content inside the chain**, only what an auditor needs. Free text such as a prompt, a command or a claim goes in a separate payload store, and the row carries `payload_sha256` (compliance's salted `payload_commit`, `record.py:94-95`, is better where erasure matters). Erasing a payload then never breaks the chain, as compliance's DSR erasure already shows (`record.py:1-8`).
- **Append-only in storage.** In SQLite, add `BEFORE UPDATE` and `BEFORE DELETE` triggers that `RAISE(ABORT)`, as the broker does (`bulletproof-authz-broker src/aab/ledger.py:52-55`). The triggers are a second line of defence; the chain is what makes tampering detectable.
- **One writer at a time.** Compute `seq` and `prev_hash` inside the same `BEGIN IMMEDIATE` transaction as the insert.

### 2.2 Checkpoint

A checkpoint commits to rows `1..n`:
- `root` = RFC 6962 Merkle tree hash over `leaf_hash(bytes.fromhex(row.hash))` for rows `1..n` (`bpc/core/merkle.py:25-46`).
- It is a **C2SP signed note** (`bpc/core/note.py:3-10`):
  ```
  <origin>/chain/<chain>\n<n>\n<base64(root)>\ntime <ts>\n\n— <key name> <base64(4-byte key hash ‖ Ed25519 signature over the body)>\n
  ```
  It is signed with `sign_checkpoint` (`note.py:68-72`) and verified with `open_checkpoint` (`note.py:95-126`). The signer's **key name is `<origin>`**, the part of the note's origin before `/chain/`. This is the same convention compliance uses for its project checkpoints.
- Checkpoints are appended to `checkpoints.jsonl` as `{"kind":"chain","chain":"<chain>","size":n,"note":"<signed note>"}`.
- **When to checkpoint:** at Stop/SessionEnd, on export, and at least hourly while rows are being added.
- **Who signs, which decides how much it proves (§6):**
  - **Best:** anchor the root in the compliance ledger by sending an `audit.checkpoint` record `{chain, size, root}` through `bpc` (spooled and never blocking, `bpc/client/hooks.py:1-10`). bpcd's own signed checkpoints and witness then cover it. bpcd holds its signing key in its own container, not in the agent's reach.
  - **Without compliance:** sign locally with an Ed25519 key in the tool's data directory (0600). This proves integrity against later edits by someone without the key, and nothing more.
  - **Without `cryptography`:** write the unsigned root. The chain still detects edits, but it is not signed.

### 2.3 Verify and export

Each trail ships `<tool> audit verify` and `<tool> audit export --build <id>`. `verify` checks:
- `seq` is contiguous;
- each `prev_hash` matches the row before it;
- each `hash` recomputes;
- each checkpoint's signature and root;
- that no checkpoint shrinks;
- and it reports the rows after the last checkpoint as *unanchored* (a warning on a live trail, an error on an export). bp-audit cannot tell a live file from an export, so it labels those rows `chained` (never `verified`) and warns; `--chain-head` pins the end. This mirrors `bpc/core/verify.py:308-347` and `:421-523`.

`export` writes **one JSONL file for one chain**: the rows in `seq` order, then the checkpoint lines (`{"kind":"chain",…}`).
- **Scoped export:** a row that belongs to another build may be *elided* to `{"seq":n,"prev_hash":…,"hash":…,"elided":true}`. Its link and Merkle leaf still count, so the chain and the signed root stay checkable without revealing that build's content. An elided row cannot prove it was *not* part of this build, so the reader warns with the count and a full export settles it. An elided row's hash also cannot be recomputed, so nothing but a signed checkpoint binds the rows before it: a tool that elides must sign a checkpoint covering the elided rows, and the reader labels rows before an elided row that no verified checkpoint covers `unverified`. For the same reason an elided row past the last verified checkpoint could stand in for rows cut from the end, so `--chain-head` fails when one is there.
- **The reader is already built:** `bp-audit show <id> --chain FILE [--chain-key KEY]` (`src/bpc/audit/chain.py`). A tool can test its export against it today. Optional row fields it uses are `kind` (one of the timeline kinds in §4), `summary`, `outcome` and `attrs`.

### 2.4 Test vectors (computed with `bpc.core`, 2026-12-11)

Row 1 canonical bytes, then hash:
```
{"attrs":{"tool_name":"Bash"},"build_id":"c0ffee00-0000-4000-8000-00000000b11d","chain":"governance","outcome":"allow","prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","seq":1,"session_id":"4f1c2a9e-1111-4aaa-8bbb-000000000001","tool_use_id":null,"ts":"2026-12-11T06:34:00.500000Z","type":"policy_check","v":1}
84d7ed95a6e932eb945a489992a7ad9792c9f7af9774e5b8a79a70aa0ab1d4fd
```
Row 2:
```
{"attrs":{"rule":"no writes to .env","tool_name":"Write"},"build_id":"c0ffee00-0000-4000-8000-00000000b11d","chain":"governance","outcome":"deny","prev_hash":"84d7ed95a6e932eb945a489992a7ad9792c9f7af9774e5b8a79a70aa0ab1d4fd","seq":2,"session_id":"4f1c2a9e-1111-4aaa-8bbb-000000000001","tool_use_id":"toolu_02","ts":"2026-12-11T06:34:01.750000Z","type":"policy_deny","v":1}
462dc107a8d5435f8fb708177057ff59389e9dcf4598d04a36c4d62aa0ce9804
```
Merkle root over the two rows: `34cecccf43b3f3da7aec8657402808ed9c6eb32c4b407b6693c8b7b1dfbd6642`.

### 2.5 The trails that already have their own chain (unchanged)

- **compliance:** per-project hash chain, Merkle trees, C2SP checkpoints, a global log, a witness and RFC 3161 timestamps (`bpc/core/verify.py:1-40`).
- **authz-broker:** every record is Ed25519-signed and hash-chained, with the `sha256:` prefix, `GENESIS = sha256:0…` and the broker's own canonical form (`src/aab/ledger.py:1-17,97-98,157-213,396-416`).
- **memory:** `h1 = SHA-256(policy_version:JSON(request))`, `h2 = SHA-256(h1:hook_log:decision:ts)`, `prev_hash = SHA-256(previous h2)`, an Ed25519 signature over h2, then Merkle batches and optional Rekor (`packages/mcp-server/src/guardrail-proofs.ts:339-391,540-580`).

bp-audit verifies all three in their own formats. None of them needs to move to bp-chain.

**memory's preimages are ambiguous.** h1 and h2 join fields with `:`, so a `:` moved across a field boundary keeps every hash, signature and head intact. bp-audit closes the gap on read: the request must parse as a JSON object, the decision must be ALLOW, DENY or WARN, and the timestamp must be a time, or the trail fails. memory should hash an unambiguous preimage (canonical JSON of the fields, or length-prefixed fields) in its next proof version (T7).

**Truncation.** A chain alone cannot show that entries were cut from its end, and neither can its checkpoints when the newest ones are cut with the rows. For compliance, pass `--compliance-witness FILE`, a witness checkpoint of the global log; the verifier then catches a history rolled back, cut short or rewritten, and without one its `no_witness` warning shows. For the others, pass the expected head: `--chain-head <chain>=<hash>` (the newest row's hash, from the tool's `audit verify`), `--broker-head sha256:…` (the head `aab verify-ledger` reports) and `--memory-head <h2>` (the newest proof's h2, or the last proof under a Merkle batch root). Without one, the source carries a warning that a cut tail cannot be detected.

## 3. The build id, and how every tool stamps it

### 3.1 What a build is

A build is a conductor run when one exists, otherwise one Claude Code session. A run spans sessions (resume, compaction, subagents), so the id cannot just be the session id:

1. `BP_BUILD_ID` from the environment, when a CI job or the installer sets it.
2. else `governance.audit_session_id` from the nearest `conductor-state.json`, searching from `cwd` up to the git root. This is the conductor's run id: a uuid the schema requires (`bulletproof-conductor-dev schemas/conductor-state.schema.json:2211-2214,2239`), and the kernel already uses it as its audit id (`hooks/scripts/lib/audit_emitter.py:1763-1768`).
3. else the Claude Code `session_id` from the hook payload.

Every entry also keeps its `session_id`, so a build's view can list its sessions and a session's view can find its build. Ids match `[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}`. The ids come from the hook payload and the state file, never from model output.

### 3.2 Addition to events/v1 (event-router)

`POST /events` keeps `{category, type, payload, source, timestamp, correlation_id}` (`app/main.py:124-132`) and gains three optional top-level fields:
- `build_id`, `session_id` and `tool_use_id`: strings matching the pattern above.
- `correlation_id` keeps its meaning. The router's own hook already sets it to the session id (`runtime/hook-dispatch.py:184-187`), as does the validation gate (`completion_claim_gate.py:2713`).
- The router stores `build_id` as an indexed column of `routing_log` (`main.py:163-177`) and adds `GET /events?build_id=` beside `correlation_id` (`main.py:937-966`).
- `timestamp` must be RFC 3339 with an offset. The router records the time it receives the event separately and never overwrites the producer's time.

event-router owns the events/v1 schema text; this section is the addition it needs.

### 3.3 Per tool: what is recorded today, and what to add

| Tool | Records today (file:line) | Link today | Add |
|---|---|---|---|
| Claude Code hooks | payload: `session_id`, `cwd`, `hook_event_name`, `transcript_path`; Pre/PostToolUse add `tool_name`, `tool_input`, `tool_use_id` (used at compliance `bpc/client/hooks.py:102`) | session_id | the source of `session_id` and `tool_use_id` |
| compliance `bpc hook` | session start/stop and PostToolUse as `agent_session` / `agent_action`, tool name, repo-relative paths, salted command hash, no content (`bpc/client/hooks.py:77-103`) | `attrs.session_id`; tool_use_id only inside `idempotency_key` | `attrs.build_id`, `attrs.tool_use_id`; set `client_ts` (today none, so records carry the flush time; the server accepts `client_ts`, `server/app.py:58,439`); add UserPromptSubmit (length and sha256 only) and PostToolUseFailure |
| governance | `audit_events` in SQLite (`governance/lib/audit_bus.py:630-653`); "not tamper-evidence" (`:43-45`); needs PyYAML on the audit path (a clean-machine install writes no audit DB) | `audit_session_id` = Claude session_id (`hooks/session_start.py:47-56`, `hooks/pre_tool_check.py:81-82`) | bp-chain v1 (§2), `build_id` and `tool_use_id` columns, stdlib-only audit path, `governance audit verify` and `export` |
| validation-gate | one verdict file per judged stop, `<ts>_<sid8>.json` (`completion_claim_gate.py:2680-2687`); a `governance.gate_decision` event (`:2702-2714`) | session_id | `build_id`; append verdicts to a bp-chain `verdicts.jsonl` |
| conductor-kernel | an audit envelope per state transition, sent to syslog, http, file or "substrate" (`audit_emitter.py:299-311,424-433,680-722`) | `audit_session_id` (the run id) | `build_id` (= the run id) and `session_id`; the file sink as bp-chain. Fold its `audit-event v1` (`schemas/events/audit-event.schema.json:3-28`: `trace_id`, `parent_id`) into events/v1, with `trace_id` set to `build_id` |
| event-router | the `routing_log`, pruned by retention (`app/main.py:14-19,163-177`); the hook sends a 120-character prompt preview (`runtime/hook-dispatch.py:211-221`) | correlation_id = session_id | §3.2. Retention must not prune a build that has not been exported |
| authz-broker | a signed, chained decision record (`src/aab/engine.py:333-371`) | `principal.agent_instance` only; `Context` is strict (`models.py:64-71`) | optional `context.build_id` (signed into the record); PEPs (a2a-gateway, memory, AgentDR) pass it |
| memory | signed, chained guardrail proofs (`guardrail-proofs.ts:194-223`) | `session_id` is the server **process's** id (`index.ts:465`), so it cannot be linked to a build today | take `build_id` and `session_id` from the MCP request's `_meta` or from `BP_BUILD_ID`; publish where the public key is |
| dashboard (bphome) | sign-in and approval lines in `audit.log` (`home/bphome/audit.py:1-25`) | request id | approvals carry `build_id` when the request does |

## 4. Ordering and merge rule

1. **Within one trail, its own order is authoritative.** That is its `seq` or row order, which its chain fixes. bp-audit never reorders a trail to make the timeline look right. If a trail's timestamps go backwards against its own order, that is reported as a warning.
2. **Across trails, entries are sorted by** `(ts, kind rank, source, source_seq)`:
   - `ts` is normalised to UTC microseconds. bp-audit accepts `Z`, offsets, milliseconds, nanoseconds and the gate's compact `20261211T063402Z`, and refuses a time without a zone rather than guess it.
   - Kind rank only breaks exact ties: session, prompt, decision, refusal, tool_call, tool_result, verdict, phase, message, event, session_end.
3. **An entry without a usable time** takes the time of the entry before it in its own trail, so it keeps its place, and a warning says so.
4. **The presented order is fixed by the export's own chain** (§5). Each entry keeps `source` and `source_seq`, so an auditor can always go back to the trail's own order.
5. **Clock skew.** All trails on one machine share a clock. Services in containers use the host clock. A trail that stamps only its receive time (compliance today) is flagged, and the fix is `client_ts` (§3.3).

## 5. Export formats

**JSONL (`bp-audit.v1`).** One header line, one line per entry, one trailer line. Each line is canonical JSON with `hash = SHA-256("bp-audit.line.v1" ‖ 0x00 ‖ canonical(line without hash))`, and every line after the header carries `prev_hash`.
- **Header:** the ids, the generation time, whether the export is redacted, the weakest integrity, and every source with its location, status (`ok` / `absent` / `error`), integrity, entries matched and read, and warnings.
- **Entry:** `n`, `ts`, `source`, `source_seq`, `kind`, `summary`, `ref` (the trail's own id), `integrity`, `session_id`, `tool_use_id`, `attrs`.
- **Trailer:** `count`, `head`, `merkle_root` (RFC 6962 over the entry hashes) and, with `--sign-key`, a C2SP checkpoint with origin `bp-audit/<build id>`, extensions `time …` and `head …`, and signer name `bp-audit`.
- `bp-audit verify FILE [--key]` checks the canonical form, the chain, the count, the head, the Merkle root and the checkpoint. Editing, deleting, swapping, truncating or appending a line each fail it (tests below). Given `--key`, an export with no checkpoint fails too, so stripping the signature and re-sealing the lines is caught. Without a key it prints `CONSISTENT`, never `VERIFIED`: anyone can re-seal an edited copy, so an unsigned export proves only that it is self-consistent. An intact export that records a trail as failed or unreadable, or any entry labelled `failed`, also fails `verify`, as `show` did when it wrote it: a CI gate that runs `bp-audit verify` cannot pass a tampered build.

**Markdown report.** A sources table (status, integrity, matched/read, detail), warnings, then the timeline table: number, time, source, kind, what happened, session, tool use and integrity. Free-text cells (prompts, details, warnings) are written as inline code spans, with newlines folded, pipes escaped and backticks replaced, so a pipe, a link, an image or HTML in a prompt cannot break the table, render or fetch anything. Control characters (C0, DEL, C1) and bidirectional overrides from any trail become U+FFFD, so trail text cannot move the cursor, erase rows or reorder what a reviewer reads in a terminal.

**HTML.** The dashboard renders the same JSONL (§7). A standalone HTML report is a later task; the Markdown already renders in any viewer.

**Redaction.** `--redact` replaces prompts, commands, reasons, claim excerpts and resource ids with their SHA-256 and drops file paths (keeping their count), for sharing outside the team. Without it, prompts are clipped to 200 characters and commands to 140.

**SLSA attestation (task T10).** The export is wrapped as an in-toto Statement in a DSSE envelope using compliance's existing `dsse_sign` (`bpc/core/signing.py:441-450`):
- predicate type `https://bulletproofsoftware.ai/attestations/build-audit/v1`;
- subject: the build's artifact digests;
- predicate: the export's head, Merkle root and source summary.

## 6. Tamper evidence, and how it meets SLSA Build L2 and NIST SSDF

**Integrity labels.** Every entry says how far it can be trusted:
- **verified:** a pinned key's signature or signed checkpoint covers it (compliance with `--compliance-anchor`, the broker with its did:key, memory with its public key);
- **chained:** its hash chain is intact but nothing pinned signs it;
- **unverified:** the trail keeps no tamper evidence (governance, the gate, the kernel file sink, the event router, the transcript, until §2 lands);
- **failed:** the trail's chain or signatures did not verify.

The view's weakest label is shown in its header. A failed trail exits 1.

**The threat that matters.** The agent runs as the user, so anything it can write it can rewrite, chain included. A chain signed with a key the agent can read proves only that no one changed the trail *after* the signature. The real control is that the checkpoint is signed somewhere the agent cannot reach:
- bpcd in its own container, with the witness repo and TSA tokens (`bpc/core/verify.py:12-23`);
- or the CI platform's OIDC identity through `action/ingest`.

So §2.2's "best" path, anchoring each trail's root in compliance, is the one the acceptance row needs. Local signing is the fallback.

**SLSA v1.0 Build L2** (provenance exists, generated and signed by a hosted build platform):
- The artifact build runs on CI (GitHub Actions), which signs the provenance. That is unchanged and is where L2 is earned.
- The audit view joins it in two ways:
  - (a) `build_id` is set from the CI run (`BP_BUILD_ID`) and appears in the provenance as `runDetails.metadata.invocationId`;
  - (b) the bp-audit export's digest goes into `runDetails.byproducts`, and the export is anchored in compliance by an `audit.export` record.
- The agent steps that produced the source are then bound to the artifact's signed provenance.
- **What is not claimed:** an agent session on a developer laptop is not a hosted build platform. Its trail is evidence about how the source was produced, not SLSA build provenance.

**NIST SSDF (SP 800-218; task text from compliance's own catalog `src/bpc/controls/catalogs/nist/NIST_SP800-218_ver1_catalog.json`):**

| Task | How this design meets it |
|---|---|
| PO.3.3 "Configure tools to generate artifacts of their support of secure software development practices" | every tool writes a chained, build-stamped trail; bp-audit is the one artifact per build |
| PO.3.2 "Follow recommended security practices to deploy, operate, and maintain tools and toolchains" | append-only storage, keys 0600 outside the project, signer outside the agent's reach |
| PS.1.1 least-privilege storage | trails and keys live in each tool's data directory, not in the repo the agent edits; bp-audit opens SQLite with `mode=ro` |
| PS.2.1 "Make software integrity verification information available to software acquirers" | signed export plus `bp-audit verify` and `bpc verify` run offline with only a pinned public key |
| PS.3.1 "Securely archive … integrity verification information, provenance data … for each software release" | the export is anchored in the compliance ledger and archived with its bundle (witnessed, TSA-timestamped) |
| PS.3.2 "Collect, safeguard, maintain, and share provenance data for all components of each software release" | the export digest sits in the SLSA provenance byproducts (T10) |

## 7. Where the view lives

- **Library and CLI:** `bpc.audit` in bulletproof-compliance; command `bp-audit show <id> [--session SID] [sources…] [--discover] [--jsonl F] [--markdown F] [--sign-key PEM] [--redact]` and `bp-audit verify F [--key K]`. It is read-only towards every trail.
- **`bp audit <build-id>`:** the installer's `bp` wrapper (`bulletproofsoftware images/init/rootfs/opt/bp/bin/bp`) gains an `audit` verb that runs `bp-audit show --discover` with the stack's trail locations filled in (compliance bundle from `bpcd export`, the broker export, the router's `GET /events?build_id=`).
- **Dashboard:** bphome gets `/audit/<build_id>`. It runs `bp-audit show --json` server-side and renders:
  - the sources panel, using the dashboard's grey "Not installed" light for absent sources;
  - the timeline, filterable by kind;
  - download buttons for the JSONL and the Markdown.

  The page is read-only and admin-only, like approvals.
- **Compliance portal:** the auditor workspace (`server/portal_audit.py`) links each `audit.export` record to its export.

## 8. Degrade behaviour

| Situation | Behaviour |
|---|---|
| a tool is not installed or not given | listed as `absent` ("not given", or "not found" in a place `--discover` looked), not an error; the view is built from the rest |
| a trail named on the command line is missing | `error`; exit 1, because asked-for and gone is not the same as not installed |
| a trail was given (or discovered) but cannot be read (corrupt database, bad JSON) | `error` with the reason; the others still show; exit 1, because a trail that cannot be read cannot be verified |
| a trail's chain or signature fails | its entries are labelled `failed`; exit code 1 |
| a trail has a chain but no key was given | `chained`, not `verified`; the detail says which key to pass |
| compliance has records after its last checkpoint | those entries are `chained`; a warning gives the count |
| a broker or memory trail with no expected head | verified as far as it goes; a warning says a cut tail cannot be detected |
| a bp-chain export with elided rows | a warning gives the count; rows before an elided row are `verified` only under a verified checkpoint, otherwise `unverified` |
| a line in an unchained trail (kernel file, transcript) is not JSON | skipped; a warning gives the count (the trail is `unverified` either way) |
| trail content that cannot be encoded (a lone surrogate) | replaced with U+FFFD; never a traceback |
| a bp-chain key is given but no checkpoint it signed covers any row | `failed` (checkpoints stripped?); exit 1 |
| `--chain-head` names a chain no export had rows of (emptied, fully elided, misnamed) | `error`; exit 1, never a head silently unused |
| `--broker-head`, `--memory-head` or `--compliance-witness` is given but that trail was not read (deleted, or not found by `--discover`) | `error`; exit 1: the operator asked for an end check, so the trail is not merely absent |
| `--jsonl` or `--markdown` would write into a directory that holds a trail (as named or as resolved), or under a trail directory | refused before anything is written; exit 2. Compared by directory identity, so no spelling, case, Unicode form, `..` or link reaches a trail or the -wal, -shm and -journal files SQLite keeps beside the real database. The output must not be a symlink or an existing file with other hard links, and it is opened with O_NOFOLLOW |
| a memory proof whose fields are not what the engine writes (request not a JSON object, unknown decision, timestamp not a time) | `failed`; exit 1 (a moved field boundary) |
| a memory proof whose request does not hash to its h1 | `failed`; exit 1, since the tool name, session or build shown would not be the one proven |
| a compliance bundle leaves out projects in the global log | `failed`; exit 1, since a dropped project could hold this build's records. `--compliance-allow-partial` accepts a bundle scoped on purpose and keeps a warning |
| nothing matches | exit 3 with "no entries matched" |
| a bad id or key | exit 2 before anything is read |
| only Claude Code is present | the transcript alone gives prompts, tool calls, results and hook refusals, all labelled `unverified` |

**Discover** reads the trails that have a fixed default:
- governance's `audit.db`: `GOVERNANCE_AUDIT_DB`, `GOVERNANCE_DATA_DIR`, `~/.claude/plugins/data/governance-*/`, `~/.claude/governance/` (`governance/lib/paths.py:9-25`);
- the gate's verdict directory (`completion_claim_gate.py:228-232`);
- memory's proofs (`PROOF_DB_PATH` or `PROOF_STATE_DIR`, `proof-config.ts:1-16`);
- `~/.claude/projects/*/<session>.jsonl`.

Services are read only when given.

## 9. Prototype (this PR)

- **Code:** `src/bpc/audit/` (`model.py`, `keys.py`, `sources.py`, `chain.py`, `timeline.py`, `cli.py`); entry point `bp-audit`; no new dependency.
- **Tests:** `tests/audit/`, 111 tests over fixture trails, including the §2.4 vectors and a bp-chain reader suite (`test_chain.py`).
  - The broker export and memory proofs were made by **those tools' own code**: `fixtures/generate_broker_fixture.py` uses `aab.ledger.Ledger`, and `generate_memory_fixture.mjs` uses memory's `GuardrailProofEngine`. A passing verification is therefore cross-implementation evidence, not self-agreement.
  - The governance and memory SQLite schemas are copied verbatim from their sources.
  - The compliance bundle is written with `bpc hook`'s own `record_for` and the real `Ledger`.
- **Covered:**
  - the full 20-step order;
  - no leak from another session;
  - edit, delete and wrong-key attacks on the broker, memory and the ledger;
  - absent and corrupt trails;
  - discover;
  - read-only: the bytes and the directory listing are unchanged after a run;
  - redaction;
  - export verification, including edit, delete, swap, truncate, append and a resealed edit;
  - signed checkpoints;
  - Markdown escaping, including links and images kept inert in code spans;
  - head checks that catch entries cut from the end of the broker and memory trails;
  - an export whose checkpoint was stripped and lines re-sealed is refused when a key is given;
  - hostile export headers and non-string ids fail cleanly rather than crash;
  - an edited memory request, a project dropped from a bundle, a named trail that is missing and a chain with its checkpoints stripped all exit 1;
  - a signed export of a failed trail fails `verify`; terminal escapes and bidi overrides never reach stdout, stderr or `--json`; a lone surrogate, a binary key file, an encrypted signing key, a key on an unsupported curve or an out-of-range time never gives a traceback;
  - bp-chain rows cut from the end with their checkpoint are caught with `--chain-head`, and warned about without it; an older compliance bundle is caught with `--compliance-witness`;
  - every key format.
- **Live check:** `bp-audit show <a real session id> --discover --redact` read a real 31,269-line transcript: 3,200 entries for that session, 121 refusals, and the export verified.
- **Limits:**
  - The transcript format is Claude Code's, not a published contract. Its reader is a bridge until hooks write bp-chain rows.
  - The broker's `context.build_id` and memory's `build_id` are read when present but are not produced yet (T6, T7).

## 10. Tasks for parallel agents

Each task is one repo, independent of the others, testable alone against §2 and §3:

| Id | Repo | Task | Done when |
|---|---|---|---|
| T1 | governance-plugin | bp-chain v1 rows and triggers in `audit_events`, stdlib-only audit path (no PyYAML), `build_id`/`tool_use_id` columns, checkpoints, `governance audit verify` and `export --build` | §2.4 vectors pass; a tamper test fails verify; bp-audit reads the export as `verified` or `chained` |
| T2 | event-router | events/v1 `build_id`, `session_id`, `tool_use_id`; indexed column; `GET /events?build_id=`; retention keeps unexported builds | contract test plus a consumer test |
| T3 | compliance | `bpc hook`: `build_id` resolution (§3.1), `tool_use_id` attr, `client_ts`, UserPromptSubmit (hash and length), PostToolUseFailure; `audit.checkpoint` and `audit.export` record types | hook unit tests; an end-to-end test from session to bundle to bp-audit |
| T4 | conductor-kernel and conductor-dev | stamp `build_id` = `governance.audit_session_id` and `session_id` on every audit record; the file sink as bp-chain; export `BP_BUILD_ID` to subagents | kernel tests; bp-audit shows phase and gate rows under the build |
| T5 | validation-gate | `build_id` in verdicts; bp-chain `verdicts.jsonl`; the event carries `build_id` | gate tests; tamper test |
| T6 | authz-broker | optional `context.build_id` in `/v1/decide`, signed into the record; PEP clients forward it; publish test vectors | broker tests; bp-audit matches on it |
| T7 | memory | proofs carry `build_id` and `session_id` from MCP `_meta` or `BP_BUILD_ID`, not the process id (`index.ts:465`); a proof version with an unambiguous h1/h2 preimage (§2.5) | proof tests; bp-audit matches a build |
| T8 | bulletproofsoftware (dashboard) | `/audit/<build_id>` page and the `bp audit` verb; grey "Not installed" for absent sources | container test with two trails present and the rest absent |
| T9 | installer first-run test | the `live-audit-view` check runs `bp audit <id>` after the simulated session and asserts prompt, call, decision and refusal rows | the first-run "Track every step" and "Auditable output" rows pass |
| T10 | compliance and the shared `.github` workflow | DSSE in-toto export attestation; the export digest in SLSA provenance byproducts; `BP_BUILD_ID` set from the CI run | verify with `bpc verify` plus `bp-audit verify` |

## 11. Status

- Prototype: this repository, `src/bpc/audit/`.

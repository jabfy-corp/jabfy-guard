# Architecture and trust boundary

## Responsibilities

- `models.py`: strict input/output contracts, no unknown fields or numeric coercion.
- `engine.py`: deterministic evaluation, no execution or storage.
- `validation.py`: small scalar capability/constraint language, not arbitrary JSON Schema.
- `policies.py`: trusted local JSON configuration and exact scope matching.
- `risk.py`: conservative action/domain risk catalog.
- `dispatch.py`: `dispatch_if_allowed`, the only path from a decision to a caller's sender.
- `fortress.py`: Fortress Mode safe actions, excluded domains, stateless `should_enter_fortress`.
- `audit.py`: redacted `AuditRecord` and canonical `command_digest`; no storage.

There are no plugins, HTTP server, LLM calls, transport addresses or device secrets.
`tests/test_no_execution_path.py` enforces this: package modules may import only
`hashlib`, `json`, `math`, `pathlib`, `typing` and `pydantic`, never call `eval`/`exec`/`open`-style
builtins, the AI-facing `Command` has no authority field, and a `Decision` is frozen
data. The Guard therefore offers no AI-to-execution path of its own; the path through
Core and Bus is closed by their admission checks, which this package cannot test.
Policy IDs are unique within a versioned set. Updating a configuration should assign
a new version; the operator owns version management. Versions are not signatures.

## Trusted inputs

Only the command is untrusted user/LLM input. The host must authenticate the actor,
resolve home-scoped roles and build context from a registered capability catalog.
Do not promote arbitrary IoT advertisements to authorized capabilities. Device
labels and prompts are not executable policies. Context and policies must not come
from the request body. A fabricated context can fool the library: it is not an
authentication system or a sandbox for compromised host code.

The engine revalidates models, including nested mutable data, and reads snapshots.
The caller must avoid concurrent mutation while taking those snapshots. No models
are retained or modified by the engine. Requests and catalogs need size limits at
the API boundary; this in-process library is not an untrusted JSON transport parser.

## Evaluation

Validate inputs; check home, freshness and security mode (`restricted` blocks every
command, `fortress` keeps only `turn_off` and `lock`, never on an `alarm` device,
code `FORTRESS_MODE`, checked once the device is resolved); resolve device/action;
validate exact capability parameters; classify risk; apply explicit denies; block
sensitive actions; require allow policies; enforce all their constraints and rates;
then, if a scoped allow rule sets `require_confirmation`, require a confirmation.
No policy can override a capability violation, restricted or Fortress mode, or
sensitive-action block.

## Confirmation of critical actions

A policy marks an action as needing confirmation with `require_confirmation: true`.
Without a confirmation in the trusted context, the result is status `confirm`, code
`CONFIRMATION_REQUIRED`, which is not `allow`: callers that dispatch only on `allow`
block it unchanged. The server asks the authenticated user, then evaluates the same
command again with `context.confirmation` = request ID, `command_digest(command)` and
the confirmation time. It passes only if all three match and the confirmation is no
older than `max_age_seconds` (60 by default); otherwise `INVALID_CONFIRMATION`. The
command itself cannot carry a confirmation. Confirmation is an extra step after every
other check: it never lifts a sensitive-action block, Fortress Mode or a deny rule.

Deny rules can be conditional on parameters. Their scope must match before their
parameter conditions are considered. Allow constraints are cumulative across scoped
rules: this intentionally favors refusal over alternative permissive grants.

## Bus integration contract

V0.0.1 implements this path for virtual homes: `sim.dashboard.guard.HomeGuard`
builds trusted contracts and is installed as the Bus verification authorizer.
The executor consumes a one-use admission bound to the exact approved payload.
This is an in-process boundary, not protection against compromised Python code.
Physical-device integration remains separate. High-risk simulation exceptions require
both trusted simulation context and explicit policy permission; critical risk is never exempt.

1. Keep the existing BusMessage wire contract. A Bus-owned adapter maps logical
   home/device/action/parameters into Guard contracts, with explicit tested ID mappings.
   Guard does not import the Bus; only the Bus depends on Guard.
2. Build authenticated context from the registry, not message trust labels. Keep
   simulation and physical-device policy sets isolated.
3. Replace the Bus's duplicated policy/risk decision with this evaluator. Preserve
   Core's early shape validation; it is not final authorization. Existing implicit
   low-risk permissions must become explicit rules or be denied.
4. Serialize evaluation, rate reservation and execution admission. On stale device
   state/configuration, re-evaluate. Freshness bounds alone do not solve races.
5. Persist a redacted decision record before dispatch. Audit failure, Guard exception
   or any non-allow result blocks dispatch. Record execution outcome separately using
   the correlation ID. Do not log secrets or entire model prompts.
   `audit_record(command, decision, evaluated_at=now)` prepares that record: request ID,
   status, code, reason, risk, policy version and IDs, target home/device/action, the
   SHA-256 digest of the canonical command and the evaluation time. Parameter values
   are left out; the digest binds the record to them. The Bus writes the record; the
   Guard does not. An unusable decision or clock raises, which must block dispatch.
   `dispatch_if_allowed(decision, send)` is the gate for this step: it calls `send`
   only for a `Decision` instance whose status is `allow`, and returns `None` without
   calling it for every refusal or for a look-alike value such as `{"status": "allow"}`.
   It does not prove authenticity: any in-process code can build `Decision(status="allow")`.
6. Only the trusted execution coordinator can admit an approved command. Never accept
   a client-supplied `allow` result or rely on a forgeable `command.approved` label.
   Authenticate boundaries and bind admission to the exact command, with expiry and
   replay prevention when authorization crosses processes.

Keep existing Bus bypass defenses until stronger admission checks have tests. Migration
must be a separate change, with regression tests for manual controls and AI proposals.

## Repository secrets

The package holds no credentials. CI runs gitleaks (pinned release, checksum verified)
over the full git history, and `tests/test_no_secrets.py` scans tracked files for key
patterns and `.env` files. Both are pattern-based: they catch common leaks, not every
possible secret format.

## V1 limits

Confirmation is opt-in per policy: existing policy sets, including the virtual-home
adapter's, still allow their actions without one until a rule sets `require_confirmation`.
The Guard does not store confirmations: making one single-use (replay store) and
authenticating the user who confirms belong to the caller. No persistent counters,
schedule rules, multi-command atomicity, text moderation, replay store or authentication.
Fortress Mode is a context mode set by the caller. `should_enter_fortress(recent_denials,
threshold=5)` is stateless: the caller counts recent denials, keeps the current mode and
decides when to leave Fortress; unusable signals answer "enter". Fortress narrows, never
widens: `lock` on a lock device stays high risk, so outside trusted simulation it is still
blocked by the sensitive-action rule. An `alarm` device is refused in Fortress for every
action, even in trusted simulation: turning an alarm off lowers protection. The virtual-home adapter accepts only `normal` and
`restricted` today; using Fortress there is a separate change in that repository.
`dispatch_if_allowed` is in-process: it proves a refusal executes nothing only where
the caller routes dispatch through it; the current Bus still uses its own check.
Single-command decisions do not guarantee a batch executes atomically. Hardware may fail
after approval; physical effects cannot generally be rolled back.

There is no persistent audit in this package: it prepares the record and the Bus audit
journal stores it, instead of a competing journal. A digest of a low-entropy parameter
(for example a short PIN) can be guessed by trying values: the journal is not public.
The integrated virtual-home stack uses that journal, but this package alone does not
protect real hardware. Automated tests are not a production security certification. A compromised host process can bypass a Python library.

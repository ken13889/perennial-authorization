# Requirement traceability

The six implementation phases are implemented in the independent source distribution.
The original numbered specifications are retained in `docs/specification/`; the frozen
cross-project integration document is `docs/INTEGRATION.md`. Validation status and
environment-specific limits are recorded separately in `docs/validation.md`.

| Phase | Implementation | Main verification |
|---|---|---|
| 0 — contracts/policy | Lightweight contracts distribution, unchanged interop source, schemas/fixtures; identity, typed registry, bounded deterministic policies, resource/project bindings | `test_wire_contract.py`, `test_authorization_contracts.py`, `test_core_service.py` |
| 1 — local durable review | SQLAlchemy persistence, migrations, null deadlines, decision CAS, canonical detail, evidence reader/pins, API/CLI/console, holds and explicit retention release | `test_core_service.py`, `test_api.py`, `test_cli.py`, `test_workers.py` |
| 2 — claims/host effects | Single attempt claims, fresh grants/revisions/evidence, start fence, immutable outcomes, uncertain recovery, shared `OperationGuard` | `test_harness_guard.py`, core race/claim/reconciliation cases |
| 3 — Perennial | Durable hooks and links, real public SDK scopes, leased resolution, exact immutable profiles, actual handler guards, accepted-job completion | `test_perennial_adapter.py`; three runnable SDK demos |
| 4 — AAP/withHuman | Strict pinned official HTTP contract, finite-only capabilities, stable mappings/consume, signatures/inbox, polling/backoff/holds, cancellation recovery | `test_aap_provider.py`, `test_aap_webhooks.py`, offline finite demo; live external gate remains explicit |
| 5 — observer/release | Contract-only observer client, generic promotion demo, isolated fake Harness, OpenAPI, locked dependencies, built wheels/sdists, operational and restoration docs | `test_api.py`, `observer_promotion_demo.py`, release/wheel checks |

## Required failure scenarios

| Specification scenario | Concrete implementation/test evidence |
|---|---|
| Forged owner/role/reviewer | Transport identity matching, credential ceilings and current-grant reload; `test_actor_owner_role_cannot_be_forged`, HTTP forgery tests |
| Same key, different bytes | Retained canonical digest plus owner/request/key uniqueness; `test_idempotency_freezes_deep_payload_and_audits_conflict` |
| Preview differs from action | Detail is decoded from retained canonical bytes; HTTP test compares canonical bytes and digest; evidence reader verifies bytes separately |
| Concurrent approve/deny | Owner transaction fence and first terminal CAS; `test_concurrent_approve_deny_has_one_immutable_winner` |
| Local clock advances a year | No null-deadline expiration branch; core restart/year test and real SDK 366-day test |
| Unlimited AAP selection | Capability error before upstream submission; core and provider tests |
| Decision before SDK defer | Retained resolution intent and public unknown-authorization retry; `test_early_decision_retries_until_sdk_commits_defer` |
| Hook commit then failure | Immutable orphan classification through public SDK events; corresponding actual SDK test |
| SDK resolution ack lost | Same decision replay and duplicate receipt; `test_resolution_ack_loss_replays_same_sdk_decision` |
| SDK cancelled before review | `late_ignored`, no resurrection; actual SDK cancellation test |
| Grant revoked after stored allow | Guard on actual handler; `test_revocation_after_stored_sdk_allow_blocks_actual_handler` |
| AAP expired before dispatch | Current `execution_not_after` and provider fetch at start; consumed-expiry tests |
| Consume response lost | Durable same attempt/key; guard executes zero effects until confirmed; provider tests |
| Two dispatchers | Unique action claim plus start CAS; concurrent core and Harness tests |
| Effect acknowledgement lost | Uncertain receipt/unresolved start; read-only host inspection and proof-backed reconciliation; Harness tests |
| Callback altered | Exact raw-byte HMAC, size/timestamp checks; webhook mutation matrix |
| Duplicate/stale callback | Atomic inbox/outbox dedup or replay refusal; durable notification tests |
| Wrong owner/instance/registration | Trusted route mapping and upstream identity binding; webhook/provider tests |
| Reviewer edits arguments | No edit operation; changed proposal conflicts and needs new ID/digest; core and HTTP tests |
| Candidate/report/target change | Canonical candidate binding, digest-verified evidence and host target CAS; wire, evidence and host tests |
| Pending evidence removed | Pin ledger plus digest/current evidence verification; pin integrity and explicit release tests |
| Provider outage | Persisted pending state, technical retry/hold, fresh provider gate before dispatch; outage tests |
| Policy raises | Safe failure without allow; `test_policy_exception_fails_closed` |
| Trial/observer targets production | Exact resource/project grants and production review requirements; project and mandatory production review tests |
| SDK/profile semantics change | Tool binding in SDK version plus immutable partition/profile link; changed tool binding tests |

## Additional integration hardening

- Authenticated administrative changes serialize with principal revocation.
- Callback route IDs are globally unique and cannot be reassigned across owners.
- Repeated security-sensitive HTTP headers are rejected; webhook headers retain
  duplicates for signature verification rather than collapsing into a dictionary.
- Opaque identifiers with slashes and dot segments are safely encoded by clients and
  preserved by API routing, including review URLs and CLI cancellation.
- Provider polling respects durable `Retry-After`, including values longer than normal
  backoff; a permanent polling hold requires an authenticated operator retry.
- Cancellation before, during or after uncertain provider creation reconciles the same
  upstream request and never resurrects a cancelled local action.
- Release tombstones prevent stale evidence acquisition from undoing explicit retention
  release; pending/unresolved work is ineligible for release.
- HTTP metrics are scoped to the administrator's owner, without high-cardinality labels.
- The API serves local reviews when an external secret/configuration is unavailable.

## External acceptance boundaries

The PostgreSQL tests are delivered with a disposable database gate and isolated schemas.
They are not replaced by SQLite tests; `docs/validation.md` reports the environmental
reason they could not execute here. AAP MockTransport tests validate the supplied official
contract, not a live withHuman release. Harness was supplied as a plan, so its production
operation core remains a Protocol integration point with an explicit fake executor.
The observer counterpart is contract-only. Actual host effects, external notifications,
production activation, live model calls and real deployment were not executed.

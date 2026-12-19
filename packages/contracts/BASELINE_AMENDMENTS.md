# Coordinated interop baseline amendments

The frozen `INTEROP_BASELINE.json` is the shared handoff manifest. This file records every
amendment so verification is explicit rather than silent. Wire golden bytes and `interop_v1.py`
semantics are unchanged.

## 1.0.0 namespaced packaging (audit AUTH-001)

`contracts/authorization_api_v1.py` was changed only to import the sibling contract module with a
relative import (`.interop_v1`) so the authoritative distribution exports the namespaced package
`perennial_authorization_contracts`. No model, field, default or JSON shape changed.

| Entry | Frozen handoff | Authorization 1.0.0 | Reason |
|---|---|---|---|
| `contracts/authorization_api_v1.py` | `ac2530f2970d3ab5954e985f55c5084b23f582fabb81774050c06d2fdd78bfca` | `cb4623b8ea74a11a96cd799dcdb581abd0a37a7fb9be88e2d2ba23730a3c83f1` | Relative import inside the namespaced package; replaces the unshippable top-level layout. |

## 1.1.0 dispatch phase and bounded review pages (audit AUTH-002/AUTH-004)

The authoritative contracts artifact is now `perennial-authorization-contracts==1.1.0`.
`authorization_api_v1.py` adds two models without altering existing wire models:

- `DispatchStartReceipt` — typed `request_id`, `execution_id`, `action_sha256`, `dispatch_fence`,
  `started_at` acknowledgement of the durable effect-start intent.
- `ActionPage` — bounded `items`, opaque owner/epoch/filter-bound `next_cursor`, and `scanned`
  count for the reviewer queue.

`docs/INTEGRATION.md` now documents `/dispatch`, bounded `/v1/reviews` continuation, the single
trusted host-adapter ownership of dispatch, and requester/executor transport separation.

| Entry | 1.0.0 value | 1.1.0 value | Reason |
|---|---|---|---|
| `contracts/authorization_api_v1.py` | `cb4623b8ea74a11a96cd799dcdb581abd0a37a7fb9be88e2d2ba23730a3c83f1` | `38701766f09ada710577d5627ed577588fc927922c96bbdedcc5326c0a0bf9b2` | Added typed dispatch/pagination receipts; existing models untouched. |
| `INTEGRATION.md` | `416dc66cb688b6b8eef0e683a4123f7494582388f46f6fe800e559659c1467a1` | `0844545031e06c6667c055b7ebec48d9a485e889075aba3bc57faccf0159c216` | Joint protocol amendment for `/dispatch` and bounded queue continuation. |

`contracts/interop_v1.py`, `examples/action.json` and `examples/wire_golden.json` are unchanged.
`scripts/verify_release.py` now verifies every declared entry and rejects any manifest/path gap.

## 1.2.0 recovery and public execution protocols (continuation CONT-001/003/004/005)

The authoritative artifact is now `perennial-authorization-contracts==1.2.0`.

- `DispatchStartReceipt.dispatch_fence` now requires `min_length=1`; an empty fence was
  never a valid start receipt.
- `ApprovalProvider` is documented as review-only. New `EffectExecutionProvider` and
  `ReconciliationProvider` protocols publish the full executable and recovery surfaces,
  each taking the resolved request ID explicitly.
- JSON Schemas for `ActionPage` and `DispatchStartReceipt` are generated and shipped, and
  every shipped schema is checked for model parity at release verification.
- `docs/INTEGRATION.md` documents operator recovery, the empty-page cursor distinction, and
  the provider protocol split.

| Entry | 1.1.0 value | 1.2.0 value | Reason |
|---|---|---|---|
| `contracts/authorization_api_v1.py` | `38701766f09ada710577d5627ed577588fc927922c96bbdedcc5326c0a0bf9b2` | `41dd56a0c773aff86c3acfe04b407caf967ea30c863b6580e002dafd5b670234` | Non-empty fence plus documented execution/recovery protocols; existing models unchanged. |
| `INTEGRATION.md` | `0844545031e06c6667c055b7ebec48d9a485e889075aba3bc57faccf0159c216` | `d2dee5914fa9eb4f2e3bcd1a2e67e857c603486fc2b1b2cbc7f99e9e040f267b` | Joint protocol amendment for operator recovery and provider surfaces. |

## 1.2.0 project rename

The SDK and its companion projects are renamed from Continuum to Perennial; only project
names in the integration guide and two field descriptions change. The wire contract is unchanged.

| Entry | Previous value | New value | Reason |
|---|---|---|---|
| `INTEGRATION.md` | `d2dee5914fa9eb4f2e3bcd1a2e67e857c603486fc2b1b2cbc7f99e9e040f267b` | `7d309d82021d1388eb386cfd629fe9f1bd58fd4bf700f53896baf9004c16b010` | Project and package names renamed to Perennial. |
| `contracts/interop_v1.py` | `f16ab9c7b1271c7754f81a1de8280c1b7d879b333196ea9662deba7df89dafa1` | `fab9f86a84433359f247d1fef68ef656f647e322c4860d4696a2af92535c39c1` | Field descriptions name Perennial; models and wire bytes unchanged. |

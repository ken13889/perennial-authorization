# Host evidence reader and review-link integration

This page documents the existing public interfaces a host application must wire when
it embeds the authorization service. It is deliberately a host-boundary document: the
authorization service authorizes the read, but the trusted host owns the durable artifact
store and the actual bytes.

The interfaces in this document are unchanged in authorization 1.2.2. No new wire field,
route, provider, or contracts release is required for the 2026-11-16 findings lane.

## Evidence reader contract

The service consumes an optional host implementation of `reviews.evidence.EvidenceReader`:

```python
class EvidenceReader(Protocol):
    async def read_evidence(
        self,
        principal: Principal,
        action: ActionEnvelope,
        artifact: ArtifactRef,
        *,
        max_bytes: int,
    ) -> bytes:
        """Authorize this principal and return the exact pinned bytes within the limit."""
```

The callback is reached only after the service has resolved the caller
(`GET /v1/actions/{request_id}/detail` semantics) and matched the requested
`artifact_id` against the immutable `action.evidence` tuple. The host still must:

1. Reload or otherwise verify the caller's **current** owner, principal, permissions,
   disabled/revocation state and reviewer/executor applicability. A token that was
   valid when the page opened is not sufficient evidence that the read is still allowed.
2. Require `principal.owner_id == action.actor.owner_id`.
3. Require the `artifact.artifact_id` to be present in that exact `action.evidence`
   tuple. Never look up an artifact by a client-supplied path or by an ID that is only
   known to another action.
4. Read only the exact durable bytes for the tuple
   `(owner_id, artifact.artifact_id, artifact.sha256, artifact.byte_size)`. Never read
   the working tree, execute, unpack, decompress or otherwise transform the artifact.
5. Return a `bytes` value within `max_bytes`. A host-side size check is recommended;
   the service independently rejects a returned body whose length or SHA-256 differs
   from the pin.
6. Raise `AuthorizationError` for expected authorization and availability failures.
   Other exceptions are converted to a safe, retryable `503` by the service.

Implement the callback with `async def`; the service awaits it. A host that inherits a
memory-only reference implementation must override `read_evidence` to use its durable
artifact store. Wiring only the HTTP proxy is not sufficient.

### Minimal implementation shape

```python
from perennial_authorization.errors import AuthorizationError, forbidden

class ArtifactStoreHost:
    async def read_evidence(self, principal, action, artifact, *, max_bytes):
        await self.authorize_current_permission(principal, action, "read")
        if principal.owner_id != action.actor.owner_id:
            raise forbidden()
        if artifact.artifact_id not in {ref.artifact_id for ref in action.evidence}:
            raise AuthorizationError(
                "not_found", "Evidence is not bound to this action.", status_code=404
            )
        body = await self.store.read_exact(
            owner_id=principal.owner_id,
            artifact_id=artifact.artifact_id,
        )
        if len(body) > max_bytes:
            raise AuthorizationError(
                "evidence_too_large",
                "The bounded inline evidence limit was exceeded.",
                status_code=422,
            )
        return body
```

The service adds the digest, length, UTF-8 and post-read reauthorization checks; the
host must not skip its own current-permission check just because the service also calls
`detail` before and after the read.

## Public routes

| Route | Response | Notes |
|---|---|---|
| `GET /v1/actions/{request_id}/detail` | `ActionDetail` | Exact action, receipt, policy reason, provider, evidence pins, hold and resource binding. The `{request_id:path}` segment accepts namespaced IDs. |
| `GET /v1/actions/{request_id}/evidence/{artifact_id}` | `EvidenceContent` | Bounded verified UTF-8 only. `{artifact_id:path}` accepts namespaced IDs. |
| `GET /review` | Reviewer console | Served by the same authorization application and origin. |
| `GET /review/app.js`, `/review/style.css` | Static console assets | Same restrictive CSP as the console. |
| `GET /review/{request_id:path}` | Reviewer deep link | Renders the detail view; it never approves or executes on load. |

`EvidenceContent` contains the exact `ArtifactRef` and `content_utf8`. The bytes are
checked against the pinned size and SHA-256 before decoding; decoding is strict UTF-8.
The reviewer console assigns evidence to `textContent`, never `innerHTML`, so an artifact
cannot inject markup.

### Error behavior

| Condition | Result |
|---|---|
| Unknown action, or caller cannot currently read it | `404`/`401`/`403` from normal service authorization |
| Artifact not in this exact action's evidence tuple | `404 not_found` |
| Pinned `byte_size > 1 MiB` | `422 evidence_too_large` before the host is called |
| Host has no `read_evidence` implementation | `503 evidence_reader_unavailable` |
| Host raises an expected `AuthorizationError` | Propagated with its own safe code/status |
| Host raises any other exception | `503 evidence_unavailable`, retryable |
| Returned body has the wrong length or SHA-256 | `409 evidence_gap` |
| Returned body is not valid UTF-8 | `422 evidence_not_text` |
| Caller is revoked while a slow read is in flight | The service re-runs `detail` and fails the request; no bytes are returned |

Binary downloads can remain the host application's run-qualified route. The service
does not need a generic raw-binary endpoint. A reviewed action is never rewritten just
to repair a presentation link.

## Review links and run qualification

`GET /review/{request_id}` is available only when the authorization application is
actually routed at the advertised public base URL. Per-run lab stores can reuse a
historical request ID; the service cannot guess which isolated run database a colliding
ID belongs to. The host/proxy must therefore generate a real run-qualified link (for
example, a route that resolves the run first and then proxies to the authorization
action) and must bind the displayed artifact to that exact action. Do not rewrite an
approved `ActionEnvelope` or mutate evidence to make a stale link resolve.

## Tests that exercise this contract

`tests/test_evidence_conformance.py` uses a file-backed `DurableArtifactHost` instead of
the in-memory test host. It covers exact bytes, owner and action membership, current
permission reload, tampering, missing/resized bytes, binary and oversize errors, and
revocation during a paused read. `tests/test_review_ui_concurrency.py` and
`tests/test_api.py` cover the console's bounded navigation and the escaped text path.

# Third-party notices

## Agent Approval Protocol

The pinned `src/perennial_authorization/providers/aap_openapi.yaml` is the official
Agent Approval Protocol 1.0.0 contract snapshot supplied with the implementation
handoff. Its SHA-256 is
`8d44a5591b16321192e398606d50da6476636cf2d453244f00279a9f9c3fca58`.
The illustrative webhook signing secret in the `ConfigureWebhook` example was
replaced with a non-secret placeholder before publication.
The associated Apache License 2.0 is included as
`src/perennial_authorization/providers/AAP-LICENSE.txt`. This contract retains its
upstream license; the project's MIT license does not replace it.

## Supplied interoperability contract and plans

The shared interoperability source, JSON Schemas, canonical fixtures and integration
document come from the user-supplied authorization handoff. The frozen interop source,
golden fixtures and integration baseline are preserved unchanged. The numbered plans
are retained under `docs/specification` as implementation requirements.

## Optional and installed dependencies

Perennial SDK 0.1.0 is an independently installed optional dependency. Its supplied
reference commit is documented in `docs/UPSTREAM_NOTES.md`; no SDK source is vendored
in this distribution. withHuman is an optional external service, not bundled code.
Python package dependencies retain their respective upstream licenses. Exact tested
versions and distribution hashes are recorded in the two requirements lock files.

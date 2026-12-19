# Frozen baseline and upstream notes

The public `interop_v1.py` is copied byte-for-byte from the supplied handoff. The
`INTEGRATION.md`, schemas and golden wire examples are retained unchanged. The public
server models use a package-relative import instead of a flat `interop_v1` import;
their field shapes and canonical wire semantics are unchanged. The separate contracts
distribution is the authoritative client dependency.

The supplied Perennial SDK is version `0.1.0`, with reference commit
`f680da40857fb7a95deaed5aeab01a1d10a1f5dd`. Integration uses its public ToolHooks,
ToolDecision, ToolSpec, scopes, resolution, run inspection/events, pending completion
and scheduler APIs. The adapter tests and examples run against that exact supplied
source. No SDK source changes are required. No reference modules are imported by
the server implementation; the optional SDK distribution is installed independently.

The AAP adapter pins version `1.0.0` of the supplied official OpenAPI and verifies
its SHA-256:

`8d44a5591b16321192e398606d50da6476636cf2d453244f00279a9f9c3fca58`

The illustrative webhook signing secret in the `ConfigureWebhook` example is a
non-secret placeholder; replace it before any real use.

**Cancellation correction:** the official contract defines `DELETE /v1/requests/{id}`.
Some planning prose says `POST /v1/requests/{id}/cancel`. The implementation follows
the executable official OpenAPI and tests the method/path explicitly.

The optional adapter maps the complete local ActionEnvelope into AAP arguments,
so reviewers can see the exact destination, evidence, candidate and policy binding.
Advisory runtime context carries local identifiers/digest but is never treated as
authentication. Local trusted instance/request mappings remain authority.

The supplied AAP contract requires finite request timeout/deadline and an approved
decision's `expires_at`. Supporting truly indefinite human waiting upstream would
require a coordinated AAP contract/provider capability extension. This release does
not simulate it with a large timeout or renewal. It uses the selected local durable
provider for actual nonexpiring review and rejects unlimited AAP selection explicitly.

The complete official OpenAPI and its Apache license are bundled beside the adapter.
`docs/reference-provenance.json` retains the original upstream snapshot provenance.
No upstream withHuman image version is asserted to have been tested. The optional
Compose profile requires the operator to select and pin the release being validated.

Primary framework references used during implementation:

- [SQLAlchemy async I/O documentation](https://docs.sqlalchemy.org/en/20/orm/extensions/asyncio.html)
- [Alembic asyncio and programmatic migration cookbook](https://alembic.sqlalchemy.org/en/latest/cookbook.html)

The code uses SQLAlchemy 2.x async sessions and explicit transaction scopes, Pydantic
v2 and FastAPI lifespan initialization. The tested dependency versions and artifact
hashes are recorded in `requirements.lock` and the validation report.

# Perennial authorization contracts

The authoritative standalone wire package is version `1.1.0`: Python 3.12+ and
Pydantic v2 only. It contains the unchanged shared `interop_v1.py`, frozen JSON Schemas,
canonical fixtures, and the namespaced server response models. `authorization_api_v1.py`
also defines the typed `DispatchStartReceipt` and bounded `ActionPage`.

Only this namespaced distribution is exported; there are no top-level compatibility
modules. Consumers must import `perennial_authorization_contracts`, not `interop_v1`.
See `BASELINE_AMENDMENTS.md` for the coordinated baseline history.

```python
from perennial_authorization_contracts import ActionEnvelope, content_digest
```

Canonicalization is `python-json-v1`, **not** RFC 8785 and not a signature.
Verify trusted transport, grants, decision binding and dispatch validity independently.
The example schema digest is an intentional wire fixture: register the real schema and
use its recomputed digest when submitting executable actions. Do not change the golden fixture.

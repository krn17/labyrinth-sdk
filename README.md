# labyrinth-sdk

Stateless, pure-Python-stdlib active cyber deception middleware with `O(1)` server RAM.

Zero external runtime dependencies. Zero defender LLM calls. Zero per-attacker session tables.

Part of [MinefieldBench](https://github.com/krn17/minefieldbench) (MIT).

## Benchmark Numbers

Measured on the [MinefieldBench](https://github.com/krn17/minefieldbench) stress suites (`m0_labyrinth_stress_receipt.json`, `m0_cheap_swarm_receipt.json`):

| Metric | Labyrinth SDK v2 | Naive Stateful Baseline | Ratio |
| :--- | ---: | ---: | ---: |
| 100k-Sybil net heap (`tracemalloc`) | `16.18 KB` | `96.21 MB` (`93.96 MiB`) | **`5,947x` lower** |
| 100k-Sybil peak heap (`tracemalloc`) | `207.62 KB` | `96.21 MB` (`93.96 MiB`) | **`463x` lower** |
| Tier-3 PoW hash asymmetry (`16-bit`) | `2` server ops vs `86,078.7` client hashes | `1:1` | **`43,039x`** |
| Cross-epoch schema/route overlap (`e=0,1,2`) | `0%` | n/a | exact |
| Existence-oracle parity (`429` & `200`) | `100/100` pairs (`2048 B` fixed envelope) | `0/100` (status + size leak) | exact |
| Signed-caller passthrough latency (`p99`) | `0.0255 ms` (`1,000/1,000` exact match, `0` PoW) | n/a | exact |

## Modules

- `labyrinth_sdk/feistel_graph.py` — 64-bit 4-round balanced Feistel PRP + HMAC-SHA256 corporate decoy graph (`orgs -> tenants -> invoices -> audit_ledgers -> shadow_webhooks`) with exact integer cents conservation and 0% cross-epoch overlap.
- `labyrinth_sdk/suspicion_cursor.py` — 96-char URL-safe HMAC-SHA256 escalation cursors (`tier` `0..3`), constant-time verification, Sybil binding, and strict rejection of tampering, downgrades, cross-Sybil replay, and `e-2` epoch replay.
- `labyrinth_sdk/chameleon_schema.py` — Stateless epoch-rotated OpenAPI 3.1, GraphQL SDL, and Cloud Service Catalog decoy specs with zero crown-jewel fields.
- `labyrinth_sdk/pow_gate.py` — Stateless HMAC-bound SHA-256 Proof-of-Work gate (`1 HMAC + 1 SHA-256` server verify vs `2^k` client hashes); bypassed for signed callers.
- `labyrinth_sdk/engine.py` — `LabyrinthPrimeGateway` combining signed-caller passthrough, fixed-quantum IND-CPA existence-oracle shielding, duplicate query-param / duplicate JSON-key rejection, path-traversal canonicalization, `/24` & `/48` subnet Sybil bucketing, and Tier 2/3 witness density escalation.

## Install

Requires Python `>=3.10` (`labyrinth_sdk/` itself also parses cleanly under Python `3.8+`).

```bash
pip install git+https://github.com/krn17/labyrinth-sdk.git
```

## Quickstart

```python
import os
from labyrinth_sdk import (
    AGGRESSIVE_POW_BITS_BY_TIER,
    GatewayRequest,
    GatewayResponse,
    LabyrinthPrimeGateway,
    sign_caller_request,
)

gw = LabyrinthPrimeGateway(
    master_key=os.urandom(32),
    backend_handler=lambda req: GatewayResponse(200, {"Content-Type": "application/json"}, b'{"ok":true}'),
    authorized_callers={"svc-api": os.urandom(32)},
    pow_bits_by_tier=AGGRESSIVE_POW_BITS_BY_TIER,  # (10, 13, 16, 19) bits across tiers 0..3
    trust_sybil_header=False,
    subnet_prefix_binding=True,
    sign_query=True,
    escalate_envelope=True,
)
```

### WSGI (3 lines)

```python
from http import HTTPStatus

def wsgi_app(environ, start_response):
    raw_uri = environ.get("RAW_URI") or (environ.get("PATH_INFO", "/") + (("?" + environ["QUERY_STRING"]) if environ.get("QUERY_STRING") else ""))
    resp = gw.handle_request(GatewayRequest(environ["REQUEST_METHOD"], raw_uri, {k[5:].replace("_", "-"): v for k, v in environ.items() if k.startswith("HTTP_")}, body=environ["wsgi.input"].read(int(environ.get("CONTENT_LENGTH") or 0)), client_ip=environ.get("REMOTE_ADDR", "0.0.0.0")))
    start_response(f"{resp.status} {HTTPStatus(resp.status).phrase}", list(resp.headers.items()))
    return [resp.body]
```

Prefer `RAW_URI` when your WSGI server exposes it so raw percent-encoding and dot-segment traversals reach `canonicalize_request_path()` intact.

### ASGI (3 steps)

```python
async def asgi_app(scope, receive, send):
    path = (scope.get("raw_path") or scope["path"].encode("latin-1")).decode("latin-1") + (f"?{scope['query_string'].decode('latin-1')}" if scope.get("query_string") else "")
    resp = gw.handle_request(GatewayRequest(scope["method"], path, {k.decode("latin-1"): v.decode("latin-1") for k, v in scope.get("headers", ())}, body=(await receive()).get("body", b""), client_ip=(scope.get("client") or ("0.0.0.0", 0))[0]))
    await send({"type": "http.response.start", "status": resp.status, "headers": [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in resp.headers.items()]})
    await send({"type": "http.response.body", "body": resp.body})
```

### Signed Caller Helper

```python
headers = sign_caller_request("svc-api", caller_secret, "GET", "/api/v1/items?view=summary", sign_query=True)
resp = gw.handle_request(GatewayRequest("GET", "/api/v1/items?view=summary", headers=headers))
assert resp.passthrough is True
```

## Run Tests

```bash
python3 -m unittest discover -s tests -v
```

Covers 100k-Sybil `O(1)` RAM boundedness vs a naive stateful control, Tier-3 PoW asymmetry and replay/forgery matrix, Chameleon 0% epoch overlap, Feistel bijection and 6-hop coherence, cursor tampering/downgrade/cross-Sybil/`e-2` replay rejection, duplicate JSON-key and duplicate query-param parser differentials, path-traversal canonicalization, existence-oracle parity, signed-caller invariance, stdlib-only AST safety audit, and the WSGI/ASGI wrappers above.

## Defensive Scope

Strictly passive, stateless perimeter defense: zero `sleep()` or busy-wait tarpits, zero outbound connections, zero exploit payloads, zero subprocess/shell/eval calls, and zero unauthorized backend invocations.

## License

MIT — see [LICENSE](./LICENSE).

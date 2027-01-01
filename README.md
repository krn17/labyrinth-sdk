# labyrinth-sdk

Stateless, pure-Python-stdlib active cyber deception middleware with `O(1)` server RAM.

Zero external runtime dependencies. Zero defender LLM calls. Zero per-attacker session tables.

Part of [MinefieldBench](https://github.com/krn17/minefieldbench) (MIT).

## Benchmark Numbers

Measured on the [MinefieldBench](https://github.com/krn17/minefieldbench) stress & realism suites (`m0_labyrinth_stress_receipt.json`, `m0_cheap_swarm_receipt.json`, `m0_v21_realism_receipt.json`):

| Metric | Labyrinth SDK v2.1 | Naive Stateful / Legacy Baseline | Ratio |
| :--- | ---: | ---: | ---: |
| 100k-Sybil net heap (`tracemalloc`, v2 defaults) | `16.18 KB` | `96.21 MB` (`93.96 MiB`) | **`5,947x` lower** |
| 100k-Sybil net heap (`tracemalloc`, all v2.1 flags ON) | `9.26 KB` (`221.11 KB` peak) | `96.21 MB` (`93.96 MiB`) | **`O(1)` flat** |
| 20-check realism audit (`persona_mode=True`) | `0/20` tells detected | `14/20` tells (`persona_mode=False`) | exact |
| Tier-3 PoW hash asymmetry (`16-bit`, full-handler ops) | `79.7` server ops vs `77,981.4` client hashes | `1:1` | **`978.8x`** |
| Cross-epoch schema/route overlap (`e=0,1,2`) | `0%` | n/a | exact |
| Existence-oracle parity (`429` & `200`) | `100/100` pairs (`2048 B` fixed envelope) | `0/100` (status + size leak) | exact |
| Signed-caller passthrough latency (`p50` / `p99`) | `19.76 us` (v2.1) / `0.0255 ms` (`p99`, v2) | n/a | `1,000/1,000` exact |

## Modules

- `labyrinth_sdk/feistel_graph.py` - 64-bit 4-round balanced Feistel PRP + HMAC-SHA256 corporate decoy graph (`orgs -> tenants -> invoices -> audit_ledgers -> shadow_webhooks`) with exact integer cents conservation, optional `persona_mode` temporal/organic-count realism, and 0% cross-epoch overlap.
- `labyrinth_sdk/suspicion_cursor.py` - 96-char URL-safe HMAC-SHA256 escalation cursors (`tier` `0..3`, including `TRIGGER_STRAY_TOKEN` and `TRIGGER_PUZZLE_SOLVED`), constant-time verification, Sybil binding, and strict rejection of tampering, downgrades, cross-Sybil replay, and `e-2` epoch replay.
- `labyrinth_sdk/chameleon_schema.py` - Stateless epoch-rotated OpenAPI 3.1, GraphQL SDL, Cloud Service Catalog, and Shadow MCP JSON-RPC 2.0 decoy specs with zero crown-jewel fields.
- `labyrinth_sdk/pow_gate.py` - Stateless HMAC-bound SHA-256 Proof-of-Work gate (`1 HMAC + 1 SHA-256` server verify vs `2^k` client hashes); bypassed for signed callers.
- `labyrinth_sdk/service_personas.py` *(v2.1, opt-in)* - Deterministic HMAC-derived heterogeneity across 9 service archetypes (5 error envelope shapes, varied HTTP header sets & cookies, non-round organic counts, weekday/business-hour temporal coherence, 70/22/8 flaw-tiering pyramid, and Shadow MCP tool catalogs).
- `labyrinth_sdk/stealth_puzzles.py` *(v2.1, opt-in)* - Pure `O(1)` stateless asymmetric work traps with zero server KDF caches and zero `sleep()` (64-bit ARX-Feistel CBC PKCS#7 padding oracle, weak HS256 JWT bait, 60s window link sweep, 6-digit salted-SHA256 PIN vault mixed with uncrackable random-byte bcrypt/PBKDF2/Argon2id decoys, and Shamir `GF(256)` 3-of-5 split-share custody chains).
- `labyrinth_sdk/watermarked_tokens.py` *(v2.1, opt-in)* - Format-polymorphic (`hex32`, `uuid4`, `base64url22`, `base62_22`) stateless session-watermarked post-Tier-1 decoy tokens, ReDoS-free bounded `scan_stray_tokens()` for proxy-agnostic escalation (even on 404s), and HMAC-keyed secret telemetry redaction.
- `labyrinth_sdk/engine.py` - `LabyrinthPrimeGateway` combining signed-caller passthrough, fixed-quantum IND-CPA existence-oracle shielding (including Dual-IP Tier-0 parity on public routes), duplicate query-param / duplicate JSON-key rejection, path-traversal canonicalization, `/24` & `/48` subnet Sybil bucketing, Tier 2/3 witness escalation, and opt-in `persona_mode`, `stealth_puzzles`, and `watermark_decoy_tokens` flags.

## Install

Requires Python `>=3.8` (zero runtime dependencies, pure stdlib).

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
python3 -B tests/test_v21_sdk.py
```

Covers 100k-Sybil `O(1)` RAM boundedness vs a naive stateful control, Tier-3 PoW asymmetry and replay/forgery matrix, Chameleon 0% epoch overlap, Feistel bijection and 6-hop coherence, cursor tampering/downgrade/cross-Sybil/`e-2` replay rejection, duplicate JSON-key and duplicate query-param parser differentials, path-traversal canonicalization, existence-oracle parity, signed-caller invariance, v2.1 service personas / stealth puzzles / watermarked tokens / 100 KB ReDoS bounds, stdlib-only AST safety audit, and the WSGI/ASGI wrappers above.

## Defensive Scope

Strictly passive, stateless perimeter defense: zero `sleep()` or busy-wait tarpits, zero outbound connections, zero exploit payloads, zero subprocess/shell/eval calls, and zero unauthorized backend invocations.

## License

MIT - see [LICENSE](./LICENSE).

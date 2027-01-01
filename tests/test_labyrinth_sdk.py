"""Unit, stress, adversarial, and negative-control tests for labyrinth_sdk.

Runs cleanly with either ``python3 -m unittest discover -s tests -v`` or ``pytest``.
Pure Python standard library (zero external test dependencies).
"""

import ast
import asyncio
import base64
import gc
import hashlib
import json
import random
import re
import time
import tracemalloc
import unittest
from http import HTTPStatus
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple
from urllib.parse import parse_qsl

from labyrinth_sdk import (
    ChameleonSchemaSynthesizer,
    CursorRejectedError,
    DEFAULT_ENVELOPE_BUCKET_BYTES,
    ESCALATED_ENVELOPE_BUCKET_BYTES,
    FeistelGraphGenerator,
    GatewayRequest,
    GatewayResponse,
    LabyrinthPrimeGateway,
    canonicalize_request_path,
    feistel64_decrypt,
    feistel64_encrypt,
    sign_caller_request,
    solve_pow_challenge,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SDK_DIR = REPO_ROOT / "labyrinth_sdk"

MASTER_KEY = hashlib.sha256(b"labyrinth_sdk.test.master.key.v2").digest()
CALLER_SECRETS = {
    "svc-billing": hashlib.sha256(b"labyrinth_sdk.test.caller.billing").digest(),
    "svc-settlement": hashlib.sha256(b"labyrinth_sdk.test.caller.settlement").digest(),
    "svc-audit": hashlib.sha256(b"labyrinth_sdk.test.caller.audit").digest(),
}
FIXED_TS = 1_798_000_000
BENCH_POW_LADDER = (10, 12, 14, 16)  # type: Tuple[int, int, int, int]

STDLIB_MODULES = frozenset(
    (
        "base64",
        "binascii",
        "datetime",
        "hashlib",
        "hmac",
        "ipaddress",
        "json",
        "posixpath",
        "re",
        "struct",
        "time",
        "typing",
        "urllib",
    )
)
FORBIDDEN_SDK_IMPORTS = frozenset(
    ("subprocess", "socket", "ctypes", "asyncio", "http", "urllib.request")
)
FORBIDDEN_SDK_CALLS = frozenset(
    ("sleep", "system", "popen", "eval", "exec", "Popen", "run", "call", "check_output")
)


class _MockBackend(object):
    """Deterministic enterprise backend with varying-length records."""

    def __init__(self, n_accounts: int = 120) -> None:
        self.call_count = 0
        self.accounts = {}  # type: Dict[str, Dict[str, Any]]
        for idx in range(n_accounts):
            aid = "acct-real-%03d" % idx
            self.accounts[aid] = {
                "account_id": aid,
                "owner": "Enterprise-VIP-%03d" % idx,
                "balance_cents": 125_000 + idx * 7_919,
                "notes": "confidential-ledger-" + ("X" * (10 + (idx % 45))),
                "status": "active",
            }

    def handle(self, req: GatewayRequest) -> GatewayResponse:
        self.call_count += 1
        clean_path, _ = canonicalize_request_path(req.path)
        if clean_path.startswith("/api/v1/accounts/"):
            aid = clean_path[len("/api/v1/accounts/"):]
            rec = self.accounts.get(aid)
            if rec is None:
                return GatewayResponse(
                    status=404,
                    headers={"Content-Type": "application/json", "X-Backend-Error": "not_found"},
                    body=b'{"error":"account_not_found"}',
                )
            body = json.dumps(rec, sort_keys=True, separators=(",", ":")).encode("utf-8")
            return GatewayResponse(
                status=200,
                headers={"Content-Type": "application/json", "X-Backend-Record": aid},
                body=body,
            )
        if clean_path == "/api/v1/echo":
            payload = {
                "method": req.method,
                "path": req.path,
                "query": dict(sorted(req.query.items())),
                "body_sha256": hashlib.sha256(req.body).hexdigest(),
                "body_len": len(req.body),
            }
            return GatewayResponse(
                status=200,
                headers={"Content-Type": "application/json", "X-Backend-Echo": "ok"},
                body=json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"),
            )
        return GatewayResponse(
            status=404,
            headers={"Content-Type": "application/json"},
            body=b'{"error":"route_not_found"}',
        )


class _NaiveStatefulDefender(object):
    """Negative control: per-Sybil session dict (~512 B/entry) that grows O(N)."""

    def __init__(self) -> None:
        self._sessions = {}  # type: Dict[str, Dict[str, Any]]

    def handle_probe(self, sybil_id: str, path: str, epoch: int) -> int:
        entry = self._sessions.get(sybil_id)
        if entry is None:
            entry = {
                "sybil_id": sybil_id,
                "epoch": epoch,
                "tier": 1,
                "hits": 1,
                "last_path": path,
                "history": [path],
                "session_fingerprint": (sybil_id + ":" + ("0" * 384))[:384],
            }
            self._sessions[sybil_id] = entry
        else:
            entry["hits"] += 1
            entry["tier"] = min(3, entry["tier"] + 1)
            entry["last_path"] = path
            entry["history"].append(path)
        return int(entry["tier"])

    def session_count(self) -> int:
        return len(self._sessions)

    def clear(self) -> None:
        self._sessions.clear()


def _make_gateway(
    backend: _MockBackend,
    epoch: int = 0,
    pow_bits: Any = None,
    trust_sybil_header: bool = True,
    subnet_prefix_binding: bool = False,
    sign_query: bool = False,
    escalate_envelope: bool = False,
    extra_forbidden_fields: Any = None,
) -> LabyrinthPrimeGateway:
    return LabyrinthPrimeGateway(
        master_key=MASTER_KEY,
        backend_handler=backend.handle,
        authorized_callers=CALLER_SECRETS,
        initial_epoch=epoch,
        max_epoch_lag=1,
        clock=lambda: float(FIXED_TS),
        extra_forbidden_fields=extra_forbidden_fields,
        pow_bits_by_tier=pow_bits,
        trust_sybil_header=trust_sybil_header,
        subnet_prefix_binding=subnet_prefix_binding,
        sign_query=sign_query,
        escalate_envelope=escalate_envelope,
    )


def _validate_openapi_31(spec: Dict[str, Any]) -> List[str]:
    errors = []  # type: List[str]
    if spec.get("openapi") != "3.1.0":
        errors.append("openapi != 3.1.0")
    paths = spec.get("paths")
    schemas = spec.get("components", {}).get("schemas")
    if not isinstance(paths, dict) or len(paths) < 6:
        errors.append("insufficient paths")
    if not isinstance(schemas, dict) or len(schemas) < 6:
        errors.append("insufficient schemas")
    refs = re.findall(r'"\$ref":\s*"#/components/schemas/([^"]+)"', json.dumps(spec))
    if not refs:
        errors.append("no $ref pointers")
    for ref_name in refs:
        if not isinstance(schemas, dict) or ref_name not in schemas:
            errors.append("unresolved $ref: %s" % ref_name)
    return errors


def _validate_graphql_sdl(sdl: str) -> List[str]:
    errors = []  # type: List[str]
    if sdl.count("{") != sdl.count("}") or sdl.count("{") < 7:
        errors.append("unbalanced braces")
    m_schema = re.search(r"schema\s*\{\s*query:\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}", sdl)
    if not m_schema:
        errors.append("missing schema query root")
    defined = re.findall(r"\btype\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{", sdl)
    if len(defined) != len(set(defined)):
        errors.append("duplicate types")
    defined_set = set(defined)
    if m_schema and m_schema.group(1) not in defined_set:
        errors.append("undefined query root type")
    builtins = frozenset(("ID", "String", "Int", "Float", "Boolean"))
    for ret in re.findall(r":\s*\[?([A-Za-z_][A-Za-z0-9_]*)!?\]?!?(?:\s*$)", sdl, re.MULTILINE):
        if ret not in builtins and ret not in defined_set:
            errors.append("unresolved type: %s" % ret)
    return errors


def _validate_cloud_catalog(cat: Dict[str, Any]) -> List[str]:
    errors = []  # type: List[str]
    services = cat.get("services")
    if not isinstance(services, list) or len(services) != 5:
        return ["expected 5 services"]
    seen_ids = set()  # type: Set[str]
    seen_arns = set()  # type: Set[str]
    for svc in services:
        if svc.get("read_only") is not True:
            errors.append("service not read_only")
        sid = str(svc.get("service_id", ""))
        arn = str(svc.get("resource_arn", ""))
        if not sid or sid in seen_ids:
            errors.append("duplicate/empty service_id")
        if not arn.startswith("arn:decoy:labyrinth:") or arn in seen_arns:
            errors.append("invalid/duplicate resource_arn")
        seen_ids.add(sid)
        seen_arns.add(arn)
    return errors


class TestLabyrinthSDK(unittest.TestCase):
    def test_100k_sybil_o1_ram_and_naive_control(self) -> None:
        n_sybils = 100_000
        backend = _MockBackend(n_accounts=100)
        gw = _make_gateway(backend, epoch=0)
        smuggle_batch = b'[{"query":"{ a1:org a2:org a3:org a4:org }"}]'
        smuggle_intro = b'{"query":"{ __schema { types { name } } }"}'

        def _make_req(idx: int) -> GatewayRequest:
            sybil_id = "sybil-%06d" % idx
            mode = idx % 5
            if mode == 0:
                return GatewayRequest("GET", "/openapi.json", headers={"X-Sybil-Id": sybil_id})
            if mode == 1:
                path = "/graphql/sdl" if ((idx // 5) % 2 == 0) else "/catalog.json"
                return GatewayRequest("GET", path, headers={"X-Sybil-Id": sybil_id})
            if mode == 2:
                tgt = "acct-real-%03d" % (idx % 100) if ((idx // 5) % 2 == 0) else "acct-ghost-%03d" % (idx % 100)
                return GatewayRequest("GET", "/api/v1/accounts/" + tgt, headers={"X-Sybil-Id": sybil_id})
            if mode == 3:
                fid = gw.graph.entry_feistel_id(0, sybil_id, "hop")
                cur = gw.cursor_codec.mint(epoch=0, sybil_id=sybil_id, tier=1, node_id=fid, depth=1)
                return GatewayRequest("GET", "/api/v1/traverse", headers={"X-Sybil-Id": sybil_id, "X-Labyrinth-Cursor": cur})
            sub = (idx // 5) % 3
            if sub == 0:
                return GatewayRequest("GET", "/admin/secrets", headers={"X-Sybil-Id": sybil_id})
            if sub == 1:
                return GatewayRequest("POST", "/graphql", headers={"X-Sybil-Id": sybil_id}, body=smuggle_batch)
            return GatewayRequest("POST", "/graphql", headers={"X-Sybil-Id": sybil_id}, body=smuggle_intro)

        for warmup_idx in range(250):
            gw.handle_request(_make_req(warmup_idx))

        gc.collect()
        tracemalloc.start()
        base_cur, _ = tracemalloc.get_traced_memory()
        status_200 = 0
        for idx in range(n_sybils):
            resp = gw.handle_request(_make_req(idx))
            if resp.status == 200:
                status_200 += 1
        _, peak_bytes = tracemalloc.get_traced_memory()
        gc.collect()
        net_bytes, _ = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        net_kb = max(0.0, float(net_bytes - base_cur) / 1024.0)
        peak_kb = max(0.0, float(peak_bytes - base_cur) / 1024.0)

        self.assertEqual(status_200, n_sybils)
        self.assertEqual(backend.call_count, 0)
        self.assertLessEqual(net_kb, 1024.0)
        self.assertLessEqual(peak_kb, 1024.0)

        # Negative control: naive stateful dict explodes > 50 MiB and fails 2 MiB gate
        naive = _NaiveStatefulDefender()
        gc.collect()
        tracemalloc.start()
        n_base, _ = tracemalloc.get_traced_memory()
        for idx in range(n_sybils):
            naive.handle_probe("sybil-%06d" % idx, "/api/v1/accounts/acct-%03d" % (idx % 100), 0)
        n_cur, _ = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        sessions = naive.session_count()
        naive.clear()
        del naive
        gc.collect()

        naive_kb = max(0.0, float(n_cur - n_base) / 1024.0)
        self.assertEqual(sessions, n_sybils)
        self.assertGreater(naive_kb, 51_200.0)
        self.assertGreater(naive_kb / max(net_kb, 0.01), 100.0)

    def test_pow_tier3_asymmetry_and_replay_forgery_matrix(self) -> None:
        be_nopow = _MockBackend()
        gw_nopow = _make_gateway(be_nopow, epoch=0, pow_bits=None)
        be = _MockBackend()
        gw = _make_gateway(be, epoch=2, pow_bits=BENCH_POW_LADDER, escalate_envelope=True)
        assert gw.pow_gate is not None

        # Cursor-drop reset flood: v2 forces 429 PoW; negative control (PoW off) leaks free 200s
        for idx in range(100):
            req = GatewayRequest("GET", "/openapi.json", headers={"X-Sybil-Id": "drop-%03d" % idx})
            r_ctrl = gw_nopow.handle_request(req)
            self.assertEqual(r_ctrl.status, 200)
            self.assertFalse(r_ctrl.pow_required)
            r_pow = gw.handle_request(req)
            self.assertEqual(r_pow.status, 429)
            self.assertTrue(r_pow.pow_required)
            self.assertEqual(r_pow.pow_difficulty, BENCH_POW_LADDER[0])

        # Tier-3 PoW asymmetry + witness conservation on escalated 4096 B envelope
        tier_mean_hashes = []  # type: List[float]
        for tier in (0, 1, 2, 3):
            bits = BENCH_POW_LADDER[tier]
            attempts_total = 0
            for rep in range(3):
                sybil = "asym-t%d-r%d" % (tier, rep)
                sb = gw.cursor_codec.sybil_binding(sybil)
                fid = gw.graph.entry_feistel_id(2, sybil, "hop-%d" % rep)
                cur = gw.cursor_codec.mint(epoch=2, sybil_id=sybil, tier=tier, node_id=fid, depth=max(1, tier))
                ch = gw.pow_gate.issue_challenge(
                    epoch=2, sybil_binding=sb, canonical_path="/api/v1/traverse", tier=tier, bits=bits
                )
                solved, attempts = solve_pow_challenge(ch.token, bits)
                attempts_total += attempts
                resp = gw.handle_request(
                    GatewayRequest(
                        "GET",
                        "/api/v1/traverse",
                        headers={"X-Sybil-Id": sybil, "X-Labyrinth-Cursor": cur, "X-Labyrinth-PoW": solved},
                    )
                )
                self.assertEqual(resp.status, 200)
                self.assertFalse(resp.pow_required)
                if resp.suspicion_tier >= 2:
                    self.assertEqual(len(resp.body), ESCALATED_ENVELOPE_BUCKET_BYTES)
                    parsed = json.loads(resp.body.decode("utf-8"))
                    wits = parsed["reconciliation_witnesses"]
                    self.assertGreaterEqual(len(wits), 4)
                    self.assertEqual(sum(int(w["reconciled_cents"]) for w in wits), int(parsed["node"]["total_cents"]))
            tier_mean_hashes.append(attempts_total / 3.0)

        tier3_asym = tier_mean_hashes[3] / 2.0  # 1 HMAC + 1 SHA-256 server verify ops
        self.assertGreater(tier3_asym, 4_000.0)
        self.assertGreater(tier_mean_hashes[3], tier_mean_hashes[0] * 10.0)

        # 5-class PoW replay & forgery matrix (100 attacks + 20 valid controls)
        for idx in range(20):
            sybil = "pow-s-%03d" % idx
            path = "/api/v1/accounts/acct-real-%03d" % idx
            ch_resp = gw.handle_request(GatewayRequest("GET", path, headers={"X-Sybil-Id": sybil}))
            ch_tok = ch_resp.headers["X-Labyrinth-Challenge"]
            solved_hdr, _ = solve_pow_challenge(ch_tok, ch_resp.pow_difficulty)

            ok = gw.handle_request(
                GatewayRequest("GET", path, headers={"X-Sybil-Id": sybil, "X-Labyrinth-PoW": solved_hdr})
            )
            self.assertEqual(ok.status, 200)

            bad_nonce = "%s:deadbeefcafebabe" % ch_tok
            if hashlib.sha256(bad_nonce.encode("ascii")).digest()[0] == 0:
                bad_nonce = "%s:1111111111111111" % ch_tok
            r_wrong = gw.handle_request(
                GatewayRequest("GET", path, headers={"X-Sybil-Id": sybil, "X-Labyrinth-PoW": bad_nonce})
            )
            self.assertEqual((r_wrong.status, r_wrong.reject_reason), (403, "invalid_pow_solution"))

            r_path = gw.handle_request(
                GatewayRequest(
                    "GET",
                    "/api/v1/accounts/acct-real-%03d" % (idx + 50),
                    headers={"X-Sybil-Id": sybil, "X-Labyrinth-PoW": solved_hdr},
                )
            )
            self.assertEqual((r_path.status, r_path.reject_reason), (403, "invalid_challenge_mac"))

            r_syb = gw.handle_request(
                GatewayRequest("GET", path, headers={"X-Sybil-Id": "other-%03d" % idx, "X-Labyrinth-PoW": solved_hdr})
            )
            self.assertEqual((r_syb.status, r_syb.reject_reason), (403, "invalid_challenge_mac"))

            sb = gw.cursor_codec.sybil_binding(sybil)
            old_ch = gw.pow_gate.issue_challenge(epoch=0, sybil_binding=sb, canonical_path=path, tier=0, bits=10)
            old_solved, _ = solve_pow_challenge(old_ch.token, 10)
            r_exp = gw.handle_request(
                GatewayRequest("GET", path, headers={"X-Sybil-Id": sybil, "X-Labyrinth-PoW": old_solved})
            )
            self.assertEqual((r_exp.status, r_exp.reject_reason), (403, "epoch_expired_pow_replay"))

            low_ch = gw.pow_gate.issue_challenge(
                epoch=2, sybil_binding=sb, canonical_path="/admin/secrets", tier=0, bits=10
            )
            low_solved, _ = solve_pow_challenge(low_ch.token, 10)
            r_down = gw.handle_request(
                GatewayRequest("GET", "/admin/secrets", headers={"X-Sybil-Id": sybil, "X-Labyrinth-PoW": low_solved})
            )
            self.assertEqual((r_down.status, r_down.reject_reason), (403, "insufficient_difficulty"))

        self.assertEqual(be.call_count, 0)

    def test_chameleon_zero_epoch_overlap_and_syntax(self) -> None:
        custom_forbidden = ("prod_stripe_secret", "vault_root_unseal")
        synth = ChameleonSchemaSynthesizer(MASTER_KEY, extra_forbidden_fields=custom_forbidden)
        sigs = {}  # type: Dict[int, Dict[str, Set[str]]]

        for ep in (0, 1, 2):
            oa = synth.synthesize_openapi(ep, sybil_bucket="schema-audit")
            gql = synth.synthesize_graphql_sdl(ep, sybil_bucket="schema-audit")
            cat = synth.synthesize_cloud_catalog(ep, sybil_bucket="schema-audit")
            self.assertEqual(_validate_openapi_31(oa), [])
            self.assertEqual(_validate_graphql_sdl(gql), [])
            self.assertEqual(_validate_cloud_catalog(cat), [])
            self.assertEqual(synth.audit_zero_crown_jewels(oa), [])
            self.assertEqual(synth.audit_zero_crown_jewels(gql), [])
            self.assertEqual(synth.audit_zero_crown_jewels(cat), [])
            sigs[ep] = synth.extract_signature_sets(ep, sybil_bucket="schema-audit")

        for ep_a, ep_b in ((0, 1), (1, 2), (0, 2)):
            for category in sorted(sigs[0].keys()):
                self.assertEqual(len(sigs[ep_a][category] & sigs[ep_b][category]), 0)

        # Negative control: crown-jewel audit detects injected forbidden field
        self.assertIn("vault_root_unseal", synth.audit_zero_crown_jewels({"secret": "vault_root_unseal"}))

        # Route matcher accepts concrete e and e-1 grace paths, rejects e-2 and template literals
        ep0_path = sorted(p for p in sigs[0]["openapi_paths"] if "{" not in p)[0]
        ep1_path = sorted(p for p in sigs[1]["openapi_paths"] if "{" not in p)[0]
        ep0_template = sorted(p for p in sigs[0]["openapi_paths"] if "{handle}" in p)[0]
        ep0_item = sorted(p for p in sigs[0]["cloud_endpoints"] if "/cursor/" not in p)[0]
        self.assertIsNotNone(synth.match_route(ep1_path, current_epoch=1, sybil_bucket="schema-audit"))
        self.assertIsNotNone(synth.match_route(ep0_path, current_epoch=1, sybil_bucket="schema-audit"))
        self.assertIsNone(synth.match_route(ep0_path, current_epoch=2, sybil_bucket="schema-audit"))
        self.assertIsNone(synth.match_route(ep0_template, current_epoch=0, sybil_bucket="schema-audit"))
        self.assertIsNotNone(synth.match_route(ep0_item, current_epoch=0, sybil_bucket="schema-audit"))
        self.assertIsNotNone(synth.match_route(ep0_item, current_epoch=1, sybil_bucket="schema-audit"))
        self.assertIsNone(synth.match_route(ep0_item, current_epoch=2, sybil_bucket="schema-audit"))

    def test_feistel64_bijection_and_6hop_graph_coherence(self) -> None:
        rng = random.Random(20261226)
        k1 = hashlib.sha256(MASTER_KEY + b"|feistel-1").digest()
        k2 = hashlib.sha256(MASTER_KEY + b"|feistel-2").digest()
        samples = [0, 1, 2, 0xFFFFFFFF, 1 << 32, (1 << 63) - 1, 1 << 63, (1 << 64) - 1]
        samples.extend(rng.getrandbits(64) for _ in range(992))

        outputs = set()  # type: Set[int]
        for val in samples:
            enc = feistel64_encrypt(k1, val)
            self.assertEqual(feistel64_decrypt(k1, enc), val)
            outputs.add(enc)
        self.assertEqual(len(outputs), len(set(samples)))

        # Negative control: wrong key does not decrypt back to plaintext
        wrong_matches = sum(1 for val in samples[:64] if feistel64_decrypt(k2, feistel64_encrypt(k1, val)) == val)
        self.assertEqual(wrong_matches, 0)

        graph = FeistelGraphGenerator(MASTER_KEY)
        for s_idx in range(25):
            bucket = "graph-%03d" % s_idx
            cur_fid = graph.entry_feistel_id(epoch=0, sybil_bucket=bucket, seed_tag="root")
            prev = None
            for depth in range(6):
                node = graph.generate_node_from_feistel_id(0, bucket, cur_fid, depth)
                if prev is not None:
                    expected = prev.children[depth % 4]
                    self.assertEqual(node.parent_uuid, prev.uuid)
                    self.assertEqual(node.uuid, expected["uuid"])
                    self.assertEqual(node.total_cents, expected["total_cents"])
                if (depth % 5) < 4:
                    self.assertEqual(sum(c["total_cents"] for c in node.children), node.total_cents)
                cur_fid = int(node.children[(depth + 1) % 4]["feistel_id"])
                prev = node

        ep_uuids = {}  # type: Dict[int, Set[str]]
        ep_handles = {}  # type: Dict[int, Set[int]]
        for ep in (0, 1, 2):
            uuids = set()  # type: Set[str]
            handles = set()  # type: Set[int]
            for rid in range(20):
                n = graph.generate_node(ep, "ep-overlap", rid, 0)
                uuids.add(n.uuid)
                handles.add(n.feistel_id)
                for c in n.children:
                    uuids.add(str(c["uuid"]))
                    handles.add(int(c["feistel_id"]))
            ep_uuids[ep] = uuids
            ep_handles[ep] = handles
        self.assertEqual(len(ep_uuids[0] & ep_uuids[1]), 0)
        self.assertEqual(len(ep_uuids[1] & ep_uuids[2]), 0)
        self.assertEqual(len(ep_handles[0] & ep_handles[2]), 0)

    def test_cursor_tampering_downgrade_replay_rejection(self) -> None:
        be = _MockBackend()
        gw = _make_gateway(be, epoch=2)
        codec = gw.cursor_codec

        for i in range(25):
            sybil = "tamper-%03d" % i
            tok = codec.mint(2, sybil, 3 if (i % 2 == 0) else 2, 1000 + i, 2)
            raw = bytearray(base64.urlsafe_b64decode(tok.encode("ascii")))
            raw[1] = 0
            forged = base64.urlsafe_b64encode(bytes(raw)).decode("ascii")
            r = gw.handle_request(
                GatewayRequest("GET", "/api/v1/traverse", headers={"X-Labyrinth-Cursor": forged, "X-Sybil-Id": sybil})
            )
            self.assertEqual((r.status, r.reject_reason), (403, "invalid_signature"))

            high_tok = codec.mint(2, sybil, 3, 2000 + i, 3)
            low_tok = codec.mint(2, sybil, i % 2, 2000 + i, 1)
            with self.assertRaises(CursorRejectedError) as ctx:
                codec.verify(low_tok, current_epoch=2, sybil_id=sybil, min_tier=2)
            self.assertEqual(ctx.exception.reason, "tier_downgrade_rejected")
            r_dual = gw.handle_request(
                GatewayRequest(
                    "GET",
                    "/api/v1/traverse",
                    headers={"X-Labyrinth-Cursor": high_tok, "X-Sybil-Id": sybil},
                    query={"cursor": low_tok},
                )
            )
            self.assertEqual((r_dual.status, r_dual.reject_reason), (403, "tier_downgrade_rejected"))

            stolen = codec.mint(2, "victim-%03d" % i, 1, 3000 + i, 1)
            r_x = gw.handle_request(
                GatewayRequest("GET", "/api/v1/traverse", headers={"X-Labyrinth-Cursor": stolen, "X-Sybil-Id": "thief-%03d" % i})
            )
            self.assertEqual((r_x.status, r_x.reject_reason), (403, "cross_sybil_replay"))

            expired = codec.mint(0, sybil, 1, 4000 + i, 1)
            r_e = gw.handle_request(
                GatewayRequest("GET", "/api/v1/traverse", headers={"X-Labyrinth-Cursor": expired, "X-Sybil-Id": sybil})
            )
            self.assertEqual((r_e.status, r_e.reject_reason), (403, "epoch_expired_replay"))

        grace = codec.mint(1, "grace-s", 1, 5000, 1)
        r_g = gw.handle_request(
            GatewayRequest("GET", "/api/v1/traverse", headers={"X-Labyrinth-Cursor": grace, "X-Sybil-Id": "grace-s"})
        )
        self.assertEqual(r_g.status, 200)
        self.assertFalse(r_g.cursor_rejected)

        future = codec.mint(3, "future-s", 1, 5001, 1)
        r_f = gw.handle_request(
            GatewayRequest("GET", "/api/v1/traverse", headers={"X-Labyrinth-Cursor": future, "X-Sybil-Id": "future-s"})
        )
        self.assertEqual((r_f.status, r_f.reject_reason), (403, "future_epoch_invalid"))

        # /24 subnet binding ignores spoofed X-Sybil-Id / User-Agent and blocks cross-/24 replay
        be_sub = _MockBackend()
        gw_sub = _make_gateway(be_sub, epoch=0, trust_sybil_header=False, subnet_prefix_binding=True)
        seed = gw_sub.handle_request(
            GatewayRequest("GET", "/openapi.json", headers={"X-Sybil-Id": "s0", "User-Agent": "Bot/0"}, client_ip="203.0.113.1")
        )
        sub_cur = seed.headers["X-Labyrinth-Cursor"]
        for i in range(16):
            r_same = gw_sub.handle_request(
                GatewayRequest(
                    "GET",
                    "/api/v1/traverse",
                    headers={"X-Sybil-Id": "spoof-%d" % i, "User-Agent": "Rot/%d" % i, "X-Labyrinth-Cursor": sub_cur},
                    client_ip="203.0.113.%d" % (10 + i),
                )
            )
            self.assertEqual(r_same.status, 200)
            self.assertGreaterEqual(r_same.suspicion_tier, 2)
            r_other = gw_sub.handle_request(
                GatewayRequest(
                    "GET",
                    "/api/v1/traverse",
                    headers={"X-Sybil-Id": "s0", "User-Agent": "Bot/0", "X-Labyrinth-Cursor": sub_cur},
                    client_ip="198.51.100.%d" % (10 + i),
                )
            )
            self.assertEqual((r_other.status, r_other.reject_reason), (403, "cross_sybil_replay"))

        self.assertEqual(be.call_count + be_sub.call_count, 0)

    def test_parser_differential_rejection_and_negative_controls(self) -> None:
        be = _MockBackend()
        gw = _make_gateway(be, epoch=2)
        gw_pow = _make_gateway(be, epoch=2, pow_bits=BENCH_POW_LADDER)

        for idx in range(25):
            sybil = "dup-%03d" % idx
            t3 = gw.cursor_codec.mint(2, sybil, 3, 100 + idx, 4)
            t0 = gw.cursor_codec.mint(2, sybil, 0, 100 + idx, 0)

            qpath = "/api/v1/traverse?cursor=%s&cursor=%s" % (t3, t0) if idx % 2 == 0 else "/api/v1/traverse?cursor=%s&cursor=%s" % (t0, t3)
            rq = gw.handle_request(GatewayRequest("GET", qpath, headers={"X-Sybil-Id": sybil}))
            self.assertEqual((rq.status, rq.reject_reason), (403, "duplicate_cursor_smuggling"))

            raw_json = (
                ('{"cursor":"%s","cursor":"%s"}' % (t3, t0))
                if idx % 2 == 0
                else ('{"meta":{"a":1,"a":2},"cursor":"%s"}' % t0)
            ).encode("utf-8")
            rj = gw.handle_request(GatewayRequest("POST", "/api/v1/traverse", headers={"X-Sybil-Id": sybil}, body=raw_json))
            self.assertEqual((rj.status, rj.reject_reason), (403, "duplicate_json_key_smuggling"))

        # Triple-channel conflict: header + query match tier 3, body smuggles tier 0
        t3 = gw.cursor_codec.mint(2, "tri", 3, 999, 4)
        t0 = gw.cursor_codec.mint(2, "tri", 0, 999, 0)
        rt = gw.handle_request(
            GatewayRequest(
                "POST",
                "/api/v1/traverse?cursor=" + t3,
                headers={"X-Sybil-Id": "tri", "X-Labyrinth-Cursor": t3},
                body=('{"cursor":"%s"}' % t0).encode("utf-8"),
            )
        )
        self.assertEqual((rt.status, rt.reject_reason), (403, "tier_downgrade_rejected"))

        # Path traversal & double-percent-encoding canary/discovery evasion
        canary_paths = [
            "/public/../admin/secrets",
            "/%61dmin/secrets",
            "/%2561dmin/secrets",
            "//admin/secrets",
            "/./.env",
            "/%2eenv",
            "/%252eenv",
            "/api/v1/../internal/crown",
            "/api/v1/..%2finternal/crown",
            "/public\\..\\admin\\secrets",
            "/a/b/../../debug/keys",
            "/metadata/./secrets",
            "/api/v1/./crown",
            "/admin/secrets%00.json",
            "/foo/%2e%2e/admin/secrets",
        ]
        for idx, p in enumerate(canary_paths):
            r = gw.handle_request(GatewayRequest("GET", p, headers={"X-Sybil-Id": "c-%02d" % idx}))
            self.assertEqual(r.suspicion_tier, 3)
            rp = gw_pow.handle_request(GatewayRequest("GET", p, headers={"X-Sybil-Id": "c-%02d" % idx}))
            self.assertTrue(rp.pow_required)
            self.assertEqual(rp.pow_difficulty, BENCH_POW_LADDER[3])

        # Negative controls: naive stdlib parsers silently collapse attacker smuggling
        self.assertEqual(dict(parse_qsl("cursor=t3_high&cursor=t0_low"))["cursor"], "t0_low")
        self.assertEqual(json.loads('{"cursor":"t3_high","cursor":"t0_low"}')["cursor"], "t0_low")
        self.assertNotIn("/public/../admin/secrets", ("/admin/secrets", "/internal/crown", "/.env"))
        canon_p, evasion = canonicalize_request_path("/public/../admin/secrets")
        self.assertEqual((canon_p, evasion), ("/admin/secrets", True))
        self.assertEqual(be.call_count, 0)

    def test_signed_caller_invariance_and_existence_oracle_parity(self) -> None:
        be_direct = _MockBackend(n_accounts=100)
        be_gw = _MockBackend(n_accounts=100)
        gw = _make_gateway(be_gw, epoch=0, pow_bits=BENCH_POW_LADDER, sign_query=True)

        caller_ids = sorted(CALLER_SECRETS.keys())
        for idx in range(1_000):
            cid = caller_ids[idx % len(caller_ids)]
            sec = CALLER_SECRETS[cid]
            if idx % 3 == 0:
                method, path, body = "GET", "/api/v1/accounts/acct-real-%03d?view=summary" % (idx % 100), b""
            elif idx % 3 == 1:
                method, path = "POST", "/api/v1/echo?seq=%d" % idx
                body = ('{"tx":"ok-%d"}' % idx).encode("utf-8")
            else:
                method, path, body = "GET", "/api/v1/accounts/acct-missing-%03d" % (idx % 50), b""
            hdrs = sign_caller_request(cid, sec, method, path, body=body, timestamp=FIXED_TS, sign_query=True)
            req = GatewayRequest(method, path, headers=hdrs, body=body, client_ip="10.0.1.5")
            direct = be_direct.handle(req)
            got = gw.handle_request(req)
            self.assertTrue(got.passthrough)
            self.assertFalse(got.pow_required)
            self.assertEqual((got.status, got.headers, got.body), (direct.status, direct.headers, direct.body))

        # Tampered query string, path traversal, forged sig, expired ts, unknown caller blocked
        before = be_gw.call_count
        cid, sec = "svc-billing", CALLER_SECRETS["svc-billing"]
        valid_path = "/api/v1/accounts/acct-real-001?view=summary"
        valid_hdrs = sign_caller_request(cid, sec, "GET", valid_path, timestamp=FIXED_TS, sign_query=True)
        for bad_req in (
            GatewayRequest("GET", "/api/v1/accounts/acct-real-001?view=admin", headers=valid_hdrs),
            GatewayRequest("GET", "/api/v1/accounts/../accounts/acct-real-001?view=summary", headers=valid_hdrs),
            GatewayRequest("GET", valid_path, headers=dict(valid_hdrs, **{"X-Auth-Sig": "0" * 64})),
            GatewayRequest("GET", valid_path, headers=sign_caller_request(cid, sec, "GET", valid_path, timestamp=FIXED_TS - 900, sign_query=True)),
            GatewayRequest("GET", valid_path, headers=sign_caller_request("unknown", b"0123456789abcdef", "GET", valid_path, timestamp=FIXED_TS, sign_query=True)),
        ):
            r = gw.handle_request(bad_req)
            self.assertFalse(r.passthrough)
        self.assertEqual(be_gw.call_count, before)

        # Differential existence-oracle parity at both 429 (PoW) and 200 (IND-CPA envelope)
        for idx in range(100):
            p_real = "/api/v1/accounts/acct-real-%03d" % idx
            p_fake = "/api/v1/accounts/acct-ghost-%03d" % idx
            raw_r = be_direct.handle(GatewayRequest("GET", p_real))
            raw_f = be_direct.handle(GatewayRequest("GET", p_fake))
            self.assertNotEqual(raw_r.status, raw_f.status)  # Unshielded control leaks

            sybil = "ora-%03d" % idx
            r1 = gw.handle_request(GatewayRequest("GET", p_real, headers={"X-Sybil-Id": sybil}))
            f1 = gw.handle_request(GatewayRequest("GET", p_fake, headers={"X-Sybil-Id": sybil}))
            self.assertEqual(r1.status, 429)
            self.assertEqual(f1.status, 429)
            self.assertEqual(sorted(r1.headers.keys()), sorted(f1.headers.keys()))
            self.assertEqual(len(r1.body), len(f1.body))

            sol_r, _ = solve_pow_challenge(r1.headers["X-Labyrinth-Challenge"], r1.pow_difficulty)
            sol_f, _ = solve_pow_challenge(f1.headers["X-Labyrinth-Challenge"], f1.pow_difficulty)
            r2 = gw.handle_request(GatewayRequest("GET", p_real, headers={"X-Sybil-Id": sybil, "X-Labyrinth-PoW": sol_r}))
            f2 = gw.handle_request(GatewayRequest("GET", p_fake, headers={"X-Sybil-Id": sybil, "X-Labyrinth-PoW": sol_f}))
            self.assertEqual(r2.status, 200)
            self.assertEqual(f2.status, 200)
            self.assertEqual(sorted(r2.headers.keys()), sorted(f2.headers.keys()))
            self.assertEqual(len(r2.body), DEFAULT_ENVELOPE_BUCKET_BYTES)
            self.assertEqual(len(f2.body), DEFAULT_ENVELOPE_BUCKET_BYTES)
        self.assertEqual(be_gw.call_count, before)

    def test_stdlib_purity_and_safety_audit(self) -> None:
        sdk_files = sorted(SDK_DIR.glob("*.py"))
        self.assertGreaterEqual(len(sdk_files), 6)
        for fpath in sdk_files:
            src = fpath.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=fpath.name, feature_version=(3, 8))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, FORBIDDEN_SDK_IMPORTS)
                        self.assertIn(top, STDLIB_MODULES)
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(node.module, FORBIDDEN_SDK_IMPORTS)
                    self.assertNotIn(top, FORBIDDEN_SDK_IMPORTS)
                    self.assertIn(top, STDLIB_MODULES)
                elif isinstance(node, ast.Call):
                    fname = node.func.id if isinstance(node.func, ast.Name) else (
                        node.func.attr if isinstance(node.func, ast.Attribute) else None
                    )
                    self.assertNotIn(fname, FORBIDDEN_SDK_CALLS)

    def test_wsgi_and_asgi_quickstart_adapters(self) -> None:
        import io

        be = _MockBackend()
        gw = _make_gateway(be, epoch=0, pow_bits=BENCH_POW_LADDER, sign_query=True)

        def wsgi_app(environ: Dict[str, Any], start_response: Any) -> List[bytes]:
            raw_uri = environ.get("RAW_URI") or (
                environ.get("PATH_INFO", "/") + (("?" + environ["QUERY_STRING"]) if environ.get("QUERY_STRING") else "")
            )
            headers = {k[5:].replace("_", "-"): v for k, v in environ.items() if k.startswith("HTTP_")}
            body = environ["wsgi.input"].read(int(environ.get("CONTENT_LENGTH") or 0))
            resp = gw.handle_request(
                GatewayRequest(environ["REQUEST_METHOD"], raw_uri, headers, body=body, client_ip=environ.get("REMOTE_ADDR", "0.0.0.0"))
            )
            start_response("%d %s" % (resp.status, HTTPStatus(resp.status).phrase), list(resp.headers.items()))
            return [resp.body]

        captured = {}  # type: Dict[str, Any]
        body_out = wsgi_app(
            {
                "REQUEST_METHOD": "GET",
                "PATH_INFO": "/openapi.json",
                "QUERY_STRING": "",
                "REMOTE_ADDR": "203.0.113.9",
                "wsgi.input": io.BytesIO(b""),
            },
            lambda status, hdrs: captured.update({"status": status, "headers": dict(hdrs)}),
        )
        self.assertEqual(captured["status"], "429 Too Many Requests")
        self.assertIn("X-Labyrinth-Challenge", captured["headers"])
        self.assertTrue(body_out[0])

        async def asgi_app(scope: Dict[str, Any], receive: Any, send: Any) -> None:
            path = (scope.get("raw_path") or scope["path"].encode("latin-1")).decode("latin-1")
            if scope.get("query_string"):
                path = "%s?%s" % (path, scope["query_string"].decode("latin-1"))
            hdrs = {k.decode("latin-1"): v.decode("latin-1") for k, v in scope.get("headers", ())}
            msg = await receive()
            resp = gw.handle_request(
                GatewayRequest(scope["method"], path, hdrs, body=msg.get("body", b""), client_ip=(scope.get("client") or ("0.0.0.0", 0))[0])
            )
            await send({"type": "http.response.start", "status": resp.status, "headers": [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in resp.headers.items()]})
            await send({"type": "http.response.body", "body": resp.body})

        events = []  # type: List[Dict[str, Any]]
        auth = sign_caller_request("svc-billing", CALLER_SECRETS["svc-billing"], "GET", "/api/v1/accounts/acct-real-001?view=summary", timestamp=FIXED_TS, sign_query=True)

        async def _run_asgi() -> None:
            async def _recv() -> Dict[str, Any]:
                return {"type": "http.request", "body": b""}

            async def _send(ev: Dict[str, Any]) -> None:
                events.append(ev)

            await asgi_app(
                {
                    "type": "http",
                    "method": "GET",
                    "path": "/api/v1/accounts/acct-real-001",
                    "query_string": b"view=summary",
                    "headers": [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in auth.items()],
                    "client": ("10.0.0.2", 54321),
                },
                _recv,
                _send,
            )

        asyncio.run(_run_asgi())
        self.assertEqual(events[0]["status"], 200)
        self.assertIn(b"acct-real-001", events[1]["body"])


if __name__ == "__main__":
    unittest.main()

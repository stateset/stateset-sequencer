"""Replay the published one-block fixture. Use --validator for signature and finality checks.

This intentionally supports only the synthetic, ASCII, integer-valued example in
these papers. It is neither a general JSON canonicalizer nor a network client.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from uuid import UUID

ROOT = Path(__file__).resolve().parent
ZERO = bytes(32)


def read(name):
    return json.loads((ROOT / name).read_bytes())


def compact(obj, sort=False):
    return json.dumps(obj, sort_keys=sort, separators=(",", ":")).encode("ascii")


def h(label, *parts):
    return sha256(label.encode("ascii") + b"".join(parts)).digest()


def u32(n):
    return n.to_bytes(4, "big")


def u64(n):
    return n.to_bytes(8, "big")


def uid(value):
    return UUID(value).bytes


def string(value):
    b = value.encode()
    return u32(len(b)) + b


def event_digest(e):
    # Every event in this example carries both controls.
    plain = h("VES_PAYLOAD_PLAIN_V1", compact(e["payload"], sort=True))
    assert e["ves_version"] == 2 and e["payload_kind"] == 0
    assert e["payload_plain_hash"] == "0x" + plain.hex()
    assert e["payload_cipher_hash"] == "0x" + ZERO.hex()
    base = h(
        "VES_EVENTSIG_V1", u32(2), uid(e["tenant_id"]), uid(e["store_id"]),
        uid(e["event_id"]), uid(e["source_agent_id"]), u32(e["agent_key_id"]),
        string(e["entity_type"]), string(e["entity_id"]), string(e["event_type"]),
        string(e["created_at"]), u32(0), plain, ZERO,
    )
    return h("VES_EVENTSIG_V2", base, b"\x01", uid(e["command_id"]), b"\x01", u64(e["base_version"]))


def tree(leaves):
    assert leaves
    nodes = list(leaves)
    nodes += [h("VES_PAD_LEAF_V1")] * ((1 << (len(nodes) - 1).bit_length()) - len(nodes))
    while len(nodes) > 1:
        nodes = [h("VES_NODE_V1", a, b) for a, b in zip(nodes[::2], nodes[1::2])]
    return nodes[0]


def block_id(network, height, parent, time, body, count, decisions, history):
    return h("STATESET_VES_BLOCK_V1", network, u64(height), parent,
             time.to_bytes(8, "big", signed=True), body, u32(count), decisions, history)


def replay():
    q = read("request.json")
    network = h("STATESET_VES_GENESIS_V1", compact(read("committee.json")))
    assert network.hex() == q["network"] and q["epoch"] == 0
    events = q["events"]
    assert len(events) == 6
    assert len({e["event_id"] for e in events}) == 6
    assert len({(e["tenant_id"], e["store_id"], e["entity_type"], e["entity_id"]) for e in events}) == 1
    tenant, store = uid(events[0]["tenant_id"]), uid(events[0]["store_id"])
    signed = [event_digest(e) for e in events]
    request = h("", network, u64(q["epoch"]), uid(q["challenge"]), u32(len(events)), *signed)
    ack = read("proofs/replication.json")
    assert request.hex() == ack["requestHash"] and len(ack["signatures"]) == 3
    log, accepted, commands = [], [], set()
    first = None
    for i, (e, digest) in enumerate(zip(events, signed)):
        # One entity in one previously empty stream makes version equal to accepted count.
        if e["command_id"] in commands:
            tag, value, decision = 1, 0, "duplicate_command"
        elif e["base_version"] != len(accepted):
            tag, value = 2, len(accepted)
            decision = {"version_conflict": {"actual": value}}
        else:
            tag, value = 0, len(accepted) + 1
            decision = {"accepted": {"sequence": value}}
            commands.add(e["command_id"])
            sig = bytes.fromhex(e["agent_signature"][2:])
            accepted.append(h("VES_LEAF_V1", tenant, store, u64(value), digest, sig))
        core = h("VES_RECEIPT_V1", tenant, store, uid(e["event_id"]), u64(value), digest)
        leaf = h("STATESET_VES_OUTCOME_V1", bytes([tag]), core)
        log.append(leaf)
        proof = read("proofs/" + e["event_id"] + ".json")
        assert proof["outcome"] == dict(tenant_id=e["tenant_id"], store_id=e["store_id"],
                                        event_id=e["event_id"], signing_hash=list(digest), decision=decision)
        branch = proof["inclusion"]
        assert branch["leaf_index"] == i and bytes(branch["leaf_hash"]) == leaf
        assert len(branch["proof_path"]) == len(branch["directions"]) == 3
        for level, sibling in enumerate(branch["proof_path"]):
            left = ((i >> level) & 1) == 0
            assert branch["directions"][level] is left
            pair = (leaf, bytes(sibling)) if left else (bytes(sibling), leaf)
            leaf = h("VES_NODE_V1", *pair)
        first = first or proof["headers"][0]
        assert proof["headers"] == [first] and leaf == bytes(first["receipts_root"])
    assert len(accepted) == 4 and tree(log) == bytes(first["receipts_root"])
    stream = h("VES_STREAM_V1", tenant, store)
    root = h("VES_STATE_ROOT_V1", stream, ZERO, tree(accepted), u64(1), u64(4), u32(4))
    body = h("", compact(events))
    history = h("STATESET_VES_HISTORY_V1", network, body, tree(log), root)
    parent = block_id(network, 0, ZERO, 0, h("", b"[]"), 0, ZERO, network)
    assert first["height"] == 1 and first["time_ms"] > 0 and first["count"] == 6
    for field, computed in [("network", network), ("parent", parent), ("body_hash", body), ("state_root", history)]:
        assert bytes(first[field]) == computed, field
    block = block_id(network, 1, parent, first["time_ms"], body, 6, tree(log), history)
    return {k: v.hex() for k, v in [
        ("network", network), ("request", request), ("first_signing_hash", signed[0]),
        ("first_outcome_leaf", log[0]), ("first_accepted_leaf", accepted[0]),
        ("receipts_root", tree(log)), ("stream_merkle_root", tree(accepted)),
        ("stream_root", root), ("body_hash", body), ("history_root", history), ("block_id", block),
    ]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--validator", type=Path, help="path to a trusted ves-validator binary")
    args = parser.parse_args()
    if not __debug__:
        parser.error("run without -O so all checks execute")
    result = replay()
    assert result == read("vectors.json"), "computed values differ from the published vector"
    print(json.dumps(result, indent=2))
    if args.validator:
        subprocess.run([args.validator.resolve(), "verify-submission", ROOT / "committee.json",
                        ROOT / "request.json", ROOT / "proofs"], check=True)
    else:
        print("Hash and decision checks passed. Use --validator to verify signatures and finality.")

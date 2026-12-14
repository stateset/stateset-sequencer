#!/usr/bin/env python3
"""Recheck a governed voter replacement from public proofs and an independently pinned committee."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess


# Match the fixed-width prefix in consensus/block.rs. The validator authenticates
# and replays the whole archive before we compare individual proof headers to it.
HEADER = struct.Struct(">32sQ32sq32sI32s32s")


def archive_headers(path, tip):
    with path.open("rb") as stream:
        def frame_size():
            raw = stream.read(4)
            assert len(raw) == 4, "truncated archive"
            return int.from_bytes(raw, "big")

        assert stream.read(8) == b"VESARCH1", "unexpected archive version"
        stream.seek(frame_size(), 1)
        headers = {}
        for height in range(1, tip["height"] + 1):
            size = frame_size()
            assert size >= HEADER.size
            header = stream.read(HEADER.size)
            assert HEADER.unpack(header)[1] == height, "non-contiguous archive"
            headers[height] = header
            stream.seek(size - HEADER.size, 1)
        assert not stream.read(1) and stream.tell() == path.stat().st_size
    match_header(headers, tip)
    return headers


def match_header(headers, header):
    raw = HEADER.pack(bytes(header["network"]), header["height"], bytes(header["parent"]), header["time_ms"],
                      bytes(header["body_hash"]), header["count"], bytes(header["receipts_root"]),
                      bytes(header["state_root"]))
    assert headers.get(header["height"]) == raw, "proof belongs to a different history"


def check_replacement(directory, binary, committee_sha256, rank):
    if not __debug__:
        raise RuntimeError("proof verification requires Python assertions")
    committee = directory / "committee.json"
    raw = committee.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == committee_sha256, "wrong bootstrap committee"
    manifest = json.loads(raw)
    first = sorted(manifest["validators"])
    rotation = manifest["rotation"]
    assert len(first) == 4 and rotation["governed"] and rotation["protected"]
    assert rank in range(4)
    lost = first[rank]
    remaining = set(first) - {lost}
    length = rotation["blocks_per_epoch"]

    def read(name):
        return json.loads((directory / name).read_bytes())

    def verify(op, *args):
        result = subprocess.run([binary, op, committee, *args], capture_output=True, timeout=60)
        if result.returncode:
            raise ValueError(f"{op} rejected {Path(args[-1]).name}")
        return json.loads(result.stdout)

    def archive(name):
        path = directory / name
        return archive_headers(path, verify("verify-snapshot", path))

    before, after = archive("before.ves"), archive("after.ves")
    assert length <= len(before) < 2 * length - 1, "wrong observer archive epoch"
    assert all(after.get(h) == header for h, header in before.items()), "archive history changed"
    assert sum(HEADER.unpack(h)[5] for h in after.values()) == 3, "unexpected event count"
    # Slot three rests in epoch four. Its first possible vote is in epoch five.
    signing_epoch = 5 if rank == 3 else 4
    roster = first + [rotation["standby"]]
    for epoch in range(1, signing_epoch + 1):
        path = directory / f"epoch-{epoch}.json"
        record = verify("verify-epoch", str(epoch), path)
        match_header(after, read(path.name)["headers"][0])
        assert record["epoch"] == epoch and record["boundaryHeight"] == epoch * length - 1
        if epoch == 1:
            ballot = record["change"]
            assert set(ballot["approvals"]) == remaining, "expected all three surviving voters"
            assert ballot["request"]["replace"] == lost and ballot["request"]["epoch"] == 0
            newcomer = ballot["request"]["candidate"]
            assert newcomer not in roster
        else:
            assert record["change"] is None
        if epoch == 4:
            roster[rank] = newcomer
        installed = set(record["validators"])
        expected = set((roster + roster)[epoch:epoch + 4])
        assert record["outcome"] == "success" and installed == expected, "unexpected signing committee"
        assert (newcomer in installed) == (epoch == signing_epoch)
    assert newcomer in installed and lost not in installed

    heights = []
    events = []
    for sequence, n in enumerate((0, 2, 4), 1):
        event = directory / f"event-{n}.json"
        proof = directory / f"receipt-{n}.json"
        outcome = verify("verify", event, proof)
        assert outcome["decision"] == {"accepted": {"sequence": sequence}}, "wrong receipt sequence"
        header = read(proof.name)["headers"][0]
        match_header(after, header)
        heights.append(header["height"])
        events.append(read(event.name))
        if n == 0:
            continue
        request, ack = directory / f"request-{n}.json", directory / f"ack-{n}.json"
        epoch = 0 if n == 2 else signing_epoch
        assert read(request.name)["events"] == [events[-1]]
        assert verify("verify-replication", request, ack) == dict(status="replicated", events=1, epoch=epoch)
        signers = set(read(ack.name)["signatures"])
        assert len(signers) == 3 and lost not in signers
        if n == 2:
            assert signers == remaining, "missing survivor signature"
        else:
            assert newcomer in signers and signers <= installed, "replacement did not acknowledge"
            match_header(after, read(ack.name)["epochProof"]["headers"][0])

    assert 0 < heights[0] < heights[1] < length
    assert signing_epoch * length <= heights[2] < (signing_epoch + 1) * length
    assert len({e["event_id"] for e in events}) == 3
    assert len({(e["tenant_id"], e["store_id"], e["entity_id"]) for e in events}) == 1
    assert [e["base_version"] for e in events] == [0, 1, 2]
    return dict(committeeSha256=committee_sha256, lostRank=rank, signingEpoch=signing_epoch,
                receiptHeights=heights, observerHeight=len(before), finalHeight=len(after))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--committee-sha256", required=True, help="committee digest recorded before the failure")
    parser.add_argument("--lost-rank", required=True, type=int, choices=range(4))
    parser.add_argument("--binary", type=Path, default=Path(os.getenv("VALIDATOR_BIN", "target/release/ves-validator")))
    args = parser.parse_args()
    try:
        result = check_replacement(args.directory, args.binary, args.committee_sha256, args.lost_rank)
    except (AssertionError, OSError, RuntimeError, ValueError, LookupError, TypeError, struct.error,
            OverflowError, subprocess.TimeoutExpired) as exc:
        parser.error(f"incomplete or invalid replacement evidence ({exc or type(exc).__name__})")
    print(json.dumps(result))


if __name__ == "__main__":
    main()

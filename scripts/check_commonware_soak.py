#!/usr/bin/env python3
"""Recompute a local sustained-load report and enforce explicit performance limits."""

import argparse
import json
import math
from pathlib import Path
import re
from statistics import median
import sys

from commonware_benchmark import check_peer_settings
from commonware_soak import (
    ADMISSIONS_PER_START, CAPACITY, CLIENTS, RECEIPT_ORDER, RESTART_ORDER, VOTERS, admission_breakdown,
    binary_digest, check_client_stages, check_recovery, summarize_load, summarize_rejoin, summarize_samples, validate_load,
)


def nonnegative(number):
    return type(number) in (int, float) and math.isfinite(number) and number >= 0


def check_comparison(comparison, report, total, baseline):
    digest = comparison["baselineSha256"]
    assert re.fullmatch("[0-9a-f]{64}", digest) and digest != report["binarySha256"]
    if baseline:
        assert digest == binary_digest(baseline), "baseline build differs"
    assert re.fullmatch("[0-9a-f]{64}", comparison["checkpointSha256"])
    assert type(comparison["checkpointBytes"]) is int
    db = comparison["database"]
    assert db["decisions"] == total and db["pending"] == 0
    assert re.fullmatch("[0-9a-f]{64}", db["tipSha256"])
    for key in ("orderedDecisionsSha256", "acceptedEventsSha256"):
        assert db[key] == report["agreement"][key], "restart ledger differs from verified receipts"
    height, loaded, replayed = db["height"], comparison["loadedCheckpointHeight"], comparison["replayedEvents"]
    assert all(type(v) is int for v in (height, loaded, replayed))
    assert height >= report["overload"]["fourthVoterRestart"]["firstHeight"]
    assert 0 < loaded <= height and 0 <= replayed <= min(total, 256 * (height - loaded))
    assert type(comparison["forcedCheckpoint"]) is bool
    if comparison["forcedCheckpoint"]:
        assert loaded == height
    trials = comparison["trials"]
    assert tuple(t["build"] for t in trials) == RESTART_ORDER, "incomplete or reordered restart trials"
    for t in trials:
        assert nonnegative(t["firstStatusMs"]) and t["firstStatusMs"] > 0
        if t["build"] == "current":
            check_recovery(t["recovery"], height, loaded, replayed, t["firstStatusMs"], comparison["checkpointBytes"])
    return {build + "MedianRestartMs": round(median(t["firstStatusMs"] for t in trials if t["build"] == build), 3)
            for build in ("baseline", "current")}


def check_receipt_comparison(report, baseline):
    comparison = report["receiptComparison"]
    assert comparison["events"] == report["batchSize"]
    digest = comparison["baselineSha256"]
    assert re.fullmatch("[0-9a-f]{64}", digest) and digest != report["binarySha256"]
    if baseline:
        assert digest == binary_digest(baseline), "receipt baseline build differs"
    assert re.fullmatch("[0-9a-f]{64}", comparison["proofsSha256"])
    trials = comparison["trials"]
    assert tuple(t["build"] for t in trials) == RECEIPT_ORDER, "incomplete or reordered receipt trials"
    assert all(nonnegative(t["clientMs"]) and t["clientMs"] > 0 for t in trials)
    return {build + "MedianReceiptMs": round(median(t["clientMs"] for t in trials if t["build"] == build), 3)
            for build in ("baseline", "current")}


def check_admission_comparison(report, baseline):
    comparison = report["admissionComparison"]
    assert comparison["events"] == report["batchSize"] and comparison["voter"] == 0
    digest = comparison["baselineSha256"]
    assert re.fullmatch("[0-9a-f]{64}", digest) and digest != report["binarySha256"]
    if baseline:
        assert digest == binary_digest(baseline), "admission baseline build differs"
    starts = comparison["starts"]
    assert tuple(s["build"] for s in starts) == RESTART_ORDER, "incomplete or reordered admission trials"
    durations = {"baseline": [], "current": []}
    for start in starts:
        build = start["build"]
        assert len(start["samples"]) == ADMISSIONS_PER_START
        for client in start["samples"]:
            check_client_stages(client, report["batchSize"])
            admission_breakdown(client, require_server=build == "current")
            durations[build].append(client["admissionMs"])
    return {build + "MedianAdmissionMs": round(median(times), 3) for build, times in durations.items()}


def verify_soak(report, binary=None, *, require_recovery=False, baseline=None, require_receipt_stages=False,
                receipt_baseline=None, require_admission_stages=False, admission_baseline=None):
    if not __debug__:
        raise RuntimeError("verification requires Python assertions")
    assert report["status"] == "passed" and report["benchmark"] == "verified-soak", "incomplete soak"
    assert report["topology"] == "loopback" and report["transport"] == "mtls"
    assert re.fullmatch("[0-9a-f]{64}", report["binarySha256"])
    if binary:
        assert binary_digest(binary) == report["binarySha256"], "validator build differs"
    assert report["simplexSettings"]["profile"] in ("standard", "lan", "wan")
    peer = report["peerTransport"]
    check_peer_settings(peer, peer["profile"], loopback=True)
    config = (report["seconds"], report["batchesPerSecond"], report["batchSize"])
    assert all(type(x) is int for x in config)
    validate_load(config)
    seconds, rate, size = config
    batches = seconds * rate
    assert report["maxClients"] == CLIENTS and report["projectionPauseSeconds"] == 4 and report["pausedVoter"] == 0
    timings = report["timings"]
    assert len(timings) == batches, "missing batches"
    for n, row in enumerate(timings):
        assert row["batch"] == n and type(row["batch"]) is int, "duplicate or out-of-order batch"
        assert type(row["highestReceiptHeight"]) is int and row["highestReceiptHeight"] > 0
        start, end = row["startedMs"], row["finishedMs"]
        scheduled = n * 1000 / rate
        for key in ("startedMs", "finishedMs", "clientMs", "startDelayMs", "scheduledToVerifiedMs"):
            assert nonnegative(row[key]), "invalid batch timing"
        assert end >= start >= scheduled - .001
        assert abs(start - scheduled - row["startDelayMs"]) < .002, "inconsistent scheduling delay"
        assert abs(end - start - row["clientMs"]) < .002, "inconsistent client timing"
        assert abs(end - scheduled - row["scheduledToVerifiedMs"]) < .002, "inconsistent latency"
    # Drain is measured after verification and before the final resource scrape.
    # Bound this observation by both clocks instead of treating it as client time.
    drain = report["load"]["drainAfterWindowMs"]
    assert nonnegative(drain)
    assert max(r["finishedMs"] for r in timings) <= seconds * 1000 + drain + .001
    load = summarize_load(config, timings, seconds + drain / 1000)
    if require_receipt_stages or receipt_baseline or "receiptComparison" in report:
        assert "clientStages" in load, "missing receipt stage timings"
    if require_admission_stages or admission_baseline or "admissionComparison" in report:
        assert "admissionStages" in load.get("clientStages", {}), "missing admission stage timings"
    load["eventsPerStore"] = [(batches - batches // 5) * size, batches // 5 * size]
    assert load == report["load"], "load summary differs from raw timings"

    samples = report["samples"]
    assert len(samples) >= 3 and samples[-1]["elapsedMs"] >= seconds * 1000 + drain
    for n, sample in enumerate(samples):
        assert len(sample["voters"]) == len(VOTERS)
        assert nonnegative(sample["elapsedMs"]) and nonnegative(sample["walPosition"])
        if n:
            assert samples[n - 1]["elapsedMs"] < sample["elapsedMs"], "sample clock reversed"
            assert samples[n - 1]["walPosition"] <= sample["walPosition"], "WAL position reversed"
        for i, voter in enumerate(sample["voters"]):
            for key in ("height", "pending", "sqlPending", "lagBlocks", "rssBytes", "peakRssBytes",
                        "stateDirectoryBytes", "databaseBytes", "unlinkedBytes", "cpuSeconds"):
                assert nonnegative(voter[key]), "invalid voter sample"
            assert max(voter["pending"], voter["sqlPending"]) <= CAPACITY
            assert voter["peakRssBytes"] >= voter["rssBytes"] > 0
            if n:
                previous = samples[n - 1]["voters"][i]
                assert voter["height"] >= previous["height"] and voter["cpuSeconds"] >= previous["cpuSeconds"]
    assert any(s["voters"][0]["blockedWriter"] is True for s in samples), "missing blocked writer"
    assert any(s["voters"][0]["lagBlocks"] > 0 for s in samples), "missing projection backlog"
    highest = max(r["highestReceiptHeight"] for r in timings)
    assert all(v["height"] >= highest for v in samples[-1]["voters"]), "undelivered receipt height"
    resources = summarize_samples(samples)
    assert report["resources"] == resources, "resource summary differs from raw observations"

    overload = report["overload"]
    assert overload["queuedBeforeRestart"] == CAPACITY and overload["http429Responses"] == 3
    assert overload["retriedEvents"] == 2
    for key in ("restoredQuorumToDrainMs", "retryToDrainMs", "fourthVoterCatchUpMs"):
        assert nonnegative(overload[key]) and overload[key] > 0
    if require_recovery or baseline or "restartComparison" in report:
        assert "recovery" in overload.get("fourthVoterRestart", {}), "missing recovery timings"
    if "fourthVoterRestart" in overload:
        trace = overload["fourthVoterRestart"]
        for k in ("loadedCheckpointHeight", "stoppedHeight", "firstHeight", "replayedBlocks", "replayedEvents"):
            assert type(trace[k]) is int and trace[k] >= 0
        assert nonnegative(trace["firstStatusMs"]) and trace["firstStatusMs"] <= overload["fourthVoterCatchUpMs"]
        assert samples[-1]["voters"][3]["height"] <= trace["stoppedHeight"] <= trace["firstHeight"]
        assert trace["replayedBlocks"] == trace["stoppedHeight"] - trace["loadedCheckpointHeight"]
        assert trace["replayedEvents"] <= min(batches * size, 256 * trace["replayedBlocks"])
        if trace["loadedCheckpointHeight"] == 0:
            assert trace["replayedEvents"] == batches * size
        if "observations" in trace or "milestones" in trace:
            assert trace["milestones"] == summarize_rejoin(trace, batches * size + CAPACITY + 2,
                                                         overload["fourthVoterCatchUpMs"])
        if "recovery" in trace:
            check_recovery(trace["recovery"], trace["stoppedHeight"], trace["loadedCheckpointHeight"],
                           trace["replayedEvents"], trace["firstStatusMs"])
    agreement = report["agreement"]
    total = batches * size + CAPACITY + 2
    conflicts, duplicates = (batches + 9) // 10, (batches + 4) // 10
    assert agreement["verifiedReceipts"] == total and agreement["identicalReplicas"] == len(VOTERS)
    assert agreement["counts"] == dict(accepted=total - conflicts - duplicates, versionConflict=conflicts,
                                       duplicateCommand=duplicates), "decision counts differ"
    for key in ("orderedDecisionsSha256", "acceptedEventsSha256"):
        assert re.fullmatch("[0-9a-f]{64}", agreement[key])
    latency = load["scheduledToVerifiedMs"]
    comparisons = {}
    if baseline or "restartComparison" in report:
        comparisons.update(check_comparison(report["restartComparison"], report, total, baseline))
    if receipt_baseline or "receiptComparison" in report:
        comparisons.update(check_receipt_comparison(report, receipt_baseline))
    if admission_baseline or "admissionComparison" in report:
        comparisons.update(check_admission_comparison(report, admission_baseline))
    return dict(seconds=seconds, verifiedRate=load["verifiedPerSecond"], p95Ms=latency["p95"], p99Ms=latency["p99"],
                peakRssMiB=max(v["peakRssBytes"] for v in resources["voters"]) / 1048576,
                loadDrainMs=drain, queueDrainMs=overload["restoredQuorumToDrainMs"],
                catchUpMs=overload["fourthVoterCatchUpMs"], verifiedReceipts=total, **comparisons)


LIMITS = {"min-seconds": "seconds", "min-rate": "verifiedRate", "max-p95-ms": "p95Ms", "max-p99-ms": "p99Ms",
          "max-rss-mib": "peakRssMiB", "max-load-drain-ms": "loadDrainMs", "max-queue-drain-ms": "queueDrainMs",
          "max-catch-up-ms": "catchUpMs"}


def violations(metrics, limits):
    for flag, key in LIMITS.items():
        limit = limits.get(flag)
        if limit is None:
            continue
        if not nonnegative(limit) or limit == 0:
            raise ValueError(f"--{flag} requires a finite positive value")
        missed = metrics[key] < limit if flag.startswith("min-") else metrics[key] > limit
        if missed:
            yield f"{key} of {metrics[key]} missed --{flag} {limit}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--binary", type=Path, help="require a matching validator binary digest")
    parser.add_argument("--require-recovery", action="store_true", help="require voter restart stage timings")
    parser.add_argument("--require-receipt-stages", action="store_true", help="require the client timing breakdown")
    parser.add_argument("--baseline", type=Path, help="require a restart comparison against this binary")
    parser.add_argument("--receipt-baseline", type=Path, help="require a receipt comparison against this binary")
    parser.add_argument("--require-admission-stages", action="store_true", help="require detailed admission timings")
    parser.add_argument("--admission-baseline", type=Path, help="require admission retries against this server build")
    for flag in LIMITS:
        parser.add_argument("--" + flag, dest=flag, type=float)
    args = parser.parse_args()
    try:
        metrics = verify_soak(json.loads(args.report.read_bytes()), args.binary,
                              require_recovery=args.require_recovery, baseline=args.baseline,
                              require_receipt_stages=args.require_receipt_stages, receipt_baseline=args.receipt_baseline,
                              require_admission_stages=args.require_admission_stages,
                              admission_baseline=args.admission_baseline)
        errors = list(violations(metrics, vars(args)))
    except (AssertionError, RuntimeError, OSError, LookupError, ValueError, OverflowError, TypeError) as exc:
        parser.error(f"invalid or incomplete soak report ({exc or type(exc).__name__})")
    print(json.dumps(metrics))
    for error in errors:
        print(error, file=sys.stderr)
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Recompute an outage run from its local reports and check operator-supplied limits."""

import argparse
import json
import math
import os
from pathlib import Path
import re
from statistics import median
import sys

from commonware_benchmark import DIRECTED_PROFILES, check_peer_settings
from commonware_cluster import binary_digest, check_host_groups
from commonware_compare import online_timeouts
from commonware_outage import (
    load_config, outage_summary, peer_recovery, peer_work, phase_summary, recovery_summary, trial_filename,
    trial_schedule, verify_postgres_crash,
)
from commonware_outage_report import (
    database_details, dial_directions, measurements, peer_activity, peer_times, render_html, trial_key, trial_label,
    voter_summaries,
)
from commonware_soak import VOTERS, summarize_load


def verify_trial(plan, trial, *, require_distinct_hosts=False):
    load = tuple(plan[k] for k in ("secondsPerPhase", "batchesPerSecond", "batchSize"))
    total, rate, size = load_config(load)
    voter = trial["stoppedVoter"]
    lab = plan["lab"]
    topology = "ssh-loopback" if lab == "loopback" else ("ssh-lab" if lab else "ssh")
    assert trial["status"] == "passed" and trial["phase"] == "complete", "incomplete trial"
    assert trial["topology"] == topology and trial["transport"] == "mtls", "wrong topology"
    distinct = require_distinct_hosts or plan.get("requireDistinctHosts", False)
    if distinct and topology != "ssh":
        raise ValueError("distinct hosts require an SSH inventory, this run used a local lab")
    if distinct or "hostGroups" in trial:
        check_host_groups(trial.get("hostGroups"), require_distinct=distinct)
    for field in ("binarySha256", "committeeSha256"):
        assert re.fullmatch("[0-9a-f]{64}", trial[field]), f"invalid {field}"
    if topology == "ssh-lab":
        assert trial["peerNetwork"]["name"] == lab, "peer network changed"
        assert [r["voter"] for r in trial["peerTraffic"] if r["packets"] > 0] == list(VOTERS), "missing peer traffic"
    else:
        assert "peerNetwork" not in trial, "unexpected peer network"
    assert trial["simplexSettings"]["profile"] == plan["simplexProfile"], "profile changed"
    check_peer_settings(trial.get("peerTransport"), plan.get("peerProfile"), lab == "loopback")
    for field in ("binarySha256", "clientSite", "voterSites", "secondsPerPhase", "batchesPerSecond", "batchSize"):
        assert trial[field] == plan[field], f"{field} differs from plan"
    rows = trial["timings"]
    for row in rows:
        if plan.get("traceAdmission", False):
            assert "admissionStages" in row["clientStages"], "missing admission stages"
        else:
            assert "clientStages" not in row, "unexpected client stages"
        start, end = row["startedMs"], row["finishedMs"]
        scheduled = row["batch"] * 1000 / rate
        if not (0 <= start <= end and start >= scheduled - .001
                and abs((start - scheduled) - row["startDelayMs"]) < .002
                and abs((end - start) - row["clientMs"]) < .002
                and abs((end - scheduled) - row["scheduledToVerifiedMs"]) < .002):
            raise ValueError(f"voter {voter} batch {row['batch']} has inconsistent timestamps")
        assert row["highestReceiptHeight"] > 0, "invalid receipt height"
        signers = row["admissionSigners"]
        assert len(set(signers)) == len(signers) == 3 and set(signers) <= set(VOTERS), "invalid admission signers"
    assert trial["phases"] == phase_summary(load, rows), "phase timing mismatch"
    boundaries = trial["boundaries"]
    assert boundaries["stopRequestedMs"] >= load[0] * 1000, "early stop"
    assert boundaries["restartRequestedMs"] >= 2 * load[0] * 1000, "early restart"
    states = trial["samples"][-1]["voters"]
    assert len(states) == len(VOTERS) and all(s and not s["pending"] for s in states), "incomplete drain"
    counters = trial["outageMetrics"]
    assert boundaries["stoppedMs"] <= counters["firstSampleMs"] < counters["lastSampleMs"] <= boundaries["restartRequestedMs"], (
        "counter samples outside outage"
    )
    assert set(counters["simplexByVoter"]) == {str(i) for i in VOTERS if i != voter}, "wrong survivors"
    online_timeouts(counters, "simplexByVoter")
    expected = outage_summary(rows, trial["samples"], trial["boundaries"], voter, size)
    assert trial["outage"] == expected, "outage timing mismatch"
    # Older reports only retained successful readiness responses.
    if "recovery" in trial or any("unready" in s for s in trial["samples"]):
        recovery = recovery_summary(trial["samples"], boundaries, voter, expected)
        assert trial.get("recovery") == recovery, "recovery timing mismatch"
    if plan.get("tracePeers", False):
        assert "recovery" in trial, "peer timing requires recovery observations"
        peers = peer_recovery(trial["samples"], boundaries, voter)
        assert trial["peerRecovery"] == peers, "peer timing mismatch"
    else:
        assert "peerRecovery" not in trial and not any("peers" in s for s in trial["samples"]), (
            "unexpected peer observations"
        )
    directed = plan.get("peerProfile") in DIRECTED_PROFILES and plan.get("tracePeers", False)
    assert ("peerKeyOrder" in trial) == directed, "missing or unexpected dial direction evidence"
    if directed:
        assert plan.get("capturePeerWork") and isinstance(trial["peerKeyOrder"], list), "missing directed counters"
    if plan.get("capturePeerWork", False):
        assert plan["tracePeers"], "unexpected peer counter collection"
        expected_work = peer_work(trial["peerCountersBefore"], trial["peerCountersAfter"], voter,
                                  key_order=trial.get("peerKeyOrder"))
        assert trial["peerWork"] == expected_work, "peer counter mismatch"
    else:
        assert not any(k in trial for k in ("peerWork", "peerCountersBefore", "peerCountersAfter")), (
            "unplanned peer counters"
        )
    elapsed = total + trial["load"]["drainAfterWindowMs"] / 1000
    assert 1000 * elapsed + .002 >= max(r["finishedMs"] for r in rows), "drain predates last verification"
    last_poll = trial["samples"][-1]
    assert last_poll.get("peers", last_poll)["elapsedMs"] <= 1000 * elapsed + .002, "poll after drain"
    assert trial["load"] == summarize_load((total, rate, size), rows, elapsed), "load timing mismatch"
    verify_postgres_crash(trial, plan.get("crashPostgres", False), plan.get("waitForPending", False))
    agreement = trial["agreement"]
    conflicts, duplicates = (len(rows) + 9) // 10, (len(rows) + 4) // 10
    assert agreement["verifiedReceipts"] == total * rate * size and agreement["identicalReplicas"] == 4, (
        "incomplete replica agreement"
    )
    assert agreement["counts"] == dict(versionConflict=conflicts, duplicateCommand=duplicates,
                                       accepted=total * rate * size - conflicts - duplicates), "wrong decision counts"


def read_trials(directory, *, require_distinct_hosts=False, binary=None):
    plan = json.loads((directory / "plan.json").read_bytes())
    if binary is not None and binary_digest(binary) != plan["binarySha256"]:
        raise ValueError(f"validator build differs from {directory}/plan.json")
    summary = json.loads((directory / "summary.json").read_bytes())
    trials = summary.pop("trials")
    assert summary == plan, "summary differs from plan"
    targets = plan["outageVoters"]
    assert targets and len(set(targets)) == len(targets) and all(type(i) is int and i in VOTERS for i in targets), (
        "invalid outage targets"
    )
    rounds = plan.get("rounds", 1)
    assert type(rounds) is int and rounds >= 1 and len(trials) == rounds * len(targets), "missing or extra trials"
    assert len({t["committeeSha256"] for t in trials}) == len(trials), "committee reused"
    for trial, (iteration, voter, _) in zip(trials, trial_schedule(targets, (None,), rounds)):
        assert type(trial["stoppedVoter"]) is int and trial["stoppedVoter"] == voter, "unexpected outage target"
        if rounds > 1:
            assert type(trial.get("round")) is int and trial["round"] == iteration, "unexpected trial round"
        else:
            assert "round" not in trial, "unexpected trial round"
        raw = json.loads((directory / trial_filename(trial)).read_bytes())
        assert trial == {k: v for k, v in raw.items() if k not in ("samples", "timings")}, "summary mismatch"
        verify_trial(plan, raw, require_distinct_hosts=require_distinct_hosts)
    return trials


def match_trials(trials, baseline, *, compare_builds=False, compare_peers=False):
    """Hold workload and topology fixed. Vary only the build, Simplex settings or peer profile."""
    if compare_builds and compare_peers:
        raise ValueError("vary only one setting at a time")
    by_target = {trial_key(t): t for t in baseline}
    if {trial_key(t) for t in trials} != set(by_target):
        raise ValueError("outage targets or rounds differ")
    if {t["committeeSha256"] for t in trials} & {t["committeeSha256"] for t in baseline}:
        raise ValueError("expected independent committees")
    for trial in trials:
        previous = by_target[trial_key(trial)]
        for field in ("topology", "clientSite", "voterSites", "secondsPerPhase",
                      "batchesPerSecond", "batchSize", "maxClients"):
            if trial[field] != previous[field]:
                raise ValueError(f"runs differ in {field}")
        if trial.get("peerNetwork") != previous.get("peerNetwork"):
            raise ValueError("peer networks differ")
        if ("postgresCrash" in trial) != ("postgresCrash" in previous):
            raise ValueError("PostgreSQL crash settings differ")
        if (trial.get("postgresCrash", {}).get("waitedForPending", False)
                != previous.get("postgresCrash", {}).get("waitedForPending", False)):
            raise ValueError("pending drill modes differ")
        if any((k in trial) != (k in previous) for k in ("peerRecovery", "peerWork")):
            raise ValueError("peer tracing differs")
        if ("offlineFirstAdmissionMs" in trial.get("outage", {})) != (
                "offlineFirstAdmissionMs" in previous.get("outage", {})):
            raise ValueError("admission tracing differs")
        if compare_peers:
            if not (trial.get("peerTransport") and previous.get("peerTransport")):
                raise ValueError("missing peer settings")
            if trial["peerTransport"]["profile"] == previous["peerTransport"]["profile"]:
                raise ValueError("expected different peer profiles")
            if trial["simplexSettings"] != previous["simplexSettings"]:
                raise ValueError("peer comparisons require identical Simplex settings")
        elif trial.get("peerTransport") != previous.get("peerTransport"):
            raise ValueError("peer settings differ")
        if "hostGroups" in trial and "hostGroups" in previous and trial["hostGroups"] != previous["hostGroups"]:
            raise ValueError("Linux host groups differ")
        if compare_builds:
            if trial["binarySha256"] == previous["binarySha256"]:
                raise ValueError("build comparisons require different validator binaries")
            if trial["simplexSettings"] != previous["simplexSettings"]:
                raise ValueError("build comparisons require identical Simplex settings")
        elif trial["binarySha256"] != previous["binarySha256"]:
            raise ValueError("runs differ in binarySha256")
    return by_target


def print_comparison(trials, reference):
    """Report per-target wins separately from the medians of the trial measurements."""
    print("Measures in ms across matched outage targets. Lower is better.")
    print("Measure               Previous median  Current median  Previous worst  Current worst  Improved")
    for label, current, previous in measurements(trials, reference):
        old, new = previous.values(), current.values()
        improved = sum(current[v] < previous[v] for v in current)
        print(f"{label:<20} {median(old):>16.1f} {median(new):>15.1f} {max(old):>15.1f} {max(new):>14.1f} "
              f"{improved:>6}/{len(new)}")


def print_trial(label, trial):
    voter = trial["stoppedVoter"]
    outage = trial["outage"]
    profile = trial["simplexSettings"]["profile"]
    healthy, down, recovery = [p["scheduledToVerifiedMs"]["p95"] for p in trial["phases"]]
    live = sum(online_timeouts(trial["outageMetrics"], "simplexByVoter").values())
    print(f"{label:<8} {profile:<8} {voter:>7} {outage['freshVerifiedPerSecond']:>8.2f} "
          f"{healthy:>8.0f} {down:>8.0f} {recovery:>9.0f} {outage['longestVerificationGapMs']:>8.0f} "
          f"{outage['restartToVerifiedHeightMs']:>9.0f} {live:>14}")
    for key, name in (("onlineFirstAdmissionMs", "online first"), ("offlineFirstAdmissionMs", "offline first")):
        if key in outage:
            print(f"         admission {name} p50 {outage[key]['p50']} ms, p95 {outage[key]['p95']} ms")
    if crash := trial.get("postgresCrash"):
        print("         " + database_details(crash))
    if progress := trial.get("recovery"):
        print(f"         First response {progress['firstResponseMs']:.0f} ms, "
              f"first advance {progress['firstAdvanceMs']:.0f} ms, "
              f"target known {progress['targetKnownMs']:.0f} ms, "
              f"committed {progress['targetCommittedMs']:.0f} ms, "
              f"peak lag {progress['peakLagBlocks']} blocks")
    if peers := trial.get("peerRecovery"):
        print("         " + ", ".join(f"{name} {value}" for name, value in peer_times(peers)))
    if work := trial.get("peerWork"):
        print(f"         {work['dialAttempts']} dials, rate limits by IP {work['ipLimited']}, "
              f"subnet {work['subnetLimited']}, concurrency {work['concurrentLimited']}")
    if "peerKeyOrder" in trial:
        print("         " + dial_directions(trial))


def violations(trial, limits):
    for phase in trial["phases"]:
        for p, limit in (("p95", limits.max_p95_ms), ("p99", limits.max_p99_ms)):
            latency = phase["scheduledToVerifiedMs"][p]
            if limit is not None and latency > limit:
                yield f"{phase['phase']} {p} of {latency} ms exceeds {limit} ms"
    outage = trial["outage"]
    for metric, limit in (("longestVerificationGapMs", limits.max_gap_ms),
                          ("restartToVerifiedHeightMs", limits.max_recovery_ms)):
        if limit is not None and outage[metric] > limit:
            yield f"{metric} of {outage[metric]} exceeds {limit}"
    if limits.min_outage_rate is not None and outage["freshVerifiedPerSecond"] < limits.min_outage_rate:
        yield f"fresh verified rate of {outage['freshVerifiedPerSecond']} falls below {limits.min_outage_rate}"
    if limits.require_rejoin and not (outage["caughtUpUnderLoad"] and outage["returningVoterAcknowledgedEvents"]):
        yield "could not confirm catch-up and fresh acknowledgments under load"
    if (limit := getattr(limits, "max_offline_first_gap_ms", None)) is not None:
        if "offlineFirstAdmissionMs" not in outage or "onlineFirstAdmissionMs" not in outage:
            yield "missing online-first or offline-first admission timings"
        else:
            gap = round(outage["offlineFirstAdmissionMs"]["p50"] - outage["onlineFirstAdmissionMs"]["p50"], 2)
            if gap > limit:
                yield f"offline-first admission p50 exceeded online-first by {gap} ms, above {limit} ms"
    if (limit := getattr(limits, "max_all_peers_ms", None)) is not None:
        observed = trial.get("peerRecovery", {}).get("allVotingPeersMs")
        if observed is None:
            yield "no observation of all three connected voting peers"
        elif observed > limit:
            yield f"connection to all voting peers took {observed} ms, exceeding {limit} ms"


def positive(value):
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise ValueError("expected a finite positive limit")
    return number


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--binary", type=Path, help="require the current run to match this validator executable")
    parser.add_argument("--baseline-binary", type=Path, help="require --compare-build-to to match this executable")
    parser.add_argument("--html", type=Path, metavar="NEW_FILE", help="write a standalone visual report")
    comparison = parser.add_mutually_exclusive_group()
    comparison.add_argument("--compare-to", type=Path, help="reference run with the same validator binary")
    comparison.add_argument("--compare-build-to", type=Path,
                            help="reference run with a different binary and identical Simplex settings")
    comparison.add_argument("--compare-peer-to", type=Path,
                            help="different peer profile with the same binary and Simplex settings")
    parser.add_argument("--max-p95-ms", type=positive, help="maximum batch p95 in every phase")
    parser.add_argument("--max-p99-ms", type=positive, help="maximum batch p99 in every phase")
    parser.add_argument("--max-gap-ms", type=positive, help="maximum interval without verification during an outage")
    parser.add_argument("--max-offline-first-gap-ms", type=positive,
                        help="maximum extra median admission time when the stopped voter is tried first")
    parser.add_argument("--max-recovery-ms", type=positive, help="maximum time to reach pre-restart receipt height")
    parser.add_argument("--max-all-peers-ms", type=positive,
                        help="require all three connected peers with recorded votes within this time after restart")
    parser.add_argument("--min-outage-rate", type=positive, help="minimum fresh verified events/s on three voters")
    parser.add_argument("--require-rejoin", action="store_true", help="require catch-up and admissions under load")
    parser.add_argument("--require-admission-stages", action="store_true",
                        help="require admission timings for both online-first and offline-first submissions")
    parser.add_argument("--require-inventory", action="store_true", help="reject local lab runs")
    parser.add_argument("--require-distinct-hosts", action="store_true",
                        help="require inventory runs with four distinct boot IDs and machine IDs in every trial")
    parser.add_argument("--require-all-voters", action="store_true", help="require an outage trial for each voter")
    parser.add_argument("--require-postgres-crash", action="store_true",
                        help="require a verified immediate database shutdown and recovery for every outage")
    parser.add_argument("--require-pending", action="store_true",
                        help="require a nonempty recovered PostgreSQL inbox in every trial")
    parser.add_argument("--min-rounds", type=int, default=1, help="minimum completed rounds for each target")
    args = parser.parse_args()
    if not __debug__:
        parser.error("verification requires Python assertions")
    if args.baseline_binary and not args.compare_build_to:
        parser.error("--baseline-binary requires --compare-build-to")
    try:
        trials = read_trials(args.directory, require_distinct_hosts=args.require_distinct_hosts, binary=args.binary)
        directory = args.compare_build_to or args.compare_peer_to or args.compare_to
        reference = {}
        if directory:
            previous = read_trials(directory, require_distinct_hosts=args.require_distinct_hosts,
                                   binary=args.baseline_binary)
            reference = match_trials(trials, previous, compare_builds=args.compare_build_to is not None,
                                     compare_peers=args.compare_peer_to is not None)
    except (OSError, ValueError, AssertionError, KeyError, TypeError, IndexError, AttributeError, OverflowError) as exc:
        parser.error(f"invalid or incomplete run ({exc})")
    if args.require_inventory and any(t["topology"] != "ssh" for t in trials):
        parser.error("this run used a local lab")
    if args.require_all_voters and {t["stoppedVoter"] for t in trials} != set(VOTERS):
        parser.error("this run did not stop each voter")
    if args.require_admission_stages and not all(
            k in t["outage"] for t in trials for k in ("onlineFirstAdmissionMs", "offlineFirstAdmissionMs")):
        parser.error("missing online-first or offline-first admission timings")
    if (args.require_postgres_crash or args.require_pending) and not all("postgresCrash" in t for t in trials):
        parser.error("this run did not crash PostgreSQL in every trial")
    if args.require_pending and not all(t["postgresCrash"]["before"]["pending"] for t in trials):
        parser.error("this run includes at least one empty inbox at shutdown")
    if args.min_rounds < 1 or trials[-1].get("round", 1) < args.min_rounds:
        parser.error("minimum rounds must be positive and cannot exceed completed rounds per target")
    failures = []
    if args.compare_peer_to:
        print(f"Previous peers {previous[0]['peerTransport']['profile']}, "
              f"current peers {trials[0]['peerTransport']['profile']}")
    if args.compare_build_to:
        print(f"Previous build {previous[0]['binarySha256']}")
        print(f"Current build  {trials[0]['binarySha256']}")
    print("Phase columns show batch p95. All durations are in milliseconds.")
    print("Run      Profile  Stopped  Fresh/s  Healthy   Outage  Recovery  Max gap  Catch-up  Live timeouts")
    current_round = None
    for trial in trials:
        if trial.get("round") != current_round:
            current_round = trial["round"]
            print(f"Round {current_round}")
        if reference:
            print_trial("Previous", reference[trial_key(trial)])
        print_trial("Current", trial)
        for message in violations(trial, args):
            failures.append(f"{trial_label(trial)} failed because {message}")
            print(failures[-1], file=sys.stderr)
    if current_round:
        for line in voter_summaries(trials):
            print(line)
    if reference:
        print_comparison(trials, reference)
    if summary := peer_activity(trials):
        if reference:
            print("Previous", peer_activity(list(reference.values())))
        print("Current ", summary)
    if args.html:
        page = render_html(trials, reference, failures)
        try:
            with open(args.html, "x", encoding="utf-8", opener=lambda path, flags: os.open(path, flags, 0o600)) as out:
                out.write(page)
        except OSError as exc:
            parser.error(f"cannot write report ({exc})")
    return int(bool(failures))


if __name__ == "__main__":
    sys.exit(main())

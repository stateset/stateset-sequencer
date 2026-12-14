#!/usr/bin/env python3
"""Compare Simplex profiles on one inventory or a disposable Linux SSH lab."""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import signal
from statistics import median

from commonware_benchmark import validate_load
from commonware_cluster import binary_digest, inventory, run, terminate
from commonware_private import PEER_NETWORKS

PROFILES = ("standard", "wan", "lan")


def schedule(rounds, voters):
    """Keep each comparison together, rotating which profile goes first."""
    for iteration in range(rounds):
        for index, voter in enumerate(voters):
            shift = (iteration + index) % len(PROFILES)
            for profile in PROFILES[shift:] + PROFILES[:shift]:
                yield iteration + 1, voter, profile


def online_timeouts(phase, field):
    observed = Counter()
    for sample in phase[field].values():
        counts = Counter(sample["timeoutsByReason"])
        counts.subtract(sample["offlineLeaderTimeoutsByReason"])
        if any(value < 0 for value in counts.values()):
            raise ValueError("offline leader count exceeds all leader timeouts")
        observed.update(+counts)
    return observed


def summarize(runs):
    def typical(samples):
        return round(median(samples), 2)

    def phase(index):
        samples = [run["phases"][index] for run in runs]
        measured = Counter()
        warmup = Counter()
        for sample in samples:
            measured.update(online_timeouts(sample, "simplexByVoter"))
            warmup.update(online_timeouts(sample, "warmupSimplexByVoter"))
        return dict(medianEventsPerSecond=typical(p["eventsPerSecond"] for p in samples),
                    medianP95Ms=typical(p["batchLatencyMs"]["p95"] for p in samples),
                    medianP99Ms=typical(p["batchLatencyMs"]["p99"] for p in samples),
                    worstP95Ms=max(p["batchLatencyMs"]["p95"] for p in samples),
                    onlineLeaderTimeoutObservations=dict(measured),
                    warmupOnlineLeaderTimeoutObservations=dict(warmup))

    return dict(runs=len(runs), fourVoters=phase(0), threeVoters=phase(1),
                medianStopToFirstVerifiedMs=typical(r["phases"][1]["stopToFirstVerifiedMs"] for r in runs),
                medianRestartToAgreementMs=typical(r["restartToAgreementMs"] for r in runs))


def save(path, data):
    with path.open("x") as handle:
        json.dump(data, handle, indent=2, allow_nan=False)
        handle.write("\n")


def compare(args, plan):
    batches, size, concurrency = args.benchmark
    digest = binary_digest(args.binary)
    directory = args.output_dir
    directory.mkdir(mode=0o700)
    settings = dict(topology="ssh-lab" if args.lab else "ssh", peerNetwork=args.lab,
                    clientSite=plan["clientSite"] if plan else "test-client",
                    voterSites=[v["site"] for v in plan["voters"]] if plan else [f"local-{i}" for i in range(4)],
                    binarySha256=digest, batchesPerPhase=batches, batchSize=size, concurrency=concurrency,
                    outageVoters=args.outage_voters, rounds=args.rounds, profiles=PROFILES)
    save(directory / "plan.json", settings)
    groups = {(v, p): [] for v in args.outage_voters for p in PROFILES}
    committees = set()
    for iteration, voter, profile in schedule(args.rounds, args.outage_voters):
        label = f"round-{iteration}-voter-{voter}-{profile}"
        print(f"Running {label}", flush=True)
        if binary_digest(args.binary) != digest:
            raise ValueError("binary changed between runs")
        if args.lab:
            from commonware_ssh_lab import exercise
            report = exercise(args.binary, args.benchmark, profile, voter, args.lab)
        else:
            trial = argparse.Namespace(**vars(args), simplex_profile=profile, outage_voter=voter,
                                       loopback=False, check=False)
            report = run(trial, plan)
        for name in ("binarySha256", "topology", "clientSite", "voterSites", "batchesPerPhase",
                     "batchSize", "concurrency"):
            if report[name] != settings[name]:
                raise ValueError(f"{label} changed {name}")
        phases = report["phases"]
        if (report["stoppedVoter"] != voter or report["simplexSettings"]["profile"] != profile
                or report.get("peerNetwork", {}).get("name") != args.lab
                or report["identicalRowsPerReplica"] != 2 * (batches + 1) * size
                or [p["onlineVoters"] for p in phases] != [4, 3]
                or any(p["events"] != batches * size for p in phases)
                or report["committeeSha256"] in committees):
            raise ValueError(f"unexpected workload, profile or committee for {label}")
        committees.add(report["committeeSha256"])
        save(directory / f"{label}.json", report)
        groups[voter, profile].append(report)

    comparisons = [dict(stoppedVoter=v, profile=p, **summarize(runs)) for (v, p), runs in groups.items()]
    summary = dict(**settings, comparisons=comparisons)
    save(directory / "summary.json", summary)
    print("Stopped  Profile    Four p95 ms  Three p95 ms  First verified ms  Agreement ms")
    for row in comparisons:
        print(f"{row['stoppedVoter']:>7}  {row['profile']:<9}  {row['fourVoters']['medianP95Ms']:>11.2f}  "
              f"{row['threeVoters']['medianP95Ms']:>12.2f}  {row['medianStopToFirstVerifiedMs']:>17.2f}  "
              f"{row['medianRestartToAgreementMs']:>12.2f}")
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--inventory", type=Path, help="four disposable SSH benchmark hosts")
    target.add_argument("--lab", choices=PEER_NETWORKS, help="emulate peer links on one Linux machine")
    parser.add_argument("--ssh-config", type=Path)
    parser.add_argument("--require-distinct-hosts", action="store_true",
                        help="require four different Linux boot IDs and machine IDs before each trial")
    parser.add_argument("--binary", type=Path, default=Path(os.environ.get("VALIDATOR_BIN", "target/release/ves-validator")))
    parser.add_argument("--benchmark", nargs=3, type=int, required=True, metavar=("BATCHES", "SIZE", "CONCURRENCY"))
    parser.add_argument("--outage-voters", nargs="+", type=int, choices=range(4), default=[0])
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--output-dir", type=Path, required=True, help="new directory for reports")
    args = parser.parse_args()
    if not __debug__:
        parser.error("verification requires Python assertions")
    if args.rounds < 1 or len(args.outage_voters) != len(set(args.outage_voters)):
        parser.error("choose positive rounds and distinct outage voters")
    if args.lab and args.ssh_config:
        parser.error("--ssh-config requires --inventory")
    if args.lab and args.require_distinct_hosts:
        parser.error("--require-distinct-hosts requires --inventory")
    try:
        validate_load(args.benchmark)
        plan = inventory(args.inventory) if args.inventory else None
        args.binary = args.binary.resolve(strict=True)
        if not args.binary.is_file() or not os.access(args.binary, os.X_OK):
            raise ValueError("supply an executable validator binary")
        if args.output_dir.exists() or not args.output_dir.parent.is_dir():
            raise ValueError("choose a new output directory in an existing parent")
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    os.umask(0o077)
    compare(args, plan)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate)
    main()

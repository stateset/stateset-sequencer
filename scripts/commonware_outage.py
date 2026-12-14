#!/usr/bin/env python3
"""Keep a mixed workload running across voter failure and recovery on a disposable SSH committee."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import re
import signal
from threading import Event
import time

from commonware_benchmark import (
    DIRECTED_PROFILES, PEER_PROFILES,
    get_voter, peer_counters, peer_counts, record_peer_settings, traffic_delta, verify_dial_direction,
    voter_delta, voter_sample, voting_peer_counts,
)
from commonware_cluster import inventory, run, terminate
from commonware_host import ordered_digest
from commonware_private import PEER_NETWORKS
from commonware_soak import (
    CAPACITY, CLIENTS, VOTERS, MixedClient, binary_digest, check_decisions, dispatch, ms, percentiles, summarize_client,
    summarize_load, validate_load, verify_agreement, write_report,
)


def load_config(load):
    seconds, rate, size = load
    if seconds < 10:
        raise ValueError("use at least 10 seconds per phase")
    config = (3 * seconds, rate, size)
    validate_load(config)
    return config


def phase_summary(load, timings):
    """Attribute latency to scheduled time, including work finishing in a later phase."""
    seconds, rate, size = load
    per_phase = seconds * rate
    assert [r["batch"] for r in timings] == list(range(3 * per_phase))
    phases = []
    for i, name in enumerate(("healthy", "outage", "recovery")):
        rows = timings[i * per_phase:(i + 1) * per_phase]
        deadline = (i + 1) * seconds * 1000
        phases.append(dict(phase=name, events=len(rows) * size,
                           startedInWindow=sum(r["startedMs"] < deadline for r in rows) * size,
                           verifiedInWindow=sum(r["finishedMs"] <= deadline for r in rows) * size,
                           scheduledToVerifiedMs=percentiles(r["scheduledToVerifiedMs"] for r in rows),
                           startDelayMs=percentiles(r["startDelayMs"] for r in rows)))
        if "clientStages" in rows[0]:
            phases[-1]["admission"] = summarize_client(rows, size)["admissionStages"]
            phases[-1]["admissionMs"] = percentiles(r["clientStages"]["admissionMs"] for r in rows)
    return phases


def outage_summary(timings, samples, boundaries, voter, size):
    """Only count clients that actually started and finished while the voter was down."""
    stopped = boundaries["stoppedMs"]
    restart = boundaries["restartRequestedMs"]
    assert boundaries["stopRequestedMs"] <= stopped < restart <= boundaries["restartedMs"]
    down = [row for row in timings if row["startedMs"] > stopped and row["finishedMs"] < restart]
    assert down, "no fresh submission verified while running on three voters"
    survivors = [i for i in VOTERS if i != voter]
    assert all(row["admissionSigners"] == survivors for row in down), "wrong quorum during outage"
    failed_first = [row for row in down if row["batch"] % len(VOTERS) == voter]
    assert failed_first, "no submission with the stopped voter first verified during the outage"
    before = [row for row in timings if row["finishedMs"] < restart]
    height = max(row["highestReceiptHeight"] for row in before)
    # A readiness response from an early local tip is insufficient. Compare it
    # with the latest block for which the client held a proof before restart.
    caught_up = next((sample for sample in samples if sample["startedMs"] >= boundaries["restartedMs"]
                      and sample["voters"][voter] and sample["voters"][voter]["height"] >= height), None)
    assert caught_up, "returning voter did not reach the verified pre-restart height"
    resumed = [row for row in timings if row["startedMs"] > boundaries["restartedMs"]
               and voter in row["admissionSigners"]]
    completions = sorted(row["finishedMs"] for row in timings if stopped < row["finishedMs"] < restart)
    edges = [stopped, *completions, restart]
    admission = {}
    if "clientStages" in down[0]:
        live_first = [row for row in down if row["batch"] % len(VOTERS) != voter]
        for label, rows in (("offlineFirstAdmissionMs", failed_first), ("onlineFirstAdmissionMs", live_first)):
            if rows:
                admission[label] = percentiles(row["clientStages"]["admissionMs"] for row in rows)
    return dict(confirmedDownMs=round(restart - stopped, 3), verifiedWhileDown=len(down) * size, **admission,
                freshVerifiedPerSecond=round(len(down) * size * 1000 / (restart - stopped), 2),
                failedEndpointFirstEvents=len(failed_first) * size,
                stopToFirstFreshVerifiedMs=round(min(row["finishedMs"] for row in down)
                                                 - boundaries["stopRequestedMs"], 3),
                longestVerificationGapMs=round(max(b - a for a, b in zip(edges, edges[1:])), 3),
                preRestartVerifiedHeight=height,
                caughtUpUnderLoad=any(row["startedMs"] > caught_up["elapsedMs"] for row in timings),
                returningVoterAcknowledgedEvents=len(resumed) * size,
                restartToVerifiedHeightMs=round(caught_up["elapsedMs"] - restart, 3))


def recovery_summary(samples, boundaries, voter, outage):
    """First observed milestones from restart request through verified readiness."""
    target = outage["preRestartVerifiedHeight"]
    milestones = {}
    peak = previous = 0
    for sample in samples:
        assert previous <= sample["startedMs"] <= sample["elapsedMs"], "invalid polling order"
        previous = sample["elapsedMs"]
        ready, unready = sample["voters"], sample["unready"]
        assert len(ready) == len(unready) == len(VOTERS), "incomplete readiness sample"
        for active, waiting in zip(ready, unready):
            assert active is None or waiting is None, "conflicting readiness observations"
            state = active if active is not None else waiting
            if state is None:
                continue
            lag = state["knownHeight"] - state["height"]
            assert lag == state["lagBlocks"] >= 0 and state["height"] >= 0, "invalid reported lag"
            age = state["lastAdvanceAgeMs"]
            status = ("starting" if age is None else "stalled" if age >= state["stallAfterMs"]
                      else "catching_up" if lag > 1 else "advancing")
            assert state["status"] == status and (active is not None) == (status == "advancing"), (
                "inconsistent readiness status"
            )
        if sample["startedMs"] < boundaries["restartedMs"] or "readyMs" in milestones:
            continue
        state = ready[voter] or unready[voter]
        if state is None:
            continue
        elapsed = round(sample["elapsedMs"] - boundaries["restartRequestedMs"], 3)
        peak = max(peak, state["lagBlocks"])
        milestones.setdefault("firstResponseMs", elapsed)
        if state["knownHeight"] >= target:
            milestones.setdefault("targetKnownMs", elapsed)
        if state["lastAdvanceAgeMs"] is not None:
            milestones.setdefault("firstAdvanceMs", elapsed)
        if state["height"] >= target:
            milestones.setdefault("targetCommittedMs", elapsed)
            if ready[voter]:
                milestones["readyMs"] = elapsed
    assert milestones.get("readyMs") == outage["restartToVerifiedHeightMs"], "unverified recovery"
    return dict(milestones, peakLagBlocks=peak)


def peer_recovery(samples, boundaries, voter):
    """Use the scrape completion time, not the preceding readiness poll, for peer observations."""
    milestones = dict(firstConnectedMs=None, allConnectedMs=None, firstVotingPeerMs=None, allVotingPeersMs=None)
    last = 0
    for sample in samples:
        assert last <= sample["startedMs"], "overlapping peer polls"
        observable = sample["startedMs"] >= boundaries["restartedMs"] and (
            sample["voters"][voter] or sample["unready"][voter])
        if not observable:
            assert "peers" not in sample, "peer scrape without a restart response"
            continue
        peers = sample["peers"]
        last = peers["elapsedMs"]
        assert last >= sample["elapsedMs"], "peer scrape predates readiness poll"
        assert type(peers["voting"]) is int and type(peers["connected"]) is int
        assert 0 <= peers["voting"] <= peers["connected"] <= 3, "invalid peer counts"
        for key, field, count in (("firstConnectedMs", "connected", 1), ("allConnectedMs", "connected", 3),
                                  ("firstVotingPeerMs", "voting", 1), ("allVotingPeersMs", "voting", 3)):
            if milestones[key] is None and peers[field] >= count:
                milestones[key] = round(last - boundaries["restartRequestedMs"], 3)
    return milestones


def peer_work(before, after, stopped, *, key_order=None):
    """Only the returning voter restarted, so its new counters begin at zero."""
    keys = ("dialAttempts", "ipLimited", "subnetLimited", "concurrentLimited")
    assert len(before) == len(after) == len(VOTERS), "missing peer counters"
    totals = dict.fromkeys(keys, 0)
    for voter in VOTERS:
        for final, row in enumerate((before[voter], after[voter])):
            assert all(type(row[k]) is int and row[k] >= 0 for k in keys)
            if key_order is None:
                assert set(row) == set(keys)
            else:
                assert set(row) == set(keys) | {"dialsByTarget"}
                verify_dial_direction(row, voter, key_order, restarted=final and voter == stopped)
        if key_order is not None and voter != stopped:
            assert all(b >= a for a, b in zip(before[voter]["dialsByTarget"], after[voter]["dialsByTarget"])), (
                "surviving dial counter reset"
            )
        for key in keys:
            delta = after[voter][key] - (0 if voter == stopped else before[voter][key])
            assert delta >= 0, "surviving peer counter reset"
            totals[key] += delta
    return totals


def verify_postgres_crash(report, expected, wait_for_pending=False):
    """Check the worker's observations before accepting either a live or saved trial."""
    if not expected:
        assert not wait_for_pending, "pending drill requires a database crash"
        assert "postgresCrash" not in report, "unplanned PostgreSQL crash"
        return
    crash = report.get("postgresCrash")
    assert crash and crash["shutdownState"] == "in production", "missing unclean PostgreSQL shutdown"
    before = crash["before"]
    assert crash["started"] is True and before == crash["after"], "database changed during recovery"
    for key in ("tipSha256", "orderedDecisionsSha256", "acceptedEventsSha256", "pendingSha256"):
        assert re.fullmatch("[0-9a-f]{64}", before[key]), f"invalid database digest {key}"
    assert type(before["height"]) is int and before["height"] > 0, "missing pre-crash tip"
    assert type(before["decisions"]) is int and 0 < before["decisions"] <= report["load"]["events"]
    assert type(before["pending"]) is int and 0 <= before["pending"] <= CAPACITY
    assert crash.get("waitedForPending", False) is wait_for_pending, "wrong pending drill mode"
    if wait_for_pending:
        assert before["pending"] > 0, "empty inbox in pending drill"
    times = [crash[k] for k in ("sqlReadyMs", "snapshotCheckMs")]
    assert all(type(t) in (int, float) and math.isfinite(t) and t >= 0 for t in times), "invalid SQL timing"
    boundaries = report["boundaries"]
    assert sum(times) <= boundaries["restartedMs"] - boundaries["restartRequestedMs"] + 1, (
        "SQL recovery exceeds restart duration"
    )


def verify_crash_prefix(before, proofs):
    """Bind the pre-crash database to the client-verified receipts through its tip."""
    prefix = [proof for proof in proofs if proof[0] <= before["height"]]
    outcomes, accepted, _ = check_decisions(prefix)
    assert len(outcomes) == before["decisions"], "wrong pre-crash decision count"
    assert ordered_digest(outcomes) == before["orderedDecisionsSha256"], "wrong pre-crash decisions"
    assert ordered_digest(accepted) == before["acceptedEventsSha256"], "wrong pre-crash accepted events"


def measure_outage(report, args, committee, addresses, tls, pool, wait, stop, restart, read_ledger, hosts):
    config = load_config(args.load)
    seconds, rate, size = args.load
    voter = args.outage_voter
    trace_peers = getattr(args, "trace_peers", False)
    survivors = [i for i in VOTERS if i != voter]
    work = committee.parent
    client = MixedClient(args.binary, committee, work, addresses, tls)
    batches = config[0] * rate
    client.prepare(batches, size)
    identities = [json.loads((work / f"host-{i}" / "peer.json").read_bytes())["record"]["identity"]
                  for i in VOTERS]
    headers = [(work / "access" / "read" / f"{addr}.header").read_text().strip().split(": ", 1)[1]
               for addr in addresses]

    def get(i, path):
        return get_voter(addresses[i], tls, headers[i], path)

    def readiness():
        return list(pool.map(lambda i: get(i, "/v1/ready"), VOTERS))

    def check_settings():
        for status in pool.map(lambda i: get(i, "/v1/status"), VOTERS):
            assert status["network"] == client.network and status["simplex"]["profile"] == args.simplex_profile
            assert report.setdefault("simplexSettings", status["simplex"]) == status["simplex"]
            record_peer_settings(report, status, getattr(args, "peer_profile", None), args.loopback)

    def snapshot_peers():
        keys = identities if "peerKeyOrder" in report else None
        return list(pool.map(lambda i: peer_counters(get(i, "/metrics"), identities=keys), VOTERS))

    wait(lambda: all(readiness()), timeout=90)
    check_settings()
    wait(lambda: voting_peer_counts(identities, pool.map(lambda i: get(i, "/metrics"), VOTERS)) == [3] * 4,
         timeout=90)
    shaped = hosts is not None and hosts.peer_network != "local"
    if shaped:
        report["peerNetwork"] = hosts.shape_peers()
        traffic = hosts.peer_stats()
    if trace_peers:
        if args.peer_profile in DIRECTED_PROFILES:
            report["peerKeyOrder"] = sorted(VOTERS, key=identities.__getitem__)
        report["peerCountersBefore"] = snapshot_peers()
        if "peerKeyOrder" in report:
            for i, row in enumerate(report["peerCountersBefore"]):
                verify_dial_direction(row, i, report["peerKeyOrder"], restarted=False)

    timings, boundaries, samples = [], {}, []
    report.update(benchmark="verified-outage", transport="mtls", stoppedVoter=voter,
                  secondsPerPhase=seconds, batchesPerSecond=rate, batchSize=size, maxClients=CLIENTS,
                  boundaries=boundaries, samples=samples, timings=timings, phase="traffic")
    cancel = Event()

    def elapsed():
        return ms(time.monotonic() - origin)

    def interrupt():
        # Schedule independently of receipt collection, slow SSH and client backlog.
        if cancel.wait(max(0, origin + seconds - time.monotonic())):
            return
        boundaries["stopRequestedMs"] = elapsed()
        stop(voter)
        boundaries["stoppedMs"] = elapsed()
        if cancel.wait(max(0, origin + 2 * seconds - time.monotonic())):
            return
        boundaries["restartRequestedMs"] = elapsed()
        restart(voter)
        boundaries["restartedMs"] = elapsed()
        print(f"Restarted voter {voter} under load", flush=True)

    def sample():
        started = elapsed()
        progress = list(pool.map(lambda i: get_voter(addresses[i], tls, headers[i], "/v1/ready",
                                                     include_unready=True), VOTERS))
        states = [p if p and p["status"] == "advancing" else None for p in progress]
        # Preserve 503 progress without counting any of these nodes as ready.
        unready = [None if ready else p for p, ready in zip(progress, states)]
        samples.append(dict(startedMs=started, elapsedMs=elapsed(), voters=states, unready=unready))
        if (trace_peers and "restartedMs" in boundaries and started >= boundaries["restartedMs"]
                and progress[voter]):
            counts = peer_counts(identities, voter, get(voter, "/metrics"))
            samples[-1]["peers"] = dict(counts, elapsedMs=elapsed())
        return states

    def monitor():
        first = last = None
        while not cancel.wait(.5):
            states = sample()
            if "stoppedMs" not in boundaries or "restartRequestedMs" in boundaries:
                continue
            if samples[-1]["startedMs"] <= boundaries["stoppedMs"]:
                continue
            assert states[voter] is None and samples[-1]["unready"][voter] is None, "stopped voter still responds"
            snapshot = list(pool.map(lambda i: voter_sample(get(i, "/metrics")), survivors))
            if "restartRequestedMs" not in boundaries:
                last = (elapsed(), snapshot)
                if first is None:
                    first = last
        if first and last[0] > first[0]:
            report["outageMetrics"] = dict(firstSampleMs=first[0], lastSampleMs=last[0], simplexByVoter={
                i: voter_delta(a, b, identities[voter]) for i, a, b in zip(survivors, first[1], last[1])})

    def check_workers(_):
        for task in tasks:
            if task.done():
                task.result()

    print(f"Starting {3 * seconds}s at {rate * size} events/s with voter {voter} down in the middle", flush=True)
    with ThreadPoolExecutor(max_workers=2) as workers:
        report["startedUtc"] = datetime.now(timezone.utc).isoformat()
        origin = time.monotonic()
        tasks = [workers.submit(interrupt), workers.submit(monitor)]
        try:
            proofs = dispatch(config, client.submit, origin, timings, check_workers,
                              time_client=getattr(args, "trace_admission", False))
            tasks[0].result()
        finally:
            cancel.set()
            tasks[1].result()

    report["phase"] = "drain"
    report["phases"] = phase_summary(args.load, timings)
    assert len(proofs) == batches * size
    if shaped:
        report["peerTraffic"] = traffic_delta(traffic, hosts.peer_stats(), VOTERS)

    def drained():
        states = sample()
        if not all(states) or any(state["pending"] for state in states):
            return False
        statuses = list(pool.map(lambda i: get(i, "/v1/status"), VOTERS))
        for status in statuses:
            index = status["executionIndex"]
            total = index["indexedEvents"] + index["bufferedEvents"]
            assert total <= len(proofs), "unexpected extra decisions"
            if total < len(proofs) or status["pending"]:
                return False
        return True

    wait(drained, timeout=180)
    report["load"] = summarize_load(config, timings, time.monotonic() - origin)
    crash_mode = getattr(args, "crash_postgres", None)
    verify_postgres_crash(report, bool(crash_mode), crash_mode == "pending")
    # The client verified each signature before writing the replication proof.
    # Inspect the signer identities after timing so the report carries no keys.
    for row in timings:
        proof = json.loads((work / f"proofs-{row['batch']}" / "replication.json").read_bytes())
        row["admissionSigners"] = sorted(identities.index(key) for key in proof["signatures"])
        assert len(row["admissionSigners"]) == 3
    report["outage"] = outage_summary(timings, samples, boundaries, voter, size)
    report["recovery"] = recovery_summary(samples, boundaries, voter, report["outage"])
    if trace_peers:
        report["peerRecovery"] = peer_recovery(samples, boundaries, voter)
        report["peerCountersAfter"] = snapshot_peers()
        report["peerWork"] = peer_work(report["peerCountersBefore"], report["peerCountersAfter"], voter,
                                       key_order=report.get("peerKeyOrder"))
    assert "outageMetrics" in report, "no Simplex observations during the outage"
    check_settings()
    report["phase"] = "agreement"
    report["agreement"] = verify_agreement(proofs, list(pool.map(read_ledger, VOTERS)))
    if crash_mode:
        verify_crash_prefix(report["postgresCrash"]["before"], proofs)
    counts = report["agreement"]["counts"]
    assert counts["versionConflict"] == (batches + 9) // 10
    assert counts["duplicateCommand"] == (batches + 4) // 10
    print(f"Verified {len(proofs)} receipts against all replicas, "
          f"{report['outage']['verifiedWhileDown']} events submitted and verified on three voters", flush=True)
    report["phase"] = "teardown"


def peer_schedule(voters, profiles):
    """Alternate the order of the two profiles between outage targets."""
    for index, voter in enumerate(voters):
        for profile in (reversed(profiles) if index % 2 else profiles):
            yield voter, profile


def trial_schedule(voters, profiles, rounds):
    """Rotate the first target and reverse each voter's profile order every round."""
    for offset in range(rounds):
        pairs = list(peer_schedule(voters, profiles if offset % 2 == 0 else profiles[::-1]))
        shift = (offset % len(voters)) * len(profiles)
        for voter, profile in pairs[shift:] + pairs[:shift]:
            yield offset + 1, voter, profile


def trial_filename(trial):
    prefix = f"round-{trial['round']}-" if "round" in trial else ""
    return f"{prefix}voter-{trial['stoppedVoter']}.json"


def exercise(args, plan):
    """Keep verified runs and partial diagnostics, even if a later voter fails."""
    directory = args.output_dir
    directory.mkdir(mode=0o700)
    digest = binary_digest(args.binary)
    settings = dict(binarySha256=digest, secondsPerPhase=args.load[0], batchesPerSecond=args.load[1],
                    batchSize=args.load[2], simplexProfile=args.simplex_profile, outageVoters=args.outage_voters,
                    lab=args.lab, clientSite=plan["clientSite"] if plan else "test-client",
                    voterSites=[v["site"] for v in plan["voters"]] if plan else [f"local-{i}" for i in VOTERS])
    rounds = getattr(args, "rounds", 1)
    if rounds > 1:
        settings["rounds"] = rounds
    if getattr(args, "require_distinct_hosts", False):
        settings["requireDistinctHosts"] = True
    crash_mode = getattr(args, "crash_postgres", None)
    if crash_mode:
        settings["crashPostgres"] = True
        if crash_mode == "pending":
            settings["waitForPending"] = True
    if getattr(args, "trace_peers", False):
        settings["tracePeers"] = True
        settings["capturePeerWork"] = True
    if getattr(args, "trace_admission", False):
        settings["traceAdmission"] = True
    paired = getattr(args, "pair_peer_profiles", False)
    candidate = "responsive" if paired is True else paired
    profiles = ("standard", candidate) if paired else (getattr(args, "peer_profile", None),)
    plans, summaries, directories, committees = {}, {}, {}, set()
    for profile in profiles:
        output = directory / profile if paired else directory
        if paired:
            output.mkdir(mode=0o700)
        directories[profile] = output
        summaries[profile] = []
        plans[profile] = dict(settings)
        if profile:
            plans[profile]["peerProfile"] = profile
        write_report(output / "plan.json", plans[profile])

    for iteration, voter, profile in trial_schedule(args.outage_voters, profiles, rounds):
        output = directories[profile]
        print(f"Round {iteration}/{rounds} testing voter {voter} with {profile or 'default'} peer settings", flush=True)
        report = dict(status="failed", phase="deployment", stoppedVoter=voter)
        if rounds > 1:
            report["round"] = iteration
        filename = trial_filename(report)
        try:
            if args.lab:
                from commonware_ssh_lab import exercise as lab
                lab(args.binary, args.load, args.simplex_profile, voter, args.lab, outage_report=report,
                    trace_peers=settings.get("tracePeers", False), peer_profile=profile,
                    crash_postgres=crash_mode, trace_admission=settings.get("traceAdmission", False))
            else:
                trial = dict(vars(args), check=False, loopback=False, outage_voter=voter, peer_profile=profile)
                run(argparse.Namespace(**trial), plan, outage_report=report)
            assert report["phase"] == "teardown" and report["stoppedVoter"] == voter
            assert report["committeeSha256"] not in committees, "committee reused"
            committees.add(report["committeeSha256"])
            for field in ("binarySha256", "secondsPerPhase", "batchesPerSecond", "batchSize", "voterSites", "clientSite"):
                assert report[field] == settings[field], f"{field} changed during the experiment"
            assert report["simplexSettings"]["profile"] == args.simplex_profile
            if profile:
                assert report["peerTransport"]["profile"] == profile, "wrong peer profile"
            assert report["agreement"]["identicalReplicas"] == 4
            assert report["agreement"]["verifiedReceipts"] == 3 * args.load[0] * args.load[1] * args.load[2]
            report.update(status="passed", phase="complete")
        except BaseException as exc:
            report.update(status="failed", failureType=type(exc).__name__)
            if isinstance(exc, SystemExit):
                report["exitStatus"] = exc.code
            raise
        finally:
            write_report(output / filename, report)
        summaries[profile].append({k: v for k, v in report.items() if k not in ("timings", "samples")})
    for profile in profiles:
        write_report(directories[profile] / "summary.json", dict(plans[profile], trials=summaries[profile]))
    print(f"Saved verified results in {directory}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--inventory", type=Path, help="four disposable SSH benchmark hosts")
    target.add_argument("--lab", choices=["loopback", *PEER_NETWORKS], help="local SSH servers on one Linux host")
    parser.add_argument("--ssh-config", type=Path)
    parser.add_argument("--require-distinct-hosts", action="store_true",
                        help="require four different Linux boot IDs and machine IDs before every deployment")
    parser.add_argument("--trace-peers", action="store_true",
                        help="scrape connected and voting peer counts on the returning voter after restart")
    parser.add_argument("--trace-admission", action="store_true",
                        help="record admission stages and compare offline-first and online-first admissions")
    parser.add_argument("--crash-postgres", nargs="?", choices=("immediate", "pending"), const="immediate",
                        help="also crash the disposable database, optionally holding block writes for a nonempty inbox")
    parser.add_argument("--binary", type=Path, default=Path(os.environ.get("VALIDATOR_BIN", "target/release/ves-validator")))
    parser.add_argument("--load", nargs=3, type=int, required=True, metavar=("SECONDS_PER_PHASE", "BATCHES_PER_SECOND", "SIZE"))
    parser.add_argument("--simplex-profile", choices=["standard", "wan", "lan"], default="standard")
    peers = parser.add_mutually_exclusive_group()
    peers.add_argument("--peer-profile", choices=PEER_PROFILES,
                       help="request and verify the same peer dial settings on all four validators")
    peers.add_argument("--pair-peer-profiles", nargs="?", const="responsive", choices=PEER_PROFILES[1:],
                       help="alternate standard with this profile at each target (default responsive)")
    parser.add_argument("--outage-voters", nargs="+", type=int, choices=VOTERS, default=[0])
    parser.add_argument("--rounds", type=int, default=1, help="repeat every outage target with fresh committees")
    parser.add_argument("--output-dir", type=Path, required=True, help="new directory for trial reports")
    args = parser.parse_args()
    if not __debug__:
        parser.error("verification requires Python assertions")
    if args.lab and args.ssh_config:
        parser.error("--ssh-config requires --inventory")
    if args.lab and args.require_distinct_hosts:
        parser.error("--require-distinct-hosts requires --inventory")
    if len(set(args.outage_voters)) != len(args.outage_voters):
        parser.error("choose distinct outage targets")
    if args.rounds < 1:
        parser.error("rounds must be positive")
    try:
        load_config(args.load)
        plan = inventory(args.inventory) if args.inventory else None
        args.binary = args.binary.resolve(strict=True)
        if not args.binary.is_file() or not os.access(args.binary, os.X_OK):
            raise ValueError("supply an executable validator binary")
        if args.output_dir.exists() or not args.output_dir.parent.is_dir():
            raise ValueError("choose a new output directory under an existing directory")
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    os.umask(0o077)
    exercise(args, plan)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate)
    main()

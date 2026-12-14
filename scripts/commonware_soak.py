"""Paced, verified load and deterministic overload on disposable local validators."""

from collections import Counter
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait as finished
import hashlib
import json
import math
import os
from datetime import datetime, timezone
from pathlib import Path
import stat
import subprocess
from threading import Event
import time
import uuid

from commonware_benchmark import get_voter, peer_counts, record_peer_settings
from commonware_host import database_snapshot, ledger_digests, ordered_digest

VOTERS = range(4)
CLIENTS = 16
CAPACITY = 512
RESTART_ORDER = ("baseline", "current", "current", "baseline") * 2
RECEIPT_ORDER = ("baseline", "current", "current", "baseline") * 6
ADMISSIONS_PER_START = 6


def validate_load(config):
    seconds, rate, size = config
    if not (seconds >= 10 and 1 <= rate <= 32 and 2 <= size <= 64 and seconds * rate * size <= 131072):
        raise ValueError("use at least 10 seconds, 1-32 batches/s, 2-64 events per batch "
                         "and at most 131072 timed events")


def percentiles(values):
    ordered = sorted(values)
    return {f"p{p}": round(ordered[math.ceil(len(ordered) * p / 100) - 1], 2) for p in (50, 95, 99, 100)}


def ms(seconds):
    return round(seconds * 1000, 3)


def write_report(path, report):
    with open(path, "x", opener=lambda name, flags: os.open(name, flags, 0o600)) as output:
        json.dump(report, output, indent=2)
        output.write("\n")


def binary_digest(binary):
    digest = hashlib.sha256()
    with binary.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check_recovery(recovery, height, loaded, replayed, elapsed, checkpoint_bytes=None):
    for key in ("databaseInitMs", "replayMs", "replayedEvents", "replayedBlocks", "recoveredHeight", "startupMs"):
        assert type(recovery[key]) is int and recovery[key] >= 0
    assert recovery["archiveRestoreMs"] is None
    assert recovery["recoveredHeight"] == height
    assert recovery["replayedBlocks"] == height - loaded and recovery["replayedEvents"] == replayed
    work = recovery["databaseInitMs"] + recovery["replayMs"]
    cache = recovery["checkpoint"]
    if loaded:
        assert isinstance(cache, dict), "loaded checkpoint has no stage timings"
        assert type(cache["bytes"]) is int and 64 < cache["bytes"] <= 256 * 1024 * 1024
        if checkpoint_bytes is not None:
            assert cache["bytes"] == checkpoint_bytes
        for key in ("readMs", "verifyMs", "rebuildMs"):
            assert type(cache[key]) is int and cache[key] >= 0
            work += cache[key]
    else:
        assert cache is None
    assert work <= recovery["startupMs"] <= elapsed, "inconsistent recovery timings"


def process_sample(pid, directory):
    # Measure the validator process separately from PostgreSQL and submitters.
    proc = Path("/proc") / str(pid)
    memory = {}
    for line in (proc / "status").read_text().splitlines():
        if line.startswith(("VmRSS:", "VmHWM:")):
            field, value, unit = line.split()
            assert unit == "kB"
            memory[field] = int(value) * 1024
    ticks = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    cpu = (int(ticks[11]) + int(ticks[12])) / os.sysconf("SC_CLK_TCK")
    # redb uses an unlinked scratch file. Count allocated storage once per inode.
    scratch = {}
    for fd in (proc / "fd").iterdir():
        try:
            info = fd.stat()
        except FileNotFoundError:
            continue
        if stat.S_ISREG(info.st_mode) and info.st_nlink == 0:
            scratch[info.st_dev, info.st_ino] = 512 * info.st_blocks
    storage = 0
    for path in directory.rglob("*"):
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue  # checkpoint or journal rotation
        if stat.S_ISREG(info.st_mode):
            storage += info.st_blocks * 512
    return dict(rssBytes=memory["VmRSS:"], peakRssBytes=memory["VmHWM:"], cpuSeconds=cpu,
                unlinkedBytes=sum(scratch.values()), stateDirectoryBytes=storage)


def summarize_samples(samples):
    per_voter = []
    for i in VOTERS:
        rows = [s["voters"][i] for s in samples]
        first, last = rows[0], rows[-1]
        assert last["height"] > first["height"] and last["pending"] == last["sqlPending"] == 0
        per_voter.append(dict(
            voter=i, peakRssBytes=max(r["peakRssBytes"] for r in rows),
            peakUnlinkedBytes=max(r["unlinkedBytes"] for r in rows),
            peakPending=max(max(r["pending"], r["sqlPending"]) for r in rows),
            peakLagBlocks=max(r["lagBlocks"] for r in rows),
            cpuSeconds=round(last["cpuSeconds"] - first["cpuSeconds"], 3),
            rssDeltaBytes=last["rssBytes"] - first["rssBytes"],
            stateDirectoryDeltaBytes=last["stateDirectoryBytes"] - first["stateDirectoryBytes"],
            databaseDeltaBytes=last["databaseBytes"] - first["databaseBytes"]))
    return dict(voters=per_voter, samples=len(samples),
                observationSeconds=round((samples[-1]["elapsedMs"] - samples[0]["elapsedMs"]) / 1000, 3),
                clusterWalBytes=samples[-1]["walPosition"] - samples[0]["walPosition"])


def check_decisions(proofs):
    """Replay the mixed fixture from the verified (height, index) order."""
    versions, commands, seen = set(), set(), set()
    heads, counts = Counter(), Counter()
    outcomes, accepted = [], []
    previous = None
    for height, index, event, decision in sorted(proofs, key=lambda row: row[:2]):
        assert height > 0 and index == (previous[1] + 1 if previous and previous[0] == height else 0)
        previous = height, index
        event_id, tenant, store, entity, command = event
        assert event_id not in seen, "duplicate receipt"
        seen.add(event_id)
        stream = tenant, store
        if (stream, command) in commands:
            expected = "duplicate_command"
            counts["duplicateCommand"] += 1
        elif (stream, entity) in versions:
            expected = {"version_conflict": {"actual": 1}}
            counts["versionConflict"] += 1
        else:
            heads[stream] += 1
            expected = {"accepted": {"sequence": heads[stream]}}
            versions.add((stream, entity))
            commands.add((stream, command))
            accepted.append((tenant, store, heads[stream], event_id))
            counts["accepted"] += 1
        assert decision == expected, (height, index, decision, expected)
        outcomes.append((height, index, event_id, tenant, store, decision))
    return outcomes, sorted(accepted), dict(counts)


def verify_agreement(proofs, replicas):
    expected, accepted, totals = check_decisions(proofs)
    digests = dict(orderedDecisionsSha256=ordered_digest(expected), acceptedEventsSha256=ordered_digest(accepted))
    assert len(replicas) == len(VOTERS)
    for i, replica in enumerate(replicas):
        assert replica == digests, f"voter {i} differs from the verified decisions or accepted events"
    return dict(verifiedReceipts=len(expected), counts=totals, identicalReplicas=len(replicas), **digests)


def verify_replicas(query, proofs):
    return verify_agreement(proofs, [ledger_digests(lambda sql: query(i, sql)) for i in VOTERS])


def admission_breakdown(client, *, require_server):
    """Check fresh submissions. Nested probe times are inside the admission clock."""
    def duration(value):
        assert type(value) in (int, float) and math.isfinite(value) and value >= 0, "invalid admission duration"
        return value

    directory = duration(client["directoryMs"])
    assert directory <= duration(client["preparationMs"]) + .001
    stages = client["admissionStages"]
    assert type(stages["rounds"]) is int and stages["rounds"] >= 1
    keys = ("clientSetupMs", "refreshAndEncodeMs", "requestsMs", "verificationMs", "backoffMs", "publicationMs")
    row = {k: duration(stages[k]) for k in keys}
    assert abs(sum(row.values()) - duration(client["admissionMs"])) < .001
    probe = stages["winningRequest"]
    elapsed = duration(probe["elapsedMs"])
    assert elapsed <= row["requestsMs"] + row["verificationMs"] + .001
    # Each process starts with an empty pool and a fixed epoch. The first
    # request must open a connection. A retry may reuse an existing one.
    connect = probe["connectMs"]
    if stages["rounds"] == 1:
        assert connect is not None, "missing cold connection timing"
    if connect is not None:
        assert duration(connect) <= elapsed + .001
    row.update(directoryMs=directory, winningRequestMs=elapsed, connectMs=connect)
    server = probe["server"]
    if require_server:
        assert server is not None, "winning validator omitted admission timings"
    if server is not None:
        server_values = {k: duration(server[k]) for k in ("validationMs", "writerMs", "quorumMs")}
        assert sum(server_values.values()) <= elapsed + .001, "server stages exceed winning probe"
        row.update(server_values)
    return row


CLIENT_PHASES = ("preparationMs", "admissionMs", "receiptsMs")
RECEIPT_STAGES = ("lookupMs", "verificationMs", "publicationMs", "backoffMs")
RECEIPT_COUNTERS = ("groupedLookups", "individualLookups", "emptyGroups", "awaitingCertificateResponses",
                    "publishedFiles", "publicationBatches")


def check_client_stages(client, size):
    """Reconcile the full client clock and publication counts, including finalized retries."""
    receipts = client["receiptStages"]
    for data, keys, total in ((client, CLIENT_PHASES, client["totalMs"]),
                              (receipts, RECEIPT_STAGES, client["receiptsMs"])):
        values = [data[k] for k in keys]
        for value in (*values, total):
            assert type(value) in (int, float) and math.isfinite(value) and value >= 0, "invalid client timing"
        assert abs(sum(values) - total) < .001, "client stage timing mismatch"
    for key in RECEIPT_COUNTERS:
        assert type(receipts[key]) is int and receipts[key] >= 0
    assert receipts["publishedFiles"] == size
    assert 1 <= receipts["publicationBatches"] <= size
    assert receipts["emptyGroups"] <= receipts["groupedLookups"]
    assert (receipts["publicationBatches"] + receipts["emptyGroups"]
            <= receipts["individualLookups"] + receipts["groupedLookups"])


def summarize_client(timings, size):
    breakdown = []
    totals = Counter()
    for row in timings:
        client = row["clientStages"]
        receipts = client["receiptStages"]
        check_client_stages(client, size)
        assert client["totalMs"] <= row["clientMs"] + .001
        totals.update({k: receipts[k] for k in RECEIPT_COUNTERS})
        breakdown.append({**{k: client[k] for k in CLIENT_PHASES}, **{k: receipts[k] for k in RECEIPT_STAGES}})
    summary = {**totals, **{k: percentiles(d[k] for d in breakdown) for k in (*CLIENT_PHASES, *RECEIPT_STAGES)}}
    if any("admissionStages" in r["clientStages"] for r in timings):
        admissions = [admission_breakdown(r["clientStages"], require_server=True) for r in timings]
        summary["admissionStages"] = {
            k: percentiles(a[k] for a in admissions if a[k] is not None)
            for k in admissions[0] if any(a[k] is not None for a in admissions)
        }
        summary["admissionStages"]["connectionsObserved"] = sum(a["connectMs"] is not None for a in admissions)
        summary["admissionStages"]["rounds"] = sum(r["clientStages"]["admissionStages"]["rounds"] for r in timings)
    return summary


def summarize_rejoin(trace, total, catch_up_ms):
    """First observations after restart. A voter can catch up without seeing every peer vote."""
    samples = trace["observations"]
    assert samples and samples[0]["statusMs"] == trace["firstStatusMs"]
    assert samples[0]["height"] == trace["firstHeight"]
    previous = 0
    height, events = trace["stoppedHeight"], total - CAPACITY - 2
    first = {}
    for row in samples:
        for key in ("statusMs", "readyMs", "peersMs"):
            assert type(row[key]) in (int, float) and math.isfinite(row[key])
        assert previous <= row["statusMs"] <= row["readyMs"] <= row["peersMs"] <= catch_up_ms
        assert all(type(row[k]) is int for k in ("height", "events", "voting", "connected"))
        assert type(row["ready"]) is bool and 0 <= row["voting"] <= row["connected"] <= 3
        assert height <= row["height"] and events <= row["events"] <= total
        height, events, previous = row["height"], row["events"], row["peersMs"]
        if row["connected"]:
            first.setdefault("firstPeerMs", row["peersMs"])
        if row["voting"]:
            first.setdefault("firstVotingPeerMs", row["peersMs"])
        if height > trace["stoppedHeight"]:
            first.setdefault("firstNewBlockMs", row["statusMs"])
        if events == total:
            first.setdefault("allDecisionsMs", row["statusMs"])
        if row["ready"]:
            first.setdefault("firstReadyMs", row["readyMs"])
    assert samples[-1]["ready"] and events == total and height > trace["stoppedHeight"]
    return first


def summarize_load(config, timings, elapsed):
    """Charge the full schedule and any late client completions to throughput."""
    seconds, rate, size = config
    assert len(timings) == seconds * rate
    period = seconds * 1000
    events = len(timings) * size
    last = max(row["finishedMs"] for row in timings) / 1000
    summary = dict(events=events, batches=len(timings), targetEventsPerSecond=rate * size,
                   startedWithinWindow=sum(r["finishedMs"] - r["clientMs"] < period for r in timings) * size,
                   verifiedWithinWindow=sum(r["finishedMs"] <= period for r in timings) * size,
                   verifiedPerSecond=round(events / max(seconds, last), 2),
                   drainAfterWindowMs=ms(max(0, elapsed - seconds)))
    for name in ("startDelayMs", "clientMs", "scheduledToVerifiedMs"):
        summary[name] = percentiles(row[name] for row in timings)
    if any("clientStages" in row for row in timings):
        summary["clientStages"] = summarize_client(timings, size)
    return summary


def dispatch(config, submit, origin, timings, before_batch, *, time_client=False):
    """Keep the schedule independent of client latency and bound in-flight work."""
    seconds, rate, size = config

    def job(n, scheduled):
        begin = time.monotonic()
        stages = {}
        proofs = submit(n, timings=stages) if time_client else submit(n)
        end = time.monotonic()
        return proofs, dict(batch=n, startedMs=ms(begin - origin),
                            highestReceiptHeight=max(row[0] for row in proofs),
                            startDelayMs=ms(begin - scheduled), clientMs=ms(end - begin),
                            scheduledToVerifiedMs=ms(end - scheduled), finishedMs=ms(end - origin),
                            **({"clientStages": stages} if time_client else {}))

    def harvest(pending):
        done, remaining = finished(pending, return_when=FIRST_COMPLETED)
        for future in done:
            batch, row = future.result()
            timings.append(row)
            verified.extend(batch)
        return remaining

    verified, pending = [], set()
    with ThreadPoolExecutor(max_workers=CLIENTS) as clients:
        for n in range(seconds * rate):
            scheduled = origin + n / rate
            time.sleep(max(0, scheduled - time.monotonic()))
            before_batch(n)
            if len(pending) >= CLIENTS:
                pending = harvest(pending)
            if time.monotonic() - scheduled > 30:
                raise TimeoutError("load generator fell more than 30 seconds behind schedule")
            pending.add(clients.submit(job, n, scheduled))
        while pending:
            pending = harvest(pending)
        time.sleep(max(0, origin + seconds - time.monotonic()))
    timings.sort(key=lambda r: r["batch"])
    assert len(verified) == len(timings) * size, "missing or extra receipts"
    return verified


def paced(config, submit, samples, sample, stall, drained, timings):
    seconds, rate, _ = config
    stop_sampling = Event()

    def monitor():
        while not stop_sampling.wait(1):
            samples.append(sample())

    samples.append(sample())
    with ThreadPoolExecutor(max_workers=2) as background:
        origin = time.monotonic()
        monitor_job = background.submit(monitor)
        pause = None

        def before_batch(n):
            nonlocal pause
            if monitor_job.done():
                monitor_job.result()
            if n == seconds * rate // 3:
                pause = background.submit(stall)

        try:
            verified = dispatch(config, submit, origin, timings, before_batch, time_client=True)
            pause.result()
            drained()
            elapsed = time.monotonic() - origin
        finally:
            stop_sampling.set()
            monitor_job.result()
    samples.append(sample())
    assert any(s["voters"][0]["blockedWriter"] for s in samples), "no blocked projection observed"
    assert any(s["voters"][0]["lagBlocks"] > 0 for s in samples), "no projection lag observed"
    return verified, summarize_load(config, timings, elapsed)


class MixedClient:
    """Prepare signed mixed workloads and verify per-request quorum and finality proofs."""

    def __init__(self, binary, committee, work, addresses, tls):
        self.binary, self.committee, self.work = binary, committee, work
        self.addresses = addresses
        keys = work / "access" / "submit"
        self.env = dict(os.environ, VES_VALIDATOR_API_KEYS=str(keys), VES_VALIDATOR_API_TLS_DIR=str(tls.client))
        self.tokens = [(keys / f"{a}.header").read_text().strip().split(": ", 1)[1] for a in addresses]
        binding = (keys / "network").read_text().strip()
        assert binding.startswith("https:")
        self.network = binding[6:]

    def prepare(self, batches, size):
        with (self.work / "soak.jsonl").open() as stream:
            for n in range(batches + 3):
                events = json.loads(next(stream))
                assert len(events) == (size if n < batches else (256, 256, 2)[n - batches])
                req = dict(network=self.network, epoch=0, challenge=str(uuid.uuid4()), events=events)
                (self.work / f"request-{n}.json").write_text(json.dumps(req, separators=(",", ":")))
            assert not stream.read()

    def submit(self, n, *, receipts_only=False, replay=False, timings=None, comparison=None):
        request = self.work / f"request-{n}.json"
        proofs = self.work / f"{'retry' if replay else 'proofs'}-{n}"
        binary = self.binary
        if comparison is not None:
            assert receipts_only and not replay
            binary, proofs = comparison
        offset = n % len(self.addresses)
        routes = self.addresses[offset:] + self.addresses[:offset]
        cmd = "wait-receipts" if receipts_only else "submit"
        return self.run_client(binary, cmd, request, proofs, routes, timings)

    def run_client(self, binary, cmd, request, proofs, routes, timings):
        flags = ["--timings"] if timings is not None else []
        result = subprocess.run([binary, cmd, self.committee, request, proofs, "60", *flags, *routes],
                                env=self.env, timeout=75, check=True, capture_output=True)
        report = json.loads(result.stdout.splitlines()[-1])
        if timings is not None:
            timings.update(report["timings"])
            report = report["report"]
        receipts_only = cmd == "wait-receipts"
        assert report["status"] == "finalized" and report["replicationVerified"] == (not receipts_only)
        assert report["replicationEpoch"] == (None if receipts_only else 0)
        events = json.loads(request.read_bytes())["events"]
        assert [r["eventId"] for r in report["events"]] == [e["event_id"] for e in events]
        rows = []
        for e, r in zip(events, report["events"]):
            assert e["base_version"] == 0 and e["command_id"] and e["entity_type"] == "order"
            item = e["event_id"], e["tenant_id"], e["store_id"], e["entity_id"], e["command_id"]
            rows.append((r["height"], r["index"], item, r["decision"]))
        return rows


class Trial(MixedClient):
    """Only used by test_commonware on its own temporary processes and databases."""

    def __init__(self, binary, committee, work, addresses, tls, processes, query, call, wait, stop, start):
        super().__init__(binary, committee, work, addresses, tls)
        self.tls = tls
        self.processes = processes
        self.query, self.call, self.wait, self.stop, self.start = query, call, wait, stop, start

    def rpc(self, i, name, body=None):
        return self.call(i, name, body, authorization=self.tokens[i], timeout=30 if body else 5)

    def ready(self):
        return all(self.rpc(i, "ready")[0] == 200 for i in self.processes)

    def diagnostics(self):
        # The generic launcher does not attach private API credentials when it
        # formats a timeout. Keep the last authenticated observation instead.
        observations = {}
        for i in self.processes:
            try:
                code, state = self.rpc(i, "ready")
                if code == 503:
                    state = json.loads(state)
                observations[i] = state if code in (200, 503) else {"httpStatus": code}
            except (OSError, ValueError):
                observations[i] = {"status": "unavailable"}
        return observations

    def drained(self, total, *, on_status=None):
        def complete():
            for i in self.processes:
                code, status = self.rpc(i, "status")
                if code != 200:
                    return False
                index = status["executionIndex"]
                count = index["indexedEvents"] + index["bufferedEvents"]
                assert count <= total, "unexpected extra decision"
                drained = not status["pending"] and count == total
                observe = on_status and i == 3
                if not drained and not observe:
                    return False
                status_at = time.monotonic()
                ready = self.rpc(i, "ready")[0] == 200
                if observe:
                    on_status(status, count, status_at, ready)
                if not ready or not drained:
                    return False
            return all(self.query(i, "SELECT COUNT(*) FROM ves_consensus_pending") == "0" for i in self.processes)

        self.wait(complete, timeout=180)

    def sample(self):
        def read(i):
            row = process_sample(self.processes[i].pid, self.work / str(i))
            code, ready = self.rpc(i, "ready")
            if code == 503:
                ready = json.loads(ready)
            else:
                assert code == 200, (i, code)
            row.update({k: ready[k] for k in ("height", "pending", "lagBlocks", "status")})
            storage = self.query(i, """SELECT pg_database_size(current_database()),
                pg_wal_lsn_diff(pg_current_wal_insert_lsn(), '0/0')::bigint,
                (SELECT COUNT(*) FROM ves_consensus_pending),
                EXISTS(SELECT FROM pg_locks WHERE relation='ves_consensus_blocks'::regclass
                    AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
                    AND mode='RowExclusiveLock' AND NOT granted)""")
            db, wal, count, blocked = storage.split("|")
            row.update(databaseBytes=int(db), sqlPending=int(count), blockedWriter=blocked == "t")
            assert 0 <= row["pending"] <= CAPACITY and 0 <= int(count) <= CAPACITY
            return row, int(wal)

        with ThreadPoolExecutor(max_workers=4) as pool:
            data = list(pool.map(read, VOTERS))
        return dict(elapsedMs=ms(time.monotonic() - self.started), voters=[r for r, _ in data],
                    walPosition=data[0][1])

    def stall(self):
        # This connection belongs to the disposable voter 0 database. A server
        # timer releases the lock even when the load client stops responding.
        result = self.query(0, """BEGIN; SET LOCAL lock_timeout='5s';
            LOCK TABLE ves_consensus_blocks IN SHARE MODE; SELECT pg_sleep(4); ROLLBACK;""")
        assert result.endswith("ROLLBACK")

    def overload(self, batches, total):
        groups = [json.loads((self.work / f"request-{n}.json").read_bytes())["events"]
                  for n in range(batches, batches + 3)]
        a, b, retry = groups

        def send(events, expected):
            wire = json.dumps(dict(agentId=events[0]["source_agent_id"], events=events)).encode()
            code, body = self.rpc(0, "batches", wire)
            assert code == expected, (expected, code)
            if code == 429:
                assert body == "admission queue full"
            else:
                assert body["eventIds"] == [event["event_id"] for event in events]

        def check_inbox(expected):
            code, status = self.rpc(0, "status")
            assert code == 200 and status["pending"] == len(expected)
            ids = self.query(0, "SELECT event_id FROM ves_consensus_pending ORDER BY position").splitlines()
            assert ids == [e["event_id"] for e in expected], "queue changed on backpressure or restart"
            for i in (0, 1):
                assert int(self.query(i, "SELECT COUNT(*) FROM ves_consensus_outcomes")) == total

        self.stop(3)
        stopped_height = int(self.query(3, "SELECT MAX(height) FROM ves_consensus_blocks"))
        self.stop(2)
        send(a, 202)
        send(b[:-1], 202)
        send(retry, 429)  # one slot left, neither event may be inserted
        check_inbox(a + b[:-1])
        send(b[-1:], 202)
        send(retry, 429)
        send(a[:1], 202)  # pending duplicate takes no additional slot
        check_inbox(a + b)
        self.stop(0)
        self.start(0)
        self.wait(lambda: self.rpc(0, "status")[0] == 200, timeout=150)
        check_inbox(a + b)
        send(retry, 429)
        print("Full inbox survived restart, rejected whole batches and retained every pending ID", flush=True)
        restored = time.monotonic()
        self.start(2)
        self.drained(total + CAPACITY)
        drained = time.monotonic()
        # Retry the same two rejected events, then recover the other receipts
        # as an offline client that never received a replication acknowledgment.
        send(retry, 202)
        self.drained(total + CAPACITY + len(retry))
        trace = dict(stoppedHeight=stopped_height, observations=[])
        identities = [json.loads((self.work / f"host-{i}" / "peer.json").read_bytes())["record"]["identity"]
                      for i in VOTERS]
        header = self.work / "access/read" / f"{self.addresses[3]}.header"
        read = header.read_text().strip().split(": ", 1)[1]

        def observe(status, count, status_at, ready):
            sample = dict(statusMs=ms(status_at - restarted), height=status["height"], events=count,
                          readyMs=ms(time.monotonic() - restarted), ready=ready)
            if "firstStatusMs" not in trace:
                trace.update(firstStatusMs=sample["statusMs"],
                             loadedCheckpointHeight=status["loadedCheckpointHeight"],
                             firstHeight=status["height"])
                if "recovery" in status:
                    trace["recovery"] = status["recovery"]
            peers = peer_counts(identities, 3, get_voter(self.addresses[3], self.tls, read, "/metrics"))
            sample.update(peers, peersMs=ms(time.monotonic() - restarted))
            trace["observations"].append(sample)

        restarted = time.monotonic()
        self.start(3)
        self.drained(total + CAPACITY + len(retry), on_status=observe)
        agreed = time.monotonic()
        trace["milestones"] = summarize_rejoin(trace, total + CAPACITY + len(retry), ms(agreed - restarted))
        # The authenticated status endpoint opens after local replay. Limit
        # the SQL count to the original tip so it excludes network catch-up.
        loaded = trace["loadedCheckpointHeight"]
        assert 0 <= loaded <= stopped_height <= trace["firstHeight"]
        replayed = int(self.query(3, f"""SELECT count(*) FROM ves_consensus_outcomes
                                        WHERE height > {loaded} AND height <= {stopped_height}"""))
        trace.update(replayedBlocks=stopped_height - loaded, replayedEvents=replayed)
        assert 0 <= replayed <= total
        if "recovery" in trace:
            check_recovery(trace["recovery"], stopped_height, loaded, replayed, trace["firstStatusMs"])
        print(f"Fourth voter replayed {replayed} events across {trace['replayedBlocks']} blocks, "
              f"first status at {trace['firstStatusMs']} ms", flush=True)
        proofs = []
        for n in range(batches, batches + 3):
            proofs.extend(self.submit(n, receipts_only=True))
        assert len(proofs) == CAPACITY + 2 and all("accepted" in row[3] for row in proofs)
        return proofs, dict(queuedBeforeRestart=CAPACITY, http429Responses=3, retriedEvents=len(retry),
                            fourthVoterRestart=trace,
                            restoredQuorumToDrainMs=ms(drained - restored),
                            retryToDrainMs=ms(restarted - drained), fourthVoterCatchUpMs=ms(agreed - restarted))

    def compare_restarts(self, baseline, total):
        """Reuse one stopped voter in place. Never copy or roll back its voting journal."""
        for i in (0, 1, 2):
            self.stop(i)
        # Let the last durable deliveries finish before recording the tip.
        time.sleep(1)
        code, reference = self.rpc(3, "status")
        assert code == 200 and not reference["pending"]
        loaded = reference["checkpointHeight"]
        # Keep any natural replay tail. A small trial may have no checkpoint,
        # or the automatic worker may still be due to replace it at startup.
        forced = not loaded or reference["height"] - loaded >= 128
        if forced:
            header = self.work / "access/admin" / f"{self.addresses[3]}.header"
            admin = header.read_text().strip().split(": ", 1)[1]
            code, result = self.call(3, "checkpoint", b"", authorization=admin, timeout=60)
            assert code == 200
            loaded = result["height"]
        self.stop(3)
        assert not self.processes

        def snapshot():
            return database_snapshot(lambda sql: self.query(3, sql))

        before = snapshot()
        assert 0 < loaded <= before["height"] == reference["height"]
        assert before["decisions"] == total and not before["pending"]
        replayed = int(self.query(3, f"SELECT count(*) FROM ves_consensus_outcomes WHERE height > {loaded}"))
        checkpoint = self.work / "3" / "ledger.checkpoint"
        binaries = dict(baseline=baseline, current=self.binary)
        comparison = dict(baselineSha256=binary_digest(baseline), database=before, forcedCheckpoint=forced,
                          checkpointSha256=binary_digest(checkpoint), checkpointBytes=checkpoint.stat().st_size,
                          loadedCheckpointHeight=loaded, replayedEvents=replayed, trials=[])
        for build in RESTART_ORDER:
            started = time.monotonic()
            self.start(3, binary=binaries[build])
            while time.monotonic() - started < 150:
                assert self.processes[3].poll() is None, f"{build} voter exited during restart"
                code, status = self.rpc(3, "status")
                if code == 200:
                    break
                time.sleep(.02)
            else:
                raise TimeoutError(f"{build} did not return status")
            elapsed = ms(time.monotonic() - started)
            assert self.rpc(3, "ready")[0] == 503, "isolated voter claims readiness"
            self.stop(3)
            assert status["loadedCheckpointHeight"] == loaded
            for key in ("network", "simplex", "peerTransport", "height", "pending"):
                assert status[key] == reference[key], f"changed {key} during isolated restart"
            index = status["executionIndex"]
            assert index["indexedEvents"] + index["bufferedEvents"] == total
            assert binary_digest(checkpoint) == comparison["checkpointSha256"]
            assert snapshot() == before, "isolated restart changed the SQL ledger"
            trial = dict(build=build, firstStatusMs=elapsed)
            if build == "current":
                trial["recovery"] = status["recovery"]
                check_recovery(trial["recovery"], before["height"], loaded, replayed, elapsed,
                               comparison["checkpointBytes"])
            comparison["trials"].append(trial)
            print(f"Isolated {build} restarted at height {status['height']} in {elapsed} ms", flush=True)
        assert binary_digest(baseline) == comparison["baselineSha256"]
        for i in VOTERS:
            self.start(i)
        self.drained(total)
        return comparison

    def compare_receipts(self, baseline, expected):
        """Time retrieval of the same already-finalized decisions into fresh directories."""
        binaries = dict(baseline=baseline, current=self.binary)
        result = dict(baselineSha256=binary_digest(baseline), events=len(expected), trials=[])
        for n, build in enumerate(RECEIPT_ORDER):
            path = self.work / f"receipt-trial-{n}"
            start = time.monotonic()
            rows = self.submit(0, receipts_only=True, comparison=(binaries[build], path))
            elapsed = ms(time.monotonic() - start)
            assert rows == expected, "receipt comparison changed a verified decision"
            assert not (path / "replication.json").exists()
            hashes = [binary_digest(path / f"{row[2][0]}.json") for row in rows]
            digest = ordered_digest(hashes)
            assert result.setdefault("proofsSha256", digest) == digest, "different receipt data across builds"
            result["trials"].append(dict(build=build, clientMs=elapsed))
        assert binary_digest(baseline) == result["baselineSha256"]
        return result

    def compare_admission(self, baseline, expected, total):
        """Alternate one voter in place, keeping its signing journal and three peers."""
        binaries = dict(baseline=baseline, current=self.binary)
        result = dict(baselineSha256=binary_digest(baseline), voter=0, events=len(expected), starts=[])
        original = json.loads((self.work / "request-0.json").read_bytes())
        for n, build in enumerate(RESTART_ORDER):
            self.stop(0)
            self.start(0, binary=binaries[build])
            self.drained(total)
            samples = []
            for i in range(ADMISSIONS_PER_START):
                # A new signed acknowledgment is required for every retry.
                # Only the challenge changes. The original events stay finalized.
                request = self.work / f"admit-{n}-{i}.json"
                request.write_text(json.dumps(dict(original, challenge=str(uuid.uuid4())), separators=(",", ":")))
                proofs = self.work / f"admit-{n}-{i}"
                client = {}
                actual = self.run_client(self.binary, "submit", request, proofs, [self.addresses[0]], client)
                assert actual == expected, "duplicate admission changed a finalized outcome"
                check_client_stages(client, len(expected))
                admission_breakdown(client, require_server=build == "current")
                samples.append(client)
            result["starts"].append(dict(build=build, samples=samples))
            print(f"Verified {len(samples)} admission retries on {build} voter 0", flush=True)
        self.stop(0)
        self.start(0)
        self.drained(total)
        assert binary_digest(baseline) == result["baselineSha256"]
        return result

    def run(self, config, profile, output, *, peer_profile=None, compare_restart=None, compare_receipts=None,
            compare_admission=None):
        if not __debug__:
            raise RuntimeError("soak verification requires Python assertions")
        validate_load(config)
        seconds, rate, size = config
        batches = seconds * rate
        report = dict(benchmark="verified-soak", topology="loopback", transport="mtls",
                      binarySha256=binary_digest(self.binary), startedUtc=datetime.now(timezone.utc).isoformat(),
                      seconds=seconds, batchesPerSecond=rate, batchSize=size, maxClients=CLIENTS,
                      projectionPauseSeconds=4, pausedVoter=0, samples=[], timings=[], status="failed")
        phase = "setup"
        try:
            self.prepare(batches, size)
            self.wait(self.ready, timeout=90)
            for i in VOTERS:
                code, status = self.rpc(i, "status")
                assert code == 200 and status["capacity"] == CAPACITY and status["network"] == self.network
                assert status["simplex"]["profile"] == profile
                assert report.setdefault("simplexSettings", status["simplex"]) == status["simplex"]
                record_peer_settings(report, status, peer_profile, loopback=True)
            self.started = time.monotonic()
            phase = "load"
            print(f"Starting {seconds}s of paced traffic at {rate * size} events/s", flush=True)
            proofs, report["load"] = paced(config, self.submit, report["samples"], self.sample, self.stall,
                                           lambda: self.drained(batches * size), report["timings"])
            stores = Counter(row[2][2] for row in proofs)
            assert sorted(stores.values()) == [batches // 5 * size, (batches - batches // 5) * size]
            report["load"]["eventsPerStore"] = sorted(stores.values(), reverse=True)
            report["resources"] = summarize_samples(report["samples"])
            print(f"Verified {len(proofs)} timed decisions after a projection stall, all voters drained", flush=True)
            phase = "overload"
            extra, report["overload"] = self.overload(batches, len(proofs))
            if compare_restart:
                phase = "restart-comparison"
                report["restartComparison"] = self.compare_restarts(compare_restart, len(proofs) + len(extra))
            phase = "agreement"
            first = self.submit(0, replay=True)
            original = {row[2][0]: row for row in proofs}
            assert first == [original[row[2][0]] for row in first], "old retry changed a final decision"
            if compare_receipts:
                phase = "receipt-comparison"
                report["receiptComparison"] = self.compare_receipts(compare_receipts, first)
                phase = "agreement"
            if compare_admission:
                phase = "admission-comparison"
                report["admissionComparison"] = self.compare_admission(compare_admission, first, len(proofs) + len(extra))
                phase = "agreement"
            self.drained(len(proofs) + len(extra))
            report["agreement"] = verify_replicas(self.query, proofs + extra)
            totals = report["agreement"]["counts"]
            assert totals["versionConflict"] == (batches + 9) // 10
            assert totals["duplicateCommand"] == (batches + 4) // 10
            assert binary_digest(self.binary) == report["binarySha256"], "validator binary changed during trial"
            report["status"] = "passed"
        except BaseException as error:
            report["failureType"] = type(error).__name__
            report["failurePhase"] = phase
            report["lastReadiness"] = self.diagnostics()
            print(f"Soak failed during {phase}, last readiness {report['lastReadiness']}", flush=True)
            raise
        finally:
            if output:
                write_report(output, report)
        return {k: v for k, v in report.items() if k not in ("samples", "timings")}

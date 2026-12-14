"""Time verified submissions on a disposable mTLS network."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
from http.client import HTTPException, HTTPSConnection
import json
import math
import os
import re
import ssl
import subprocess
import time

DIRECTED_PROFILES = ("directed", "directed-responsive")
PEER_PROFILES = ("standard", "responsive", *DIRECTED_PROFILES)


def validate_load(config):
    batches, size, concurrency = config
    if not (1 <= concurrency <= min(16, batches) and 1 <= size <= 256
            and (batches + 1) * size <= 8192 and size * concurrency <= 512):
        raise ValueError("use 1-16 concurrent batches of 1-256 events, at most 512 events in flight "
                         "and at most 8192 events per phase including a warm-up batch")


def order_digest(rows, expected):
    """Check contiguous sequences and the submitted IDs before comparing replicas."""
    if len(rows) < len(expected):
        return None  # still catching up
    ids = []
    for position, row in enumerate(rows, 1):
        sequence, event = row.split("|")
        if int(sequence) != position:
            raise ValueError("noncontiguous replica sequence")
        ids.append(event)
    if len(ids) != len(expected) or set(ids) != expected:
        raise ValueError("replica differs from the submitted event set")
    return hashlib.sha256("\n".join(ids).encode()).hexdigest()


def voter_sample(metrics):
    """Counters from one fixed-committee voter."""
    counters = Counter()
    prefix = "simplex_voter_state_"
    for line in metrics.splitlines():
        if not line.startswith(prefix):
            continue
        key, value = line[len(prefix):].split()
        if key == "current_view":
            counters["view"] = int(value)
        elif key.startswith(("timeouts_total{", "nullifications_total{")):
            labels = dict(re.findall(r'(\w+)="([^"]+)"', key))
            kind = labels["reason"] if key.startswith("timeouts_total{") else "nullification"
            counters[kind, labels["leader"]] = int(value)
    assert "view" in counters, "missing Simplex voter metrics"
    return counters


def voter_delta(start, end, offline):
    assert all(end[k] >= n for k, n in start.items()), "Simplex counter reset during benchmark"
    timeouts = Counter()
    inactive = Counter()
    nullifications = 0
    for key, count in (end - start).items():
        if key == "view":
            continue
        reason, leader = key
        if reason == "nullification":
            nullifications += count
        else:
            timeouts[reason] += count
            if leader == offline:
                inactive[reason] += count
    return dict(viewDelta=end["view"] - start["view"], nullifications=nullifications,
                timeoutsByReason=dict(timeouts), offlineLeaderTimeoutsByReason=dict(inactive))


def traffic_delta(start, end, active):
    changes = []
    for i in active:
        packets = end[i]["packets"] - start[i]["packets"]
        drops = end[i]["drops"] - start[i]["drops"]
        assert packets > 0 and drops >= 0, f"invalid netem counters for voter {i}: {packets}, {drops}"
        changes.append(dict(voter=i, packets=packets, drops=drops))
    return changes


def report_network(phase):
    """Show timeouts against live leaders even if voter 1 missed them."""
    for traffic in phase["peerTraffic"]:
        i = traffic["voter"]
        observations = phase["simplexByVoter"][i]
        live = (Counter(observations["timeoutsByReason"])
                - Counter(observations["offlineLeaderTimeoutsByReason"]))
        print(f"Voter {i} received {traffic['packets']} peer packets, "
              f"{traffic['drops']} drops, timeouts against online leaders {dict(live)}", flush=True)


def peer_counts(identities, voter, text):
    """Count committee peers only, excluding this voter and disconnected vote records."""
    peers = set(identities) - {identities[voter]}
    links = re.findall(r'^network_tracker_directory_connected\{peer="([^"]+)"\} (\d+)', text, re.M)
    votes = re.findall(r'^simplex_batcher_latest_vote\{peer="([^"]+)"\} (\d+)', text, re.M)
    connected = peers & {key for key, since in links if int(since) > 0}
    active = {key for key, vote in votes if int(vote) > 0}
    return dict(connected=len(connected), voting=len(connected & active))


def voting_peer_counts(identities, metrics):
    # Block progress only requires a quorum. Confirm every peer has voted.
    return [peer_counts(identities, i, text)["voting"] for i, text in enumerate(metrics)]


def check_peer_settings(settings, profile, loopback):
    if settings is None and profile is None:  # Historical default-only binaries
        return
    selected = profile or "standard"
    if selected in ("responsive", "directed-responsive"):
        interval, cooldown = 250, 1000
    elif selected in ("standard", "directed"):
        interval, cooldown = (500, 1000) if loopback else (1000, 5000)
    else:
        raise ValueError("invalid peer profile")
    expected = dict(profile=selected, dialFrequencyMs=interval, reservationCooldownMs=cooldown)
    assert settings == expected, f"expected peer settings {expected}, received {settings}"


def record_peer_settings(report, status, profile, loopback):
    """Pin actual dial settings across voters and restarts. Permit older default-only binaries."""
    settings = status.get("peerTransport")
    check_peer_settings(settings, profile, loopback)
    assert report.setdefault("peerTransport", settings) == settings, "peer settings changed"


def verify_dial_direction(row, voter, order, *, restarted):
    """Check the six dial directions by committee rank, independent of IP order."""
    assert sorted(order) == list(range(4)) and all(type(i) is int for i in order), "invalid identity order"
    rank = order.index(voter)
    targets = {order[(rank + 1) % 4]}
    if rank < 2:
        targets.add(order[rank + 2])
    counts = row["dialsByTarget"]
    assert len(counts) == 4 and all(type(n) is int and n >= 0 for n in counts)
    assert sum(counts) == row["dialAttempts"], "inconsistent dial count"
    actual = {i for i, n in enumerate(counts) if n}
    # Only the returning process can finish the test before trying every target.
    assert actual <= targets and (restarted or actual == targets), "unexpected dial direction"


def peer_counters(metrics, *, identities=None):
    """Count dial work and listener throttling without retaining any peer identities."""
    # A node that accepted only incoming connections has no dial series.
    attempts = {}
    for line in metrics.splitlines():
        if line.startswith("network_dialer_attempts_total"):
            match = re.fullmatch(r'network_dialer_attempts_total\{peer="([^"]+)"\} (\d+)', line)
            assert match and match[1] not in attempts, "malformed or duplicate dial counter"
            attempts[match[1]] = int(match[2])
    result = dict(dialAttempts=sum(attempts.values()))
    if identities is not None:
        assert set(attempts) <= set(identities), "dial outside the fixed committee"
        result["dialsByTarget"] = [attempts.get(peer, 0) for peer in identities]
    for kind in ("ip", "subnet", "concurrent"):
        values = re.findall(rf"^network_listener_handshake_{kind}_rate_limited_total (\d+)$", metrics, re.M)
        assert len(values) == 1, f"missing or duplicate {kind} handshake counter"
        result[kind + "Limited"] = int(values[0])
    return result


def get_voter(address, tls, header, path, *, include_unready=False):
    conn = HTTPSConnection(address, context=tls.context, timeout=5)
    try:
        conn.request("GET", path, headers={"Authorization": header})
        response = conn.getresponse()
        body = response.read().decode()
        if path == "/v1/ready" and response.status == 503:
            if include_unready:
                progress = json.loads(body)
                assert progress["status"] in ("starting", "catching_up", "stalled")
                return progress
            return None
        assert response.status == 200, (address, path, response.status)
        return body if path == "/metrics" else json.loads(body)
    except ssl.SSLCertVerificationError:
        raise
    except (HTTPException, OSError):
        if path == "/v1/ready":
            return None
        raise
    finally:
        conn.close()


def measure(binary, committee, work, addresses, config, tls, read_order, wait, stop, start,
            pipeline, simplex_profile, *, hosts=None, ssh_pool=None, outage=0, peer_profile=None):
    if not __debug__:
        raise RuntimeError("benchmark verification requires Python assertions")
    validate_load(config)
    batches, size, concurrency = config
    keys = work / "access"
    env = dict(os.environ, VES_VALIDATOR_API_KEYS=str(keys / "submit"),
               VES_VALIDATOR_API_TLS_DIR=str(tls.client))
    headers = [(keys / "read" / f"{addr}.header").read_text().strip().split(": ", 1)[1]
               for addr in addresses]
    network_id = (keys / "read" / "network").read_text().strip()
    all_voters = range(len(addresses))
    # Avoid serializing inter-region round trips across the committee.
    collect = ssh_pool.map if ssh_pool is not None else map

    def execute(args):
        run = subprocess.run(args, env=env, timeout=30, capture_output=True, check=True)
        return json.loads(run.stdout.splitlines()[-1])

    def get(i, path):
        return get_voter(addresses[i], tls, headers[i], path)

    def ready():
        # Drain every response before retrying so that polling never overlaps.
        responses = list(collect(lambda i: get(i, "/v1/ready"), all_voters))
        return all(responses)

    wait(ready, timeout=80)
    # Keep one reference voter online in both phases.
    reference = 1 if outage != 1 else 0
    identities = [json.loads((work / f"host-{i}" / "peer.json").read_bytes())["record"]["identity"]
                  for i in range(len(addresses))]
    stopped = identities[outage]

    def status_sample(i):
        begin = time.perf_counter()
        status = get(i, "/v1/status")
        return status, round((time.perf_counter() - begin) * 1000, 2)

    transport = {}

    def verify_settings():
        settings = []
        durations = []
        for i, (status, duration) in enumerate(collect(status_sample, all_voters)):
            assert network_id == "https:" + status["network"], "unexpected validator network"
            assert status["simplex"]["profile"] == simplex_profile
            record_peer_settings(transport, status, peer_profile, addresses[i].startswith("127."))
            settings.append(status["simplex"])
            durations.append(duration)
        assert all(value == settings[0] for value in settings)
        return settings[0], durations

    timing, status_ms = verify_settings()

    shaped = hosts is not None and hosts.peer_network != "local"
    sample_all = ssh_pool is not None or shaped

    def sample(active):
        return dict(collect(lambda i: (i, voter_sample(get(i, "/metrics"))), active))

    def changes(start, end, offline):
        return {i: voter_delta(start[i], end[i], offline) for i in start}

    def voting_links():
        return voting_peer_counts(identities, collect(lambda i: get(i, "/metrics"), all_voters))

    at_readiness = voting_links()
    requests = []
    # The signed events, random challenges and output paths are prepared
    # before either timed run. Both phases get an additional warm-up batch.
    for index in range(2 * (batches + 1)):
        path = work / f"request-{index}.json"
        events = [work / f"event-{index * size + j}.json" for j in range(size)]
        subprocess.run([binary, "prepare-request", committee, "0", path, *events], check=True)
        requests.append((path, work / f"proofs-{index}"))

    def phase(first, voters, initial, offline):
        def submit(index):
            path, proofs = requests[index]
            offset = index % len(voters)
            routes = voters[offset:] + voters[:offset]
            begin = time.perf_counter()
            report = execute([binary, "submit", committee, path, proofs, "25", *routes])
            elapsed = time.perf_counter() - begin
            return elapsed, report

        def check(report):
            assert report["replicationVerified"] and report["replicationEpoch"] == 0
            assert len(report["events"]) == size
            assert all("accepted" in event["decision"] for event in report["events"])

        def percentiles(samples):
            ordered = sorted(samples)
            return {f"p{p}": round(ordered[math.ceil(p * len(ordered) / 100) - 1], 2)
                    for p in (50, 95, 99)}

        warmup, report = submit(first)
        first_verified = time.perf_counter()
        check(report)
        active = initial.keys()
        before = sample(active)
        if shaped:
            links = hosts.peer_stats()
        indices = range(first + 1, first + 1 + batches)
        warmup_changes = changes(initial, before, offline)
        extra = dict(warmupLatencyMs=round(warmup * 1000, 2), warmupSimplex=warmup_changes[reference])
        if offline:
            extra["stopToFirstVerifiedMs"] = round((first_verified - outage_start) * 1000, 2)
        if pipeline:
            manifest = work / f"phase-{first}.json"
            manifest.write_text(json.dumps([dict(request=str(requests[i][0]), proofDir=str(requests[i][1]))
                                            for i in indices]))
            begin = time.perf_counter()
            command = [binary, "submit-many", committee, manifest, "25", str(concurrency), *voters]
            run = subprocess.run(command, env=env, timeout=30 * math.ceil(batches / concurrency),
                                 capture_output=True)
            duration = time.perf_counter() - begin
            assert run.returncode == 0, (run.stderr, run.stdout[-2000:])
            jobs = json.loads(run.stdout.splitlines()[-1])
            assert [j["index"] for j in jobs] == list(range(batches))
            results = [(j["timings"]["totalMs"] / 1000, j["report"]) for j in jobs]
            extra["stagesMs"] = {stage: percentiles(j["timings"][stage + "Ms"] for j in jobs)
                                 for stage in ("preparation", "admission", "receipts")}
        else:
            with ThreadPoolExecutor(max_workers=concurrency) as pool:
                begin = time.perf_counter()
                results = list(pool.map(submit, indices))
                duration = time.perf_counter() - begin
        if shaped:
            extra["peerTraffic"] = traffic_delta(links, hosts.peer_stats(), active)
        deltas = changes(before, sample(active), offline)
        extra["simplex"] = deltas[reference]
        if sample_all:
            extra.update(warmupSimplexByVoter=warmup_changes, simplexByVoter=deltas)
        for _, report in results:
            check(report)
        samples = [elapsed * 1000 for elapsed, _ in results]
        blocks = {event["height"] for _, report in results for event in report["events"]}
        # Replay the saved proofs offline outside the measured interval.
        for i, (_, report) in enumerate(results, first + 1):
            path, proofs = requests[i]
            assert execute([binary, "verify-submission", committee, path, proofs]) == report
        return dict(onlineVoters=len(voters), events=batches * size, finalizedBlocks=len(blocks),
                    elapsedSeconds=round(duration, 4), eventsPerSecond=round(batches * size / duration, 2),
                    batchLatencyMs=percentiles(samples), **extra)

    def measured_phase(first, voters):
        offline = stopped if len(voters) < len(addresses) else None
        active = [i for i, address in enumerate(addresses) if address in voters] if sample_all else [reference]
        initial = sample(active)
        try:
            result = phase(first, voters, initial, offline)
        except Exception:
            # Preserve delivery and backlog evidence before the disposable
            # validators and databases disappear. Never log credentials.
            try:
                delta = changes(initial, sample(active), offline)
                print(f"Simplex changes since warm-up began {json.dumps(delta)}", flush=True)
            except Exception as error:
                print(f"Could not sample voters at failure ({type(error).__name__})", flush=True)
            for i, address in enumerate(addresses):
                if address in voters:
                    print(f"Voter {i} readiness at failure {get(i, '/v1/ready')}", flush=True)
            raise
        print(f"Verified {result['events']} measured events with {len(voters)} voters "
              f"in {result['elapsedSeconds']} s, p95 {result['batchLatencyMs']['p95']} ms, "
              f"voter {reference} timeout counts {result['simplex']['timeoutsByReason']}", flush=True)
        if shaped:
            report_network(result)
        return result

    # Exclude peer discovery from steady-state timing. Include the stop
    # command and the first metrics sample in the end-to-end outage timing.
    full = [len(addresses) - 1] * len(addresses)
    before_start = voting_links()
    begin = time.perf_counter()
    if before_start != full:
        wait(lambda: voting_links() == full, timeout=80)
    startup = dict(statusRequestMs=status_ms, votingPeersAtReadiness=at_readiness, votingPeersAfterPreparation=before_start,
                   extraWaitMs=round((time.perf_counter() - begin) * 1000, 2))
    print(f"Peer activity before the benchmark {startup}", flush=True)
    network = {}
    if shaped:
        network["peerNetwork"] = hosts.shape_peers()
        print(f"Applied peer network {network['peerNetwork']}", flush=True)
    healthy = measured_phase(0, addresses)
    outage_start = time.perf_counter()
    stop(outage)
    degraded = measured_phase(batches + 1, addresses[:outage] + addresses[outage + 1:])
    total = 2 * (batches + 1) * size
    expected = {json.loads((work / f"event-{i}.json").read_bytes())["event_id"] for i in range(total)}
    assert len(expected) == total
    restart = time.perf_counter()
    start(outage)
    wait(ready, timeout=80)
    assert verify_settings()[0] == timing

    def agreement():
        digests = {order_digest(rows, expected) for rows in collect(read_order, all_voters)}
        if None in digests:
            return None
        assert len(digests) == 1, "replicas disagree on event order"
        return digests.pop()

    digest = wait(agreement, timeout=75)
    restart_ms = round((time.perf_counter() - restart) * 1000, 2)

    def indexes():
        # SQL commit precedes the in-memory publication of each new view.
        samples = list(collect(lambda i: get(i, "/v1/status")["executionIndex"], all_voters))
        for sample in samples:
            for field in ("bufferedEvents", "bufferedCommands", "bufferedEntities"):
                assert 0 <= sample[field] < sample["bufferLimit"], (field, sample)
            if sample["indexedEvents"] + sample["bufferedEvents"] != total:
                return None
        return samples

    execution_indexes = wait(indexes, timeout=20)
    if all(index["indexedEvents"] for index in execution_indexes):
        # A fresh proof directory forces live re-admission of the first
        # warm-up batch. It has already left every voter's in-memory buffer.
        path, proofs = requests[0]
        original = execute([binary, "verify-submission", committee, path, proofs])
        replayed = execute([binary, "submit", committee, path, work / "index-replay", "25", *addresses])
        assert replayed == original, "old submission changed after index spill"
        assert agreement() == digest, "replay changed replica order"
        print("Replayed the first indexed batch with unchanged receipts and replica order", flush=True)
    return dict(benchmark="verified-submission", transport="mtls",
                mode="submit-many" if pipeline else "submit",
                simplexSettings=timing, sampledVoter=reference, stoppedVoter=outage, startup=startup,
                topology="ssh" if ssh_pool else ("private-net" if hosts else "loopback"), batchesPerPhase=batches,
                batchSize=size, concurrency=concurrency, warmupBatchesPerPhase=1,
                restartToAgreementMs=restart_ms, executionIndexByVoter=execution_indexes,
                eventOrderSha256=digest, identicalRowsPerReplica=total, phases=[healthy, degraded], **network, **transport)

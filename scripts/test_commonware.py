#!/usr/bin/env python3
"""Exercise fixed or rotating validators on a disposable PostgreSQL cluster."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from urllib import error, parse, request

from commonware_benchmark import DIRECTED_PROFILES, PEER_PROFILES

BIN = Path(os.environ.get("VALIDATOR_BIN", "target/debug/ves-validator")).resolve()
PG = Path(subprocess.check_output(["pg_config", "--bindir"], text=True).strip())


def ports(count):
    # Later voters start after many HTTP requests. Avoid assigning them ports
    # the kernel can use for outgoing connections in the meantime.
    ephemeral = Path("/proc/sys/net/ipv4/ip_local_port_range")
    upper = int(ephemeral.read_text().split()[0]) if ephemeral.is_file() else 32768
    lower = 1025
    if upper - lower < 2 * count:
        lower, upper = 1025, 32768
    for _ in range(100):
        sockets = []
        try:
            base = lower + secrets.randbelow(upper - lower - 2 * count + 1)
            for i in range(2 * count):
                sock = socket.socket()
                sockets.append(sock)
                sock.bind(("127.0.0.1", base + i))
            return base
        except (OSError, OverflowError):
            continue
        finally:
            for sock in sockets:
                sock.close()
    raise RuntimeError("not enough free loopback ports")


def run_cluster(root, serve, stark, artifacts, rotate, failed_round, admit, turnover, sync_admitted,
                partition, client_test, api_auth, mtls, hosts=None, benchmark=None, pipeline=False,
                simplex_profile="standard", index_recovery=False, soak=None, soak_report=None,
                compare_restore=None, peer_profile=None, replace_lost=None, replacement_evidence=None,
                compare_restart=None, compare_receipts=None, compare_admission=None):
    nodes = 11 if turnover else (6 if admit else (5 if rotate else 4))
    length = 16 if failed_round else (20 if turnover else 32)
    base = ports(nodes)
    work = root / "network"
    command = ([BIN, "init-rotating", work, str(base), str(length), "--governed" if admit else "--protected"] if rotate
               else [BIN, "init-local", work, str(base)])
    if benchmark:
        batches, size, _ = benchmark
        command.extend(["--load-events", str(2 * (batches + 1) * size)])
    if soak:
        seconds, rate, size = soak
        command.extend(["--soak-batches", str(seconds * rate), str(size)])
    subprocess.run(command, check=True)
    genesis = work / "genesis.json"
    pg_env = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
    pg_env.pop("VES_VALIDATOR_API_KEYS", None)
    pg_env.pop("VES_VALIDATOR_API_POLICY", None)
    pg_env.pop("VES_VALIDATOR_API_TLS_DIR", None)
    pg_env.update(PGHOST=str(root), PGPORT="5432", PGUSER="validator")
    client = request.build_opener(request.ProxyHandler({}))
    processes = {}
    unavailable = set()
    recovery_flags = {}
    worker = None
    links = None

    names = [f"node{i}" for i in range(nodes)]
    addresses = [f"127.0.0.1:{base+nodes+i}" for i in range(nodes)]
    peers = [f"127.0.0.1:{base+i}" for i in range(nodes)]
    if hosts:
        peers = [f"{host}:{base}" for host in hosts.addresses]
        addresses = [f"{host}:{base+nodes}" for host in hosts.addresses]
    policies = {}
    tls = None
    if mtls:
        from commonware_tls import assemble, Certificates
        genesis = assemble(BIN, work, peers, length, rotate)
        tls = Certificates(root, addresses)
        client = request.build_opener(request.ProxyHandler({}), request.HTTPSHandler(context=tls.context))

    def identity(i):
        return work / f"host-{i}" / "identity.key" if tls else work / f"{i}.key"

    def on_host(i, *args):
        return [*(hosts.commands[i] if hosts else []), BIN, *args]

    def database(i):
        return f"postgresql://validator@localhost/{names[i]}?host={parse.quote(str(root), safe='')}"

    def keys(i):
        return root / f"vault-{i}"

    def validator_env(i):
        env = dict(pg_env, DATABASE_URL=database(i))
        env.pop("VES_EPOCH_KEYS_DIR", None)
        if rotate:
            env["VES_EPOCH_KEYS_DIR"] = str(keys(i))
        if i in policies:
            env["VES_VALIDATOR_API_POLICY"] = str(policies[i])
            if tls:
                env["VES_VALIDATOR_API_TLS_DIR"] = str(tls.servers[i])
        return env

    def start(i, *, binary=None):
        if i in unavailable:
            raise RuntimeError("cannot restart a permanently lost validator")
        log = open(root / f"{i}.log", "ab")
        command = on_host(i, "run", genesis, identity(i), work / str(i), addresses[i])
        if binary is not None:
            assert soak and not hosts
            command[0] = binary
        command.extend(recovery_flags.get(i, ()))
        if links:
            command.extend(["--peer-routes", work / f"routes-{i}.json"])
        if simplex_profile != "standard":
            command.extend(["--simplex-profile", simplex_profile])
        if peer_profile:
            command.extend(["--peer-profile", peer_profile])
        processes[i] = subprocess.Popen(
            command,
            env=validator_env(i), stdout=log, stderr=log)
        log.close()

    def stop(i):
        process = processes.pop(i)
        process.kill()
        process.wait(timeout=10)

    def call(i, path, data=None, timeout=3, authorization=None):
        url = f"{'https' if tls else 'http'}://{addresses[i]}/v1/{path}"
        try:
            req = request.Request(url, data, {"Content-Type": "application/json"})
            if authorization is not None:
                req.add_header("Authorization", authorization)
            with client.open(req, timeout=timeout) as res:
                return res.status, json.load(res)
        except error.HTTPError as exc:
            return exc.code, exc.read().decode()
        except (error.URLError, TimeoutError, ConnectionError):
            return 0, None

    def wait(predicate, timeout=45):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if worker is not None and worker.poll() is not None:
                raise RuntimeError("proof worker stopped")
            for i, child in processes.items():
                if child.poll() is not None:
                    raise RuntimeError(f"node {i} stopped")
            result = predicate()
            if result:
                return result
            time.sleep(.15)
        raise TimeoutError(f"heads: {[call(i, 'head') for i in processes]}")

    def event(i):
        return work / f"event-{i}.json"

    def query(i, statement):
        return subprocess.check_output(
            [PG / "psql", "-XAt", names[i], "-c", statement],
            env=pg_env, text=True).strip()

    def receipt(i, n):
        path = "receipts/" + json.loads(event(n).read_bytes())["event_id"]
        status, body = call(i, path)
        return body if status == 200 else None

    def jobs(n):
        path = "compliance/" + json.loads(event(n).read_bytes())["event_id"]
        code, body = call(0, path)
        assert code == 200, (code, body)
        return [job["status"] for job in body["jobs"]]

    def check_batch(n):
        event_id = json.loads(event(n).read_bytes())["event_id"]
        code, record = call(1, "anchors/" + event_id)
        assert code == 200, (code, record)
        status, certificate = call(1, "commitments/" + record["batchId"])
        assert status == 200, (status, certificate)
        path = work / "batch.json"
        path.write_text(json.dumps(certificate))
        command = [BIN, "verify-batch", genesis, path]
        result = subprocess.run(command, capture_output=True)
        assert result.returncode == 0, result.stderr
        for field in [certificate["batch"]["merkle_root"], certificate["previous"]["state_root"],
                      certificate["roots"][0], certificate["headers"][0]["body_hash"]]:
            field[0] ^= 1
            path.write_text(json.dumps(certificate))
            assert subprocess.run(command, capture_output=True).returncode != 0
            field[0] ^= 1

    def check_relayer():
        from commonware_anvil import registry
        # Upgrade a running network one endpoint at a time. The relayer
        # only needs read access to its own validator.
        access = work / "relayer-access"
        subprocess.run([BIN, "api-keygen", genesis, access, addresses[0]], check=True)
        stop(0)
        policies[0] = access / "policy" / f"{addresses[0]}.json"
        start(0)
        auth = (access / "read" / f"{addresses[0]}.header").read_text().strip().split(": ", 1)[1]
        wait(lambda: call(0, "ready", authorization=auth)[0] == 200)
        assert call(0, "head")[0] == 401
        with registry(root, artifacts) as (env, count):
            settings = dict(pg_env, DATABASE_URL=database(0), NO_PROXY="127.0.0.1,localhost",
                            no_proxy="127.0.0.1,localhost", VES_VALIDATOR_API_KEYS=str(access / "read"), **env)
            command = [BIN, "anchor", genesis, f"127.0.0.1:{base+nodes}"]
            wrong = dict(settings, L2_CHAIN_ID="31338")
            reject = subprocess.run(command, env=wrong, capture_output=True, timeout=10)
            assert reject.returncode != 0 and b"wrong L2 chain" in reject.stderr
            # Alter only this disposable projection. The RPC and relayer
            # both see the bad row but cannot produce a valid certificate.
            original = query(0, "SELECT encode(merkle_root,'hex') FROM ves_commitments WHERE sequence_start=1")
            query(0, "UPDATE ves_commitments SET merkle_root=decode(repeat('11',32),'hex') WHERE sequence_start=1")
            with open(root / "relayer.log", "ab") as log:
                relayer = subprocess.Popen(command, env=settings, stdout=log, stderr=log)
            try:
                wait(lambda: "batch is not a certified update" in (root / "relayer.log").read_text(), timeout=15)
                assert count() == 0
                query(0, f"UPDATE ves_commitments SET merkle_root=decode('{original}','hex') WHERE sequence_start=1")
                wait(lambda: count() == 4, timeout=55)
                wait(lambda: query(0, "SELECT COUNT(*) FROM ves_commitments WHERE anchored_at IS NOT NULL") == "4")
                assert relayer.poll() is None
                assert count() == 4
                event_id = json.loads(event(5).read_bytes())["event_id"]
                status, info = call(0, "anchors/" + event_id, authorization=auth)
                assert status == 200 and info["chainId"] == 31337 and info["anchoredAt"]
                print("Relayer refused a bad root and wrong chain, then confirmed all four batches on SetRegistry", flush=True)
            finally:
                relayer.kill()
                relayer.wait(timeout=10)

    def check_compliance():
        wait(lambda: jobs(0) == ["proved"] and jobs(2) == ["not_compliant"], timeout=90)
        assert jobs(1) == jobs(3) == []
        proof = work / "receipt.json"
        proof.write_text(json.dumps(receipt(2, 0)))
        policy = work / "policy.json"
        path = work / "bundle.json"
        command = [BIN, "export-compliance", genesis, event(0), proof, policy, path]
        wrong = dict(proof_env, PAYLOAD_ENCRYPTION_KEY=os.urandom(32).hex())
        assert subprocess.run(command, env=wrong, capture_output=True).returncode != 0
        assert not path.exists()
        subprocess.run(command, env=proof_env, check=True)
        assert path.stat().st_mode & 0o077 == 0
        offline = [BIN, "verify-compliance", genesis, event(0), policy, path]
        verified = subprocess.run(offline, env=pg_env, capture_output=True)
        assert verified.returncode == 0, verified.stderr
        # The caller supplies the required policy independently of the export.
        other_policy = work / "other-policy.json"
        other_policy.write_text(policy.read_text().replace("10000", "10001"))
        assert subprocess.run(offline[:-2] + [other_policy, path], capture_output=True).returncode != 0
        valid = path.read_text()
        forged = json.loads(valid)
        forged["opening"][0] ^= 1
        path.write_text(json.dumps(forged))
        assert subprocess.run(offline, capture_output=True).returncode != 0
        forged = json.loads(valid)
        forged["stark_hex"] = forged["stark_hex"][:-2]
        path.write_text(json.dumps(forged))
        assert subprocess.run(offline, capture_output=True).returncode != 0
        # Another accepted event has the same amount. Its receipt must still
        # be unusable with this proof because the public inputs changed.
        forged = json.loads(valid)
        forged["receipt"] = receipt(2, 4)
        path.write_text(json.dumps(forged))
        assert subprocess.run(offline[:3] + [event(4), policy, path], capture_output=True).returncode != 0
        print("Verified BLS + STARK and rejected a mismatched event, policy, opening and proof", flush=True)

    def execute(args, env=None, valid=True, reason=None, timeout=30):
        result = subprocess.run(args, env=env, capture_output=True, timeout=timeout)
        assert (result.returncode == 0) == valid, (args[1], result.stderr)
        if reason:
            assert reason in result.stderr, (args[1], result.stderr)
        if valid:
            return json.loads(result.stdout.splitlines()[-1])

    def replication_request(i, *indices):
        code, status = call(i, "status")
        assert code == 200
        return dict(network=status["network"], epoch=status["votingEpoch"],
                    challenge=str(uuid.uuid4()), events=[json.loads(event(n).read_bytes()) for n in indices])

    def replicate(i, req, expected=202):
        code, data = call(i, "replicate", json.dumps(req).encode(), timeout=8)
        assert code == expected, (i, code, data)
        if expected == 202:
            return verify_replication(req, data)

    def verify_replication(req, data):
        request_path, path = work / "request.json", work / "replication.json"
        request_path.write_text(json.dumps(req))
        path.write_text(json.dumps(data))
        command = [BIN, "verify-replication", genesis, request_path, path]
        assert execute(command) == dict(status="replicated", epoch=req["epoch"], events=len(req["events"]))
        assert len(data["signatures"]) == 3
        assert ("epochProof" in data) == (req["epoch"] > 0)
        request_path.write_text(json.dumps(dict(req, challenge=str(uuid.uuid4()))))
        execute(command, valid=False)
        if len(req["events"]) > 1:
            request_path.write_text(json.dumps(dict(req, events=req["events"][::-1])))
            execute(command, valid=False)
        request_path.write_text(json.dumps(req))
        signatures = dict(data["signatures"])
        key, _ = signatures.popitem()
        path.write_text(json.dumps(dict(data, signatures=signatures)))
        execute(command, valid=False)
        signatures[key] = "00" * 64
        path.write_text(json.dumps(dict(data, signatures=signatures)))
        execute(command, valid=False)
        if req["epoch"]:
            path.write_text(json.dumps(dict(data, epochProof=None)))
            execute(command, valid=False)
        path.write_text(json.dumps(data))
        return set(data["signatures"])

    def verify_epoch(node, epoch, validators, outcome):
        def get_proof():
            code, body = call(node, f"epochs/{epoch}")
            return body if code == 200 else None

        proof = wait(get_proof)
        assert set(proof) == {"metadata", "events_hash", "headers", "certificate"}
        path = work / f"epoch-{epoch}.json"
        path.write_text(json.dumps(proof))
        command = [BIN, "verify-epoch", genesis, str(epoch), path]
        verified = execute(command)
        assert verified["epoch"] == epoch and verified["outcome"] == outcome
        assert verified["boundaryHeight"] == epoch * length - 1
        assert verified["validators"] == sorted(validators), verified
        execute(command[:-2] + [str(epoch + 1), path], valid=False)
        for field in ["metadata", "certificate"]:
            value = proof[field]
            changed = ("ab" if value[:2] != "ab" else "cd") + value[2:]
            path.write_text(json.dumps(dict(proof, **{field: changed})))
            execute(command, valid=False)
        proof["events_hash"][0] ^= 1
        path.write_text(json.dumps(proof))
        execute(command, valid=False)

    def check_client():
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from threading import Thread
        from commonware_epoch_client import silent_endpoints

        wait(lambda: all(call(i, "ready")[0] == 200 for i in range(4)))
        request_path = work / "submission.json"
        prepare = [BIN, "prepare-request", genesis, "0", request_path, event(0), event(1)]
        subprocess.run(prepare, check=True)
        original = request_path.read_bytes()
        execute(prepare, valid=False)
        assert request_path.read_bytes() == original
        ids = [e["event_id"] for e in json.loads(original)["events"]]
        directory = work / "proofs"
        real = f"127.0.0.1:{base+nodes+1}"
        calls = []

        class PartialValidator(BaseHTTPRequestHandler):
            # Forward the initial write, then replay its valid acknowledgment
            # for unrelated requests. Serve the first receipt for every ID.
            admission = None
            group = None
            delayed = None
            empty_replies = 0
            honor_wait = False
            connections = set()
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def reply(self, code, value, *, waiting=False):
                if self.group is not None:
                    self.connections.add(self.client_address)
                body = json.dumps(value).encode()
                try:
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    if code == 202:
                        # Untrusted metadata cannot invalidate or authorize a proof.
                        self.send_header("x-ves-admission-us", "malformed")
                    if waiting:
                        self.send_header("x-ves-awaiting-certificate", "1")
                    self.end_headers()
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    # Another peer can win the race while this one replies.
                    self.close_connection = True

            def do_POST(self):
                calls.append(self.path)
                body = self.rfile.read(int(self.headers["Content-Length"]))
                if self.admission is None:
                    code, value = call(0, "replicate", body, timeout=7)
                    if code != 202:
                        return self.reply(503, {})
                    PartialValidator.admission = value
                self.reply(202, self.admission)

            def do_GET(self):
                # Local port health checks must not receive proofs or count
                # as validator API traffic.
                if self.path == "/":
                    return self.send_error(404)
                calls.append(self.path)
                if self.delayed is not None:
                    if self.path.startswith("/v1/receipts?"):
                        query = parse.parse_qs(parse.urlsplit(self.path).query)
                        if self.empty_replies:
                            PartialValidator.empty_replies -= 1
                            if self.honor_wait:
                                time.sleep(int(query["waitMs"][0]) / 1000)
                            return self.reply(200, [], waiting=True)
                        return self.reply(200, [self.delayed[i] for i in query["ids"][0].split(",")])
                    return self.reply(200, self.delayed[self.path.rsplit("/", 1)[1]])
                if self.group is not None:
                    return self.reply(200, self.group)
                code, value = call(0, "receipts/" + ids[0])
                self.reply(code or 503, value)

        server = ThreadingHTTPServer(("127.0.0.1", 0), PartialValidator)
        proxy = f"127.0.0.1:{server.server_port}"
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            submit = [BIN, "submit", genesis, request_path, directory, "8", proxy]
            offline = [BIN, "verify-submission", genesis, request_path, directory]
            execute(submit, valid=False, reason=b"1 of 2 receipts unverified")
            assert calls.count("/v1/replicate") == 1
            first, second = [directory / f"{i}.json" for i in ids]
            assert first.exists() and not second.exists()
            assert (directory / "replication.json").is_file()
            execute(offline, valid=False)
            calls.clear()
            saved = first.read_bytes()
            bad = json.loads(saved)
            bad["outcome"]["decision"] = "duplicate_command"
            first.write_text(json.dumps(bad))
            execute(submit, valid=False, reason=b"invalid saved receipt")
            assert not calls
            first.write_bytes(saved)
            result = execute(submit + [real])
            assert calls and set(calls) == {"/v1/receipts/" + ids[1]}, calls
            assert result == execute(offline)
            assert result["replicationVerified"] and result["status"] == "finalized"
            assert [e["eventId"] for e in result["events"]] == ids
            assert [e["decision"] for e in result["events"]] == [
                {"accepted": {"sequence": 1}}, {"version_conflict": {"actual": 1}}]
            # A matching first receipt cannot authorize a changed sibling.
            saved_second = second.read_bytes()
            for field in ["certificate", "headers", "inclusion"]:
                bad = json.loads(saved_second)
                if field == "certificate":
                    bad[field] = ""
                elif field == "headers":
                    bad[field][0]["time_ms"] += 1
                else:
                    bad[field] = json.loads(saved)["inclusion"]
                second.write_text(json.dumps(bad))
                execute(offline, valid=False, reason=b"invalid saved receipt")
            second.write_bytes(saved_second)
            print("Resumed a partial batch, rejected a mismatched receipt and verified both outcomes offline",
                  flush=True)

            calls.clear()
            recovery = work / "read-only"
            read = execute([BIN, "wait-receipts", genesis, request_path, recovery, "8", proxy, real])
            assert result["replicationEpoch"] == 0
            assert read == dict(result, replicationVerified=False, replicationEpoch=None)
            assert not (recovery / "replication.json").exists()
            assert calls and "/v1/replicate" not in calls
            execute(offline[:-1] + [recovery], valid=False, reason=b"missing replication proof")

            next_path = work / "next-request.json"
            subprocess.run([*prepare[:4], next_path, event(2)], check=True)
            other = work / "next-proof"
            execute([BIN, "submit", genesis, next_path, other, "1", proxy], valid=False,
                    reason=b"no verified replication proof")
            assert not list(other.iterdir())
            calls.clear()
            command = [BIN, "submit", genesis, next_path, other, "10", proxy, real]
            final = execute(command)
            assert calls.count("/v1/replicate") == 1
            assert final["events"][0]["decision"] == {"accepted": {"sequence": 2}}
            assert final == execute([BIN, "verify-submission", genesis, next_path, other])
            assert execute(command[:-2] + [proxy]) == final
            assert calls.count("/v1/replicate") == 1
            print("Recovered receipts without writing and rejected an acknowledgment for another request",
                  flush=True)

            # Retrying events already finalized in different blocks cannot
            # change chain order. The report must still match input order.
            mixed = work / "mixed.json"
            subprocess.run([*prepare[:4], mixed, event(2), event(0)], check=True)
            combined = execute([BIN, "submit", genesis, mixed, work / "mixed", "10", real])
            assert combined["events"] == [final["events"][0], result["events"][0]]
            assert combined["events"][0]["height"] > combined["events"][1]["height"]
            print("Verified a batch spanning two blocks in the caller's requested order", flush=True)

            # Grouped queries omit unavailable IDs. Restrict the lookup
            # size and reject duplicate IDs before touching the ledger.
            group = "receipts?ids="
            unknown = [str(uuid.uuid4()) for _ in range(33)]
            for query in ["", "invalid", ids[0] + "," + ids[0], ",".join(unknown)]:
                assert call(0, group + query)[0] == 400
            assert call(0, group + unknown[0] + "&waitMs=501")[0] == 400
            assert call(0, group + ",".join(unknown[:-1]) + "&waitMs=10") == (200, [])
            code, data = call(0, group + ",".join([unknown[0], *reversed(ids)]))
            assert code == 200 and len(data) == 2
            for item in data:
                assert item == json.loads((directory / (item["outcome"]["event_id"] + ".json")).read_bytes())

            manifest = work / "queue.json"
            queue = [BIN, "submit-many", genesis, manifest, "10", "2", real]
            def job(path, proof_dir):
                return dict(request=str(path), proofDir=str(proof_dir))

            fresh = work / "fresh"
            manifest.write_text(json.dumps([job(next_path, fresh), job(mixed, str(work) + "/./fresh")]))
            execute(queue, valid=False, reason=b"duplicate proof directory")
            assert not fresh.exists()
            execute([*queue[:5], "0", real], valid=False, reason=b"concurrency")
            # A missing request must leave both live and saved jobs usable.
            jobs = [job(work / "missing", work / "bad"), job(mixed, fresh), job(request_path, directory)]
            manifest.write_text(json.dumps(jobs))
            failed = subprocess.run(queue, capture_output=True, timeout=25)
            assert failed.returncode != 0 and b"1 submissions failed" in failed.stderr
            rows = json.loads(failed.stdout.splitlines()[-1])
            assert [r["index"] for r in rows] == [0, 1, 2] and "error" in rows[0]
            assert rows[1]["report"] == combined and rows[2]["report"] == result
            assert execute([BIN, "verify-submission", genesis, mixed, fresh]) == combined
            jobs[0] = job(next_path, other)
            manifest.write_text(json.dumps(jobs))
            calls.clear()
            assert [r["report"] for r in execute(queue[:-1] + [proxy])] == [final, combined, result]
            assert not calls
            print("Checked grouped lookups, mixed job failures, ordered results and offline queue resume",
                  flush=True)

            # A restart loses any preferred address. Four silent endpoints
            # must leave time for the fifth to serve the missing proof.
            with silent_endpoints(4) as silent:
                resumed = work / "resumed"
                resumed.mkdir()
                (resumed / "replication.json").write_bytes((directory / "replication.json").read_bytes())
                (resumed / second.name).write_bytes(second.read_bytes())
                calls.clear()
                assert execute([BIN, "submit", genesis, request_path, resumed, "4", *silent, proxy]) == result
                assert calls == ["/v1/receipts/" + ids[0]], calls
                assert execute([BIN, "wait-receipts", genesis, request_path, work / "outage-read",
                                "4", *silent, real]) == read
                assert execute([BIN, "submit", genesis, request_path, work / "outage-write",
                                "4", *silent, real]) == result
            print("Recovered pinned submissions and missing receipts behind four silent endpoints", flush=True)

            # Reuse the original signed request in distinct proof directories
            # so both jobs can replay the same valid response on one socket.
            calls.clear()
            PartialValidator.group = [json.loads(second.read_bytes()), json.loads(first.read_bytes())]
            manifest.write_text(json.dumps([job(request_path, work / f"pool-{i}") for i in range(2)]))
            replay = execute([*queue[:5], "1", proxy])
            assert [r["report"] for r in replay] == [result, result]
            assert len(calls) == 4 and calls.count("/v1/replicate") == 2
            assert all(path.startswith("/v1/receipts?ids=") for path in calls[1::2])
            assert len(PartialValidator.connections) == 1, PartialValidator.connections
            winners = [job["timings"]["admissionStages"]["winningRequest"] for job in replay]
            assert winners[0]["connectMs"] is not None and winners[1]["connectMs"] is None
            assert all(w["server"] is None for w in winners)
            for job in replay:
                stages = job["timings"]["receiptStages"]
                assert stages["publishedFiles"] == 2 and stages["publicationBatches"] == 1
                assert stages["groupedLookups"] == 1 and stages["individualLookups"] == 0
            print("Reused one HTTP connection across two submissions and both grouped reads", flush=True)

            # A diagnostic header by itself cannot authorize a receipt.
            # Identical empty responses must leave time for individual reads.
            PartialValidator.delayed = {p["outcome"]["event_id"]: p for p in PartialValidator.group}
            PartialValidator.empty_replies = 3
            calls.clear()
            delayed = [BIN, "wait-receipts", genesis, request_path, work / "delayed", "8", "--timings", proxy]
            timed = execute(delayed)
            assert timed["report"] == read
            assert timed["timings"]["admissionMs"] == 0
            assert timed["timings"]["admissionStages"]["winningRequest"] is None
            stages = timed["timings"]["receiptStages"]
            assert stages["emptyGroups"] == stages["awaitingCertificateResponses"] == 3
            assert [parse.parse_qs(parse.urlsplit(path).query)["waitMs"][0] for path in calls
                    if path.startswith("/v1/receipts?")] == ["120", "220", "320"]
            assert stages["backoffMs"] > 0 and stages["individualLookups"] == 2
            assert stages["publishedFiles"] == stages["publicationBatches"] == 2
            calls.clear()
            cached = execute(delayed)
            assert cached["report"] == read and not calls
            assert cached["timings"]["receiptStages"]["publishedFiles"] == 0
            # One single probe runs alongside a group for the other IDs.
            # The group should stay intact after repeated pending replies.
            triple = work / "triple.json"
            subprocess.run([*prepare[:4], triple, event(0), event(1), event(2)], check=True)
            third_id = final["events"][0]["eventId"]
            PartialValidator.delayed[third_id] = json.loads((other / f"{third_id}.json").read_bytes())
            PartialValidator.empty_replies = 3
            triple_read = execute([BIN, "wait-receipts", genesis, triple, work / "triple", "8", "--timings", proxy])
            assert triple_read["report"]["events"] == read["events"] + final["events"]
            stages = triple_read["timings"]["receiptStages"]
            assert stages["groupedLookups"] == 4 and stages["individualLookups"] == 1
            assert stages["publishedFiles"] == 3 and stages["publicationBatches"] == 2
            # A validator that held the request has already consumed the
            # retry interval. The client must not sleep for it a second time.
            PartialValidator.honor_wait = True
            PartialValidator.empty_replies = 2
            waited = execute([BIN, "wait-receipts", genesis, request_path, work / "long-poll", "8", "--timings", proxy])
            assert waited["report"] == read
            stages = waited["timings"]["receiptStages"]
            assert stages["emptyGroups"] == 2 and stages["backoffMs"] == 0
            print("Recovered after empty replies and rechecked cached proofs without a network call", flush=True)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def check_partition():
        from commonware_benchmark import check_peer_settings, peer_counters, verify_dial_direction

        def metrics_text(i):
            with client.open(f"http://127.0.0.1:{base+nodes+i}/metrics", timeout=5) as response:
                assert response.headers.get_content_type() == "application/openmetrics-text"
                text = response.read().decode()
            assert text.rstrip().endswith("# EOF")
            return text

        def dial_counts():
            # A loopback proxy can also receive unrelated TCP connections. Use
            # the validators' per-identity counters to attribute every retry.
            if peer_profile not in DIRECTED_PROFILES:
                return {}
            voters = json.loads(genesis.read_bytes())["validators"]
            keys = sorted(voters, key=lambda k: int(voters[k].rsplit(":", 1)[1]))
            order = sorted(range(nodes), key=keys.__getitem__)
            counts = {}
            for i in range(nodes):
                row = peer_counters(metrics_text(i), identities=keys)
                verify_dial_direction(row, i, order, restarted=False)
                counts.update({(i, j): n for j, n in enumerate(row["dialsByTarget"]) if n})
            return counts

        def verify_retries(before, isolated):
            if not before:
                return
            after = dial_counts()
            for (i, j), n in before.items():
                if (i in isolated) != (j in isolated):
                    assert after[i, j] > n, f"missing retry on disconnected link {i} to {j}"
            print("Verified directed retries across the split", flush=True)

        def verify_transport():
            for i in range(nodes):
                code, status = call(i, "status")
                assert code == 200, (i, code)
                check_peer_settings(status.get("peerTransport"), peer_profile, loopback=True)

        def readiness(i):
            code, response = call(i, "ready")
            if code == 503:
                response = json.loads(response)
                assert response["status"] in ("starting", "stalled", "catching_up")
            else:
                assert code == 200 and response["status"] == "advancing", (code, response)
            assert response["knownHeight"] - response["height"] == response["lagBlocks"]
            if code == 200:
                assert response["lagBlocks"] <= 1
            return response

        def metrics(i, ready, pending, peers):
            text = metrics_text(i)
            samples = dict(line.split(" ", 1) for line in text.splitlines() if line.startswith("ves_"))
            assert int(samples["ves_ready"]) == ready, samples
            assert int(samples["ves_pending_events"]) == pending, samples
            height = int(samples["ves_finalized_height"])
            assert height > 0
            assert int(samples["ves_known_height"]) - height == int(samples["ves_projection_lag_blocks"])
            assert int(samples["ves_last_advance_age_ms"]) >= 0
            # Delays, view changes and signing committee changes are normal.
            # No raw shares or peer labels belong in the local vote counters.
            faults = {name: int(value) for name, value in samples.items() if name.startswith("ves_faults_")}
            assert faults == {f"ves_faults_{kind}_total": 0 for kind in (
                "conflicting_notarize", "conflicting_finalize", "nullify_finalize", "rejected", "dropped"
            )}, faults
            connected = [line for line in text.splitlines()
                         if line.startswith("network_tracker_directory_connected{")]
            return len(connected) == peers

        def submit(i, n):
            code, data = call(i, "events", event(n).read_bytes())
            assert code == 202 and data["status"] == "pending", (i, n, code, data)

        def agreed(n):
            decisions = []
            for i in range(nodes):
                proof = wait(lambda: receipt(i, n), timeout=75)
                verify(n, proof)
                # Nodes may have different descendant certificates for the same block.
                decisions.append((proof["outcome"], proof["headers"][0]))
            assert all(item == decisions[0] for item in decisions), decisions
            return decisions[0][0]["decision"]

        def advancing():
            return links.connected() and all(readiness(i)["status"] == "advancing" for i in range(nodes))

        wait(advancing, timeout=65)
        verify_transport()
        if rotate:
            roster = json.loads(genesis.read_bytes())
            voters = sorted(roster["validators"])
            standby = roster["rotation"]["standby"]
            positions = [int(roster["validators"][k].rsplit(":", 1)[1]) - base for k in voters]
            outgoing, paused, a, b = positions
            submit(a, 0)
            assert agreed(0) == {"accepted": {"sequence": 1}}

            # Isolate the outgoing voter during the first reshare. Its local
            # submission must survive despite the change of signing committee.
            links.partition([outgoing], [paused, a, b, 4], delay=.02)
            submit(outgoing, 2)
            wait(lambda: readiness(4)["height"] >= length, timeout=105)
            verify_epoch(4, 1, voters[1:] + [standby], "success")
            assert readiness(outgoing)["height"] < length
            assert readiness(outgoing)["pending"] == 1
            assert all(receipt(i, 2) is None for i in range(5))
            assert call(4, "status")[1]["committee"]["role"] == "signer"

            # The old voter returns as an observer. With a different voter
            # isolated, finality requires the newly activated standby.
            links.partition([paused], [outgoing, a, b, 4], delay=.02)
            for node in (a, b, 4, outgoing):
                proof = wait(lambda: receipt(node, 2), timeout=75)
                verify(2, proof)
                assert proof["outcome"]["decision"] == {"accepted": {"sequence": 2}}
                assert length <= proof["headers"][0]["height"] < 2 * length
            assert call(outgoing, "status")[1]["committee"]["role"] == "observer"
            assert receipt(paused, 2) is None
            print("Isolated voter rejoined as observer and its queued event finalized under the new committee",
                  flush=True)

            links.partition(range(5), delay=.02)
            wait(advancing, timeout=75)
            assert agreed(2) == {"accepted": {"sequence": 2}}
            wait(lambda: all(readiness(i)["height"] >= 2 * length for i in range(5)), timeout=105)
            verify_epoch(outgoing, 2, voters[2:] + [standby, voters[0]], "success")
            assert call(outgoing, "status")[1]["committee"]["role"] == "signer"
            submit(outgoing, 4)
            assert agreed(4) == {"accepted": {"sequence": 3}}
            wait(lambda: metrics(outgoing, 1, 0, 4), timeout=10)
            print("All five replicas verified the recovered voter and agreed on the next event", flush=True)
            return

        wait(lambda: metrics(0, 1, 0, 3), timeout=10)
        # Hold just the disposable replica's projection writes. Commonware
        # can observe a later finalized tip while a block waits for SQL.
        with subprocess.Popen([PG / "psql", "-Xq", "-v", "ON_ERROR_STOP=1", names[0]],
                              stdin=subprocess.PIPE, text=True, env=pg_env) as lock:
            lock.stdin.write("BEGIN; LOCK TABLE ves_consensus_blocks IN SHARE MODE;\n")
            lock.stdin.flush()
            try:
                wait(lambda: query(0, "SELECT EXISTS(SELECT FROM pg_locks WHERE granted "
                                      "AND mode='ShareLock' AND relation='ves_consensus_blocks'::regclass "
                                      "AND database=(SELECT oid FROM pg_database WHERE datname=current_database()))")
                     == "t", timeout=5)
                wait(lambda: readiness(0)["status"] == "catching_up", timeout=12)
                delayed = readiness(0)
                assert delayed["lagBlocks"] >= 2, delayed
                assert call(0, "head")[1]["height"] == delayed["height"]
                assert int(query(0, "SELECT MAX(height) FROM ves_consensus_blocks")) == delayed["height"]
                assert metrics(0, 0, 0, 3)
            finally:
                lock.communicate("ROLLBACK;\n", timeout=5)
            assert lock.returncode == 0
        wait(lambda: advancing() and readiness(0)["height"] >= delayed["knownHeight"])
        print("Readiness tracked a blocked PostgreSQL projection independently of consensus", flush=True)

        before = dial_counts()
        links.partition([0, 1], [2, 3])
        wait(links.connected)
        for _ in range(2):
            submit(0, 0)
            submit(3, 1)
        wait(lambda: all(readiness(i)["status"] == "stalled" for i in range(4)))
        for i in range(4):
            status = readiness(i)
            assert status["lastAdvanceAgeMs"] >= status["stallAfterMs"]
            assert status["pending"] == 1, status
            assert query(i, "SELECT COUNT(*) FROM ves_consensus_outcomes") == "0"
            assert all(receipt(i, n) is None for n in (0, 1))
        assert metrics(0, 0, 1, 1)
        verify_retries(before, {0, 1})
        print("Two pairs remained live with pending events and no finality", flush=True)

        links.partition(range(4), delay=.035)
        wait(advancing, timeout=75)
        decisions = [agreed(0), agreed(1)]
        assert {"accepted": {"sequence": 1}} in decisions, decisions
        assert {"version_conflict": {"actual": 1}} in decisions, decisions
        print("All four nodes verified one winner and one conflict after delayed reconnection", flush=True)

        before = dial_counts()
        links.partition([0, 1, 2], [3], delay=.02)
        wait(links.connected)
        submit(3, 4)
        wait(lambda: metrics(0, 1, 0, 2), timeout=10)
        req = replication_request(0, 2)
        # Two durable writes plus an uncommitted third write cannot form a
        # replication proof, even if Simplex finalizes during the SQL stall.
        with subprocess.Popen([PG / "psql", "-Xq", "-v", "ON_ERROR_STOP=1", names[2]],
                              stdin=subprocess.PIPE, text=True, env=pg_env) as lock:
            lock.stdin.write("BEGIN; LOCK TABLE ves_consensus_pending IN SHARE MODE;\n")
            lock.stdin.flush()
            try:
                def pending_lock(granted):
                    return query(2, "SELECT EXISTS(SELECT FROM pg_locks WHERE "
                                 f"granted={granted} AND relation='ves_consensus_pending'::regclass "
                                 "AND database=(SELECT oid FROM pg_database WHERE datname=current_database()))") == "t"
                wait(lambda: pending_lock("true"), timeout=5)
                replicate(0, req, 503)
                assert pending_lock("false")
                assert query(2, "SELECT COUNT(*) FROM ves_consensus_pending") == "0"
            finally:
                lock.communicate("ROLLBACK;\n", timeout=5)
            assert lock.returncode == 0
        # Immediate concurrent retries share one collection. All three
        # connected signers are needed, so both proofs must be identical.
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as pool:
            wire = json.dumps(req).encode()
            a, b = pool.map(lambda _: call(0, "replicate", wire, timeout=8), range(2))
        assert a == b and a[0] == 202, (a, b)
        signed = verify_replication(req, a[1])
        voters = json.loads(genesis.read_bytes())["validators"]
        assert signed == {k for k, addr in voters.items() if int(addr.rsplit(":", 1)[1]) != base+3}
        print("Withheld quorum acknowledgment during a blocked write and verified the retry offline", flush=True)
        for i in range(3):
            proof = wait(lambda: receipt(i, 2))
            verify(2, proof)
            assert proof["outcome"]["decision"] == {"accepted": {"sequence": 2}}
        wait(lambda: readiness(3)["status"] == "stalled")
        assert receipt(3, 2) is None and all(receipt(i, 4) is None for i in range(4))
        assert all(readiness(i)["status"] == "advancing" for i in range(3))
        assert metrics(3, 0, 1, 0)
        assert metrics(0, 1, 0, 2)
        verify_retries(before, {3})
        print("Three voters finalized while the isolated validator retained its submission", flush=True)

        links.partition(range(4), delay=.035)
        wait(advancing, timeout=75)
        assert agreed(2) == {"accepted": {"sequence": 2}}
        assert agreed(4) == {"accepted": {"sequence": 3}}
        wait(lambda: all(metrics(i, 1, 0, 3) for i in range(4)), timeout=15)
        dial_counts()
        req = replication_request(3, 5)
        code, data = call(3, "replicate", json.dumps(req).encode(), timeout=8)
        assert code == 202, (code, data)
        stop(3)
        verify_replication(req, data)
        for i in range(3):
            proof = wait(lambda: receipt(i, 5), timeout=75)
            verify(5, proof)
            assert proof["outcome"]["decision"] == {"accepted": {"sequence": 4}}
        print("Three replicas verified the next event with its submitting validator offline", flush=True)
        start(3)
        wait(lambda: call(3, "head")[0] == 200)
        wait(advancing, timeout=75)
        assert agreed(5) == {"accepted": {"sequence": 4}}
        # The proxy sees TCP connections before Commonware authenticates them.
        # A quorum can commit every event before the last peer finishes dialing.
        wait(lambda: all(metrics(i, 1, 0, 3) for i in range(4)), timeout=15)
        verify_transport()
        dial_counts()
        height = min(readiness(i)["height"] for i in range(4))
        histories = set()
        for i in range(4):
            assert query(i, "SELECT COUNT(*) FROM ves_consensus_outcomes") == "5"
            assert query(i, "SELECT COUNT(*) FROM ves_consensus_pending") == "0"
            history = query(i, "SELECT encode(digest,'hex') FROM ves_consensus_blocks "
                               f"WHERE height <= {height} ORDER BY height")
            assert len(history.splitlines()) == height + 1
            histories.add(history)
        assert len(histories) == 1
        print(f"All replicas agreed through height {height} with five unique outcomes", flush=True)

    def replace_roster():
        manifest = json.loads(genesis.read_bytes())
        roster = sorted(manifest["validators"]) + [manifest["rotation"]["standby"]]
        original = set(roster)
        numbers = {k: int(addr.rsplit(":", 1)[1]) - base for k, addr in manifest["validators"].items()}
        numbers[roster[-1]] = 4
        assert call(0, "events", event(0).read_bytes())[0] == 202
        verify(0, wait(lambda: receipt(4, 0)))

        def committee(epoch):
            return sorted((roster + roster)[epoch % 5:epoch % 5 + 4])

        def boundary(node, epoch):
            def proof():
                code, data = call(node, f"epochs/{epoch}")
                return data if code == 200 else None

            path = work / f"turnover-{epoch}.json"
            path.write_text(json.dumps(wait(proof, timeout=110)))
            return execute([BIN, "verify-epoch", genesis, str(epoch), path]), path

        for step in range(6):
            # With five rotating identities, the slot resting in the approval
            # epoch returns to the active set at the activation boundary.
            epoch = 4 * step
            slot = (epoch - 1) % 5
            old = roster[slot]
            new = step + 5
            voters = committee(epoch)
            lead = numbers[voters[0]]
            wait(lambda: all((call(i, "membership")[1] or {}).get("votingEpoch") == epoch
                             for i in processes))
            assert call(lead, "membership")[1]["voters"] == voters
            if step == 5:
                assert not original.intersection(roster)
                assert not set(processes).intersection(range(5))
                print("All bootstrap validators and the original standby are offline", flush=True)
            directory = root / f"candidate-{new}"
            request = execute([BIN, "nominate", genesis, str(epoch), old,
                               f"127.0.0.1:{base+new}", directory])
            identity = request["request"]["candidate"]
            (directory / "identity.key").rename(work / f"{new}.key")
            ballot = directory / "change.json"
            for voter in voters[:3]:
                ballot.write_text(json.dumps(request))
                request = execute([BIN, "approve-change", genesis, work / f"{numbers[voter]}.key", ballot])
            status, result = call(lead, "membership", json.dumps(request).encode())
            assert status == 202 and result["activationEpoch"] == epoch + 4, (status, result)
            record, proof = boundary(lead, epoch + 1)
            assert record["change"] == request and record["outcome"] == "success", record
            if step == 5:
                assert not original.intersection(record["validators"])
            subprocess.run([BIN, "join-admitted", genesis, work / f"{new}.key",
                            str(epoch+1), proof, work / str(new)], env=validator_env(new), check=True)
            subprocess.run([PG / "createdb", names[new]], env=pg_env, check=True)
            start(new)
            numbers[identity] = new
            roster[slot] = identity
            verify(0, wait(lambda: receipt(new, 0), timeout=100))
            record, _ = boundary(new, epoch + 4)
            expected = committee(epoch + 4)
            assert record["validators"] == expected and record["outcome"] == "success", record
            assert identity in expected and old not in expected
            wait(lambda: ((call(new, "status")[1] or {}).get("committee") or {}).get("role") == "signer")
            stop(numbers[old])
            print(f"Epoch {epoch+4} finalized replacement {step+1} of 6", flush=True)

        # Only three active validators remain. The newest node must vote.
        stop(next(numbers[k] for k in expected if numbers[k] != new))
        assert call(new, "events", event(2).read_bytes())[0] == 202
        peer = next(numbers[k] for k in expected if numbers[k] in processes and numbers[k] != new)
        proof = wait(lambda: receipt(peer, 2))
        verify(2, proof)
        assert proof["outcome"]["decision"] == {"accepted": {"sequence": 2}}
        assert 24 * length <= proof["headers"][0]["height"] < 25 * length
        print("Newcomer finalized with a disjoint roster under the original group key", flush=True)

    def replace_lost_voter(rank):
        """Simulate a permanent loss before nomination. Never access the retired signer again."""
        from check_commonware_replacement import check_replacement
        from commonware_benchmark import peer_counts
        from commonware_host import ledger_digests, ordered_digest
        from commonware_soak import binary_digest, ms, write_report

        evidence = replacement_evidence or root / "proofs-of-replacement"
        evidence.mkdir(mode=0o700)
        public = evidence / "committee.json"
        public.write_bytes(genesis.read_bytes())
        pin = binary_digest(public)
        manifest = json.loads(public.read_bytes())
        first = sorted(manifest["validators"])
        lost = first[rank]
        numbers = {k: int(addr.rsplit(":", 1)[1]) - base for k, addr in manifest["validators"].items()}
        numbers[manifest["rotation"]["standby"]] = 4
        retired = numbers[lost]
        survivors = [numbers[k] for k in first if k != lost]
        lead = survivors[0]
        print(f"Bootstrap committee SHA256 {pin}, retiring rank {rank} on node {retired}", flush=True)

        def save_receipt(i, n):
            proof = wait(lambda: receipt(i, n), timeout=75)
            verify(n, proof)
            assert proof["outcome"]["decision"] == {"accepted": {"sequence": 1 + n // 2}}
            (evidence / f"event-{n}.json").write_bytes(event(n).read_bytes())
            write_report(evidence / f"receipt-{n}.json", proof)
            return proof

        def submit_with_quorum(i, n, epoch, voters):
            request = replication_request(i, n)
            assert request["epoch"] == epoch
            wire = json.dumps(request).encode()

            def submit():
                code, body = call(i, "replicate", wire, timeout=8)
                if code == 503:
                    # The write may have committed. Keep the same challenge,
                    # epoch and event, and require the original proof.
                    assert call(i, "status")[1]["votingEpoch"] == epoch, "admission expired"
                    return False
                assert code == 202, (code, body)
                assert verify_replication(request, body) == voters
                return True

            wait(submit, timeout=20)
            write_report(evidence / f"request-{n}.json", request)
            (evidence / f"ack-{n}.json").write_bytes((work / "replication.json").read_bytes())
            return save_receipt(i, n)

        def boundary(epoch):
            def certified():
                code, proof = call(lead, f"epochs/{epoch}")
                return proof if code == 200 else None

            path = evidence / f"epoch-{epoch}.json"
            write_report(path, wait(certified, timeout=160))
            return execute([BIN, "verify-epoch", genesis, str(epoch), path])

        wait(lambda: all(call(i, "ready")[0] == 200 for i in processes), timeout=75)
        assert call(retired, "events", event(0).read_bytes())[0] == 202
        proofs = {0: save_receipt(retired, 0)}
        started = time.monotonic()
        stop(retired)
        unavailable.add(retired)
        # Only the locally created test cluster is touched. Disable new sessions
        # before checking that all the dead process's existing sessions closed.
        query(lead, f"ALTER DATABASE {names[retired]} ALLOW_CONNECTIONS false")

        def fenced():
            return query(lead, f"""SELECT NOT datallowconn AND NOT EXISTS (
                SELECT FROM pg_stat_activity WHERE datname='{names[retired]}')
                FROM pg_database WHERE datname='{names[retired]}'""") == "t"

        wait(fenced)
        isolated = root / "lost"
        isolated.mkdir(mode=0o700)
        paths = [identity(retired), keys(retired), work / str(retired)]
        for path in paths:
            path.rename(isolated / path.name)
        assert call(retired, "head")[0] == 0
        print("Lost voter offline with database disabled, signing keys and vote journal detached", flush=True)
        proofs[2] = submit_with_quorum(lead, 2, 0, set(first) - {lost})
        continued = time.monotonic()

        directory = root / "nominee"
        ballot = execute([BIN, "nominate", genesis, "0", lost, peers[5], directory])
        newcomer = ballot["request"]["candidate"]
        numbers[newcomer] = 5
        (directory / "identity.key").rename(identity(5))
        path = directory / "change.json"
        for i in survivors:
            path.write_text(json.dumps(ballot))
            ballot = execute([BIN, "approve-change", genesis, identity(i), path])
            if len(ballot["approvals"]) == 2:
                assert call(lead, "membership", json.dumps(ballot).encode())[0] == 422
        assert call(lead, "membership", json.dumps(ballot).encode()) == (
            202, {"boundaryEpoch": 1, "activationEpoch": 4, "status": "pending"})
        assert boundary(1)["change"] == ballot
        approved = time.monotonic()
        subprocess.run([BIN, "join-admitted", genesis, identity(5), "1", evidence / "epoch-1.json", work / "5"],
                       env=validator_env(5), check=True)
        subprocess.run([PG / "createdb", names[5]], env=pg_env, check=True)
        wait(lambda: call(lead, "head")[1]["height"] >= length + 2)
        archive = evidence / "before.ves"
        tip = execute([BIN, "snapshot", genesis, addresses[lead], archive], validator_env(lead))
        assert length <= tip["height"] < 2 * length - 1, tip
        assert execute([BIN, "restore", genesis, archive], validator_env(5)) == tip
        start(5)

        def observing():
            code, body = call(5, "status")
            if code != 200 or not body.get("committee"):
                return False
            assert body["restoredHeight"] == tip["height"]
            return body["committee"]["role"] == "observer"

        wait(observing)
        print(f"Survivors certified admission and restored a new observer at height {tip['height']}", flush=True)

        signing_epoch = 5 if rank == 3 else 4
        for epoch in range(2, signing_epoch + 1):
            record = boundary(epoch)
            assert record["outcome"] == "success", record
            assert (newcomer in record["validators"]) == (epoch == signing_epoch), record
            print(f"Verified epoch {epoch} under the original group key", flush=True)

        def signing():
            code, body = call(5, "status")
            if code != 200 or not body.get("committee"):
                return False
            return body["committee"]["epoch"] == signing_epoch and body["committee"]["role"] == "signer"

        wait(signing)
        installed = time.monotonic()
        stop(5)
        start(5)
        wait(lambda: signing() and call(5, "ready")[0] == 200)
        assert call(5, "events", event(0).read_bytes())[0] == 200
        voters = set(record["validators"])
        assert lost not in voters and newcomer in voters and len(voters) == 4

        def connected():
            with client.open(f"http://{addresses[5]}/metrics", timeout=5) as response:
                metrics = response.read().decode()
            peers = peer_counts([newcomer, *sorted(voters - {newcomer})], 0, metrics)
            return peers["connected"] == 3 and call(5, "head")[1]["height"] >= signing_epoch * length + 1

        wait(connected, timeout=25)
        paused = next(k for k in first if k in voters)
        stop(numbers[paused])
        # The new identity must sign and vote. Only two other signers are live.
        proofs[4] = submit_with_quorum(5, 4, signing_epoch, voters - {paused})
        assert signing_epoch * length <= proofs[4]["headers"][0]["height"] < (signing_epoch + 1) * length
        finalized = time.monotonic()
        start(numbers[paused])
        print("Restarted replacement supplied the third signature and finalized a fresh update", flush=True)

        def caught_up():
            return all(receipt(i, 4) is not None for i in processes)

        wait(caught_up, timeout=100)
        for i in processes:
            for n, original in proofs.items():
                current = receipt(i, n)
                verify(n, current)
                assert current["outcome"] == original["outcome"]
                assert current["headers"][0] == original["headers"][0]
        final = evidence / "after.ves"
        tip = execute([BIN, "snapshot", genesis, addresses[5], final], validator_env(5))
        # Rebuild the ledger on an empty database without creating a signer.
        names.append("audit")
        audit = len(names) - 1
        subprocess.run([PG / "createdb", names[audit]], env=pg_env, check=True)
        assert execute([BIN, "restore", genesis, final], validator_env(audit)) == tip
        height = tip["height"]
        wait(lambda: all(call(i, "head")[1]["height"] >= height for i in processes))
        outcomes = [(p["headers"][0]["height"], 0, p["outcome"]["event_id"], p["outcome"]["tenant_id"],
                     p["outcome"]["store_id"], p["outcome"]["decision"]) for p in proofs.values()]
        effects = [(t, s, d["accepted"]["sequence"], e) for _, _, e, t, s, d in outcomes]
        expected = dict(orderedDecisionsSha256=ordered_digest(outcomes), acceptedEventsSha256=ordered_digest(effects))
        histories = set()
        assert set(processes) == set(range(6)) - {retired}
        for i in [*processes, audit]:
            assert ledger_digests(lambda sql: query(i, sql)) == expected
            assert query(i, "SELECT COUNT(*) FROM ves_consensus_pending") == "0"
            history = query(i, "SELECT encode(digest,'hex') FROM ves_consensus_blocks "
                               f"WHERE height <= {height} ORDER BY height")
            assert len(history.splitlines()) == height + 1
            histories.add(history)
        assert len(histories) == 1 and fenced() and not any(p.exists() for p in paths)
        result = check_replacement(evidence, BIN, pin, rank)
        result.update(binarySha256=binary_digest(BIN), topology="loopback", simplexProfile=simplex_profile,
                      liveReplicas=len(processes), restoredDatabases=1, **expected,
                      survivorReceiptMs=ms(continued - started), admissionMs=ms(approved - started),
                      replacementSigningMs=ms(installed - started), replacementReceiptMs=ms(finalized - started))
        write_report(evidence / "result.json", result)
        print(json.dumps(result), flush=True)

    def admit_validator():
        manifest = json.loads(genesis.read_bytes())
        first = sorted(manifest["validators"])
        numbers = {key: int(addr.rsplit(":", 1)[1]) - base
                   for key, addr in manifest["validators"].items()}
        code, plan = call(0, "membership")
        assert code == 200 and plan["votingEpoch"] == 0 and plan["voters"] == first
        assert plan["threshold"] == 3 and plan["roster"] == first + [manifest["rotation"]["standby"]]
        candidate = root / "applicant"
        change = execute([BIN, "nominate", genesis, "0", first[0],
                          f"127.0.0.1:{base+5}", candidate])
        identity = change["request"]["candidate"]
        assert identity not in first and identity != manifest["rotation"]["standby"]
        (candidate / "identity.key").rename(work / "5.key")
        ballot = candidate / "change.json"

        def approve(i, proposal):
            ballot.write_text(json.dumps(proposal))
            return execute([BIN, "approve-change", genesis, work / f"{i}.key", ballot])

        def submit(proposal, expected=422):
            code, result = call(4, "membership", json.dumps(proposal).encode())
            assert code == expected, (code, result)
            return result

        change = approve(0, change)
        change = approve(1, change)
        submit(change)
        submit(approve(4, change))
        change = approve(2, change)
        ballot.write_text(json.dumps(change))
        execute([BIN, "approve-change", genesis, work / "2.key", ballot], valid=False)
        submit(dict(change, request=dict(change["request"], address=f"127.0.0.1:{base+6}")))
        submit(dict(change, consent="ab" * 64))
        submit(dict(change, request=dict(change["request"], network="aa" * 32)))
        assert submit(change, 202) == {"boundaryEpoch": 1, "activationEpoch": 4, "status": "pending"}
        submit(change, 202)
        submit(approve(3, change), 409)
        pending = "SELECT COUNT(*) FROM ves_consensus_pending_change"
        wait(lambda: all(call(i, "status")[1]["pendingChange"] for i in processes))
        assert call(0, "events", event(0).read_bytes())[0] == 202
        verify(0, wait(lambda: receipt(4, 0)))
        wait(lambda: all(call(i, "head")[1]["height"] >= 2 for i in processes))
        for i in list(processes):
            stop(i)
            assert query(i, pending) == "1"
        for i in range(5):
            start(i)
        wait(lambda: all((call(i, "status")[1] or {}).get("pendingChange") == change["request"]
                         for i in processes))
        print("Quorum approved a new identity and the ballot survived a full restart", flush=True)

        def boundary(i, epoch):
            proof = wait(lambda: call(i, f"epochs/{epoch}")[1]
                         if (call(i, "head")[1] or {}).get("height", 0) >= epoch * length else None,
                         timeout=100)
            path = work / f"boundary-{epoch}.json"
            path.write_text(json.dumps(proof))
            return execute([BIN, "verify-epoch", genesis, str(epoch), path]), path

        record, path = boundary(0, 1)
        assert record["change"] == change and identity not in record["nextPlayers"], record
        wait(lambda: all(call(i, "status")[1]["lastChange"] == change["request"] for i in processes))
        assert all(query(i, pending) == "0" for i in processes)
        plan = call(0, "membership")[1]
        assert plan["nextEligibleEpoch"] == 4 and plan["pendingChange"] is None
        assert identity not in plan["roster"] and plan["lastChange"] == change["request"]
        submit(change)
        join = [BIN, "join-admitted", genesis, work / "5.key", "1", path, work / "5"]
        execute(join[:3] + [work / "4.key"] + join[4:], validator_env(5), valid=False)
        execute(join[:4] + ["2"] + join[5:], validator_env(5), valid=False)
        invalid = json.loads(path.read_bytes())
        invalid["events_hash"][0] ^= 1
        forged = work / "invalid-admission.json"
        forged.write_text(json.dumps(invalid))
        execute(join[:5] + [forged, work / "5"], validator_env(5), valid=False)
        assert not (work / "5").exists()
        subprocess.run(join, env=validator_env(5), check=True)
        subprocess.run([PG / "createdb", "node5"], env=pg_env, check=True)
        print("Finalized admission verified against the original group key", flush=True)
        if sync_admitted:
            first_height = sync_admitted * length
            wait(lambda: call(0, "head")[1]["height"] >= first_height + 2)
            archive = root / "observer.ves"
            tip = execute([BIN, "snapshot", genesis, f"127.0.0.1:{base+nodes}", archive],
                          validator_env(0))
            assert first_height <= tip["height"] < first_height + length - 1, tip
            assert execute([BIN, "restore", genesis, archive], validator_env(5)) == tip
        start(5)
        if sync_admitted:
            def observing():
                committee = (call(5, "status")[1] or {}).get("committee") or {}
                return committee.get("epoch") == sync_admitted and committee.get("role") == "observer"

            wait(observing)
            if sync_admitted == 1:
                # Before the next-player announcement nobody dials this node.
                wait(lambda: (work / "5/journal/epochs_consensus_1").is_dir())
            else:
                wait(lambda: call(5, "head")[1]["height"] > tip["height"])
            assert call(5, "status")[1]["restoredHeight"] == tip["height"]
            stop(5)
            start(5)
            wait(observing)
            print(f"Observer resumed from a certified archive at height {tip['height']}", flush=True)
        record, _ = boundary(0, 2)
        assert identity in record["nextPlayers"] and identity not in record["validators"], record
        early = wait(lambda: receipt(5, 0), timeout=70)
        verify(0, early)
        if sync_admitted:
            # No earlier protocol blocks or certificates were downloaded.
            assert early["headers"][-1]["height"] == tip["height"]
        else:
            print("Newcomer caught up from genesis as a non-voting peer", flush=True)
        record, _ = boundary(0, 3)
        assert identity in record["players"] and identity not in record["validators"], record
        record, _ = boundary(5, 4)
        expected = sorted([identity, first[1], first[2], manifest["rotation"]["standby"]])
        assert record["validators"] == expected and record["outcome"] == "success", record
        assert call(5, "status")[1]["committee"]["role"] == "signer"
        verify_epoch(5, 4, expected, "success")
        print("Distributed resharing replaced the old slot at epoch four", flush=True)

        # A fresh restart must not depend on the request waiting in memory.
        wait(lambda: call(5, "head")[1]["height"] >= 4 * length + 2)
        code, checkpoint = call(5, "checkpoint", b"")
        assert code == 200 and checkpoint["height"] >= 4 * length
        stop(5)
        if sync_admitted:
            # A valid local checkpoint skips this old boundary during replay.
            # Changing a byte of its parent hash must still prevent startup.
            # Recompute the local digest as well, to exercise the separately
            # pinned observer boundary after the storage integrity check.
            changed = "set_byte(block,40,get_byte(block,40)#1)"
            def flip_parent():
                query(5, f"UPDATE ves_consensus_blocks SET block={changed}, "
                         f"digest=sha256('STATESET_VES_BLOCK_V1'::bytea || substring({changed} FROM 1 FOR 180)) "
                         f"WHERE height={first_height - 1}")
            flip_parent()
            execute([BIN, "run", genesis, work / "5.key", work / "5", f"127.0.0.1:{base+nodes+5}"],
                    validator_env(5), valid=False, reason=b"observer epoch boundary changed")
            flip_parent()
        start(5)
        wait(lambda: ((call(5, "status")[1] or {}).get("committee") or {}).get("role") == "signer")
        status = call(5, "status")[1]
        assert status["loadedCheckpointHeight"] == checkpoint["height"]
        assert status["lastChange"] == change["request"]
        plan = call(5, "membership")[1]
        assert plan["roster"] == [identity] + first[1:] + [manifest["rotation"]["standby"]]
        assert plan["voters"] == expected and plan["votingEpoch"] == 4
        # A former voter cannot authorize a subsequent change.
        proposal = execute([BIN, "nominate", genesis, "4", first[2],
                            f"127.0.0.1:{base-1}",
                            root / "another"])
        for voter in (numbers[first[0]], numbers[first[2]], 5):
            proposal = approve(voter, proposal)
        submit(proposal)
        stop(numbers[first[0]])
        stop(numbers[first[1]])
        assert call(5, "events", event(2).read_bytes())[0] == 202
        proof = wait(lambda: receipt(4, 2))
        verify(2, proof)
        assert proof["outcome"]["decision"] == {"accepted": {"sequence": 2}}
        assert 4 * length <= proof["headers"][0]["height"] < 5 * length
        req = replication_request(5, 2)
        assert req["epoch"] == 4
        assert replicate(5, req) == set(expected) - {first[1]}
        print("Verified the admitted validator's replication signature against the epoch boundary", flush=True)
        archive = work / "membership.ves"
        tip = execute([BIN, "snapshot", genesis, f"127.0.0.1:{base+nodes+5}", archive],
                      dict(pg_env, DATABASE_URL=database(5)))
        assert execute([BIN, "verify-snapshot", genesis, archive]) == tip
        print("Restarted newcomer supplied the third vote and verified cross-roster history", flush=True)
        if sync_admitted:
            stop(5)
            (work / "5/journal").rename(root / "saved-votes")
            execute([BIN, "run", genesis, work / "5.key", work / "5", f"127.0.0.1:{base+nodes+5}"],
                    validator_env(5), valid=False, reason=b"missing vote journal")
            print("An active validator cannot reuse its observer archive to replace lost votes", flush=True)

    def check_failed_round():
        original = sorted(json.loads(genesis.read_bytes())["validators"])

        def carried():
            for i in processes:
                committee = (call(i, "status")[1] or {}).get("committee")
                if not committee or committee["epoch"] < 1:
                    return False
                assert committee["validators"] == original and committee["role"] == "signer"
            return True

        wait(carried, timeout=90)
        node = next(iter(processes))
        verify_epoch(node, 1, original, "failure")
        # All three remaining voters are required. Restart one of them
        # and require its carried share to participate after recovery.
        wait(lambda: call(node, "head")[1]["height"] >= length + 1)
        stop(node)
        assert (keys(node) / "reshare-share-1.key").is_file()
        start(node)
        wait(lambda: call(node, "status")[0] == 200)
        wait(carried)
        stale = work / "before-reshare.json"
        proofs = work / "after-reshare"
        subprocess.run([BIN, "prepare-request", genesis, "0", stale, event(0)], check=True)
        limit = ["--through-epoch", "4"]
        result = execute([BIN, "submit", genesis, stale, proofs, "20", *limit,
                          f"127.0.0.1:{base+nodes+node}"])
        assert result == execute([BIN, "verify-submission", genesis, stale, proofs, *limit])
        assert result["replicationEpoch"] >= 1
        assert set(json.loads((proofs / "replication.json").read_bytes())["signatures"]) <= set(original)
        for i in processes:
            proof = wait(lambda: receipt(i, 0))
            verify(0, proof)
            assert proof["headers"][0]["height"] >= length
        req = replication_request(node, 0)
        assert req["epoch"] >= 1
        assert replicate(node, req) <= set(original)
        print("Failed reshare carried the previous committee forward and finalized new work", flush=True)

    def rotate_committee():
        manifest = json.loads(genesis.read_bytes())
        roster = sorted(manifest["validators"]) + [manifest["rotation"]["standby"]]
        numbers = {key: int(addr.rsplit(":", 1)[1]) - base
                   for key, addr in manifest["validators"].items()}
        numbers[roster[-1]] = 4

        def entered(epoch):
            expected = sorted((roster + roster)[epoch:epoch + 4])
            for key, node in numbers.items():
                status, data = call(node, "status")
                if status != 200 or not data.get("committee"):
                    return False
                actual = data["committee"]
                if actual["epoch"] < epoch:
                    return False
                assert actual["epoch"] == epoch and actual["validators"] == expected, actual
                assert actual["role"] == ("signer" if key in expected else "observer"), actual
            return True

        wait(lambda: entered(0))
        assert call(4, "membership")[0] == 404
        assert call(4, "epochs/0")[0] == 400
        assert call(4, "epochs/1")[0] == 404
        assert call(0, "events", event(0).read_bytes())[0] == 202
        first = wait(lambda: receipt(4, 0))
        verify(0, first)
        assert first["headers"][0]["height"] < length
        print("Standby verified epoch-zero finality without a voting share", flush=True)
        wait(lambda: entered(1), timeout=85)
        verify_epoch(4, 1, roster[1:], "success")
        # Lose the outgoing member and one active signer. The new signer
        # must contribute to a 3/4 finalization.
        outgoing, paused = numbers[roster[0]], numbers[roster[1]]
        replicate(outgoing, replication_request(outgoing, 2), 422)
        stop(outgoing)
        stop(paused)
        req = replication_request(4, 2)
        assert req["epoch"] == 1
        assert replicate(4, req) == set(roster[2:])
        # Preserve the signed admission but simulate a client which missed
        # the final receipt and stayed offline through a committee rotation.
        proofs = work / "epoch-one-proofs"
        proofs.mkdir(mode=0o700)
        (work / "replication.json").rename(proofs / "replication.json")
        original = work / "request.json"
        print("Only the three available voters from the certified new epoch signed the admission", flush=True)
        second = wait(lambda: receipt(4, 2))
        verify(2, second)
        assert length <= second["headers"][0]["height"] < 2 * length
        verify(0, receipt(4, 0))
        print("Incoming signer supplied the third vote under the original group key", flush=True)
        start(outgoing)
        start(paused)
        wait(lambda: all(call(i, "status")[0] == 200 for i in processes))
        wait(lambda: entered(2), timeout=100)
        verify_epoch(4, 2, (roster + roster)[2:6], "success")
        assert call(4, "replicate", original.read_bytes())[0] == 422
        result = execute([BIN, "submit", genesis, original, proofs, "10", f"127.0.0.1:{base+nodes+4}"])
        assert result == execute([BIN, "verify-submission", genesis, original, proofs])
        assert result["events"][0]["decision"] == {"accepted": {"sequence": 2}}
        print("Resumed from epoch one's admission in epoch two without another write", flush=True)
        assert call(outgoing, "events", event(4).read_bytes())[0] == 202
        roots = set()
        for i in processes:
            proof = wait(lambda: receipt(i, 4))
            verify(4, proof)
            assert proof["headers"][0]["height"] >= 2 * length
            roots.add(tuple(proof["headers"][0]["state_root"]))
            verify(0, receipt(i, 0))
            verify(2, receipt(i, 2))
        assert len(roots) == 1
        archive = work / "epochs.ves"
        tip = execute([BIN, "snapshot", genesis, f"127.0.0.1:{base+nodes}", archive],
                      dict(pg_env, DATABASE_URL=database(0)))
        assert execute([BIN, "verify-snapshot", genesis, archive]) == tip
        wait(lambda: all(call(i, "head")[1]["height"] >= 2 * length + 2 for i in processes))
        for node in processes:
            state = work / str(node)
            assert not list((state / "secrets").glob("*"))
            assert not list(keys(node).glob("bootstrap-*"))
            assert not list(keys(node).glob("reshare-*-0.key"))
            assert not list(keys(node).glob("reshare-dealing-0-*"))
            live = state / "reshare-secrets"
            assert not (live / "share-0").exists() and not (live / "seed-0").exists()
            assert not list(live.glob("dealing-0-*"))
            for epoch in (1, 2):
                assert (live / f"seed-{epoch}").read_bytes().startswith(b"VESDKG01")
                assert (keys(node) / f"reshare-seed-{epoch}.key").is_file()
            assert (state / "journal/epochs_consensus_0").is_dir()
        # An original signer must restart from its new share without any
        # bootstrap or epoch-zero material. Check missing and swapped vaults.
        stop(outgoing)
        command = [BIN, "run", genesis, work / f"{outgoing}.key", work / str(outgoing),
                   f"127.0.0.1:{base+nodes+outgoing}"]
        env = validator_env(outgoing)
        env.pop("VES_EPOCH_KEYS_DIR")
        execute(command, env, valid=False, reason=b"VES_EPOCH_KEYS_DIR")
        env["VES_EPOCH_KEYS_DIR"] = str(keys(4))
        execute(command, env, valid=False, reason=b"invalid vault signature")
        share = work / str(outgoing) / "reshare-secrets/share-2"
        original = share.read_bytes()
        share.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
        execute(command, validator_env(outgoing), valid=False, reason=b"authentication failed")
        share.write_bytes(original)
        # Losing both halves cannot silently demote the validator to a
        # non-signing member or trigger a fresh secret.
        key_file = keys(outgoing) / "reshare-share-2.key"
        share.rename(root / "saved-share")
        key_file.rename(root / "saved-key")
        execute(command, validator_env(outgoing), valid=False, reason=b"missing protected DKG record")
        assert not share.exists() and not key_file.exists()
        (root / "saved-share").rename(share)
        (root / "saved-key").rename(key_file)
        pruned = execute([BIN, "prune-history", genesis, archive, "--keep-recent", "2"], validator_env(outgoing))
        assert pruned["archivedThrough"] >= length - 1
        recovery_flags[outgoing] = ["--history-archive", archive]
        start(outgoing)
        wait(lambda: entered(2))
        verify(0, receipt(outgoing, 0))
        verify_epoch(outgoing, 1, roster[1:], "success")
        print("Verified a committee handoff from an archived epoch boundary", flush=True)
        print("Original signer restarted after retirement and rejected missing or corrupt key material", flush=True)
        stop(4)
        directory = work / "4"
        for state in [directory / "journal/epochs_consensus_2", directory / "reshare-secrets/seed-2",
                      keys(4) / "reshare-share-2.key"]:
            saved = root / state.name
            state.rename(saved)
            start(4)
            assert processes[4].wait(timeout=15) != 0
            processes.pop(4)
            assert not state.exists()
            saved.rename(state)
        # With the standby still offline, epoch 2 needs the recovered
        # founding validator's new share for a quorum.
        assert call(outgoing, "events", event(5).read_bytes())[0] == 202
        final = wait(lambda: receipt(outgoing, 5))
        verify(5, final)
        assert 2 * length <= final["headers"][0]["height"] < 3 * length
        assert final["outcome"]["decision"] == {"accepted": {"sequence": 4}}, final["outcome"]
        start(4)
        verify(5, wait(lambda: receipt(4, 5)))
        verify_epoch(4, 1, roster[1:], "success")
        print("Verified two live rotations, epoch proofs, journal safeguards and cross-epoch history", flush=True)

    def recover_share():
        # Back up two independent participants online. Stop node 3 and
        # simulate losing only its BLS share. No peer secrets are combined.
        directory = work / "3"
        share = directory / "secrets" / "share-0"
        backup = work / "share-3.json"
        other = work / "share-2.json"
        key_dir = root / "offline-3"
        key = key_dir / "recovery.key"
        public = key_dir / "recovery.pub"
        for number, dest in [(2, other), (3, backup)]:
            keys = root / f"offline-{number}"
            recipient = subprocess.check_output([BIN, "recovery-keygen", keys], text=True).strip()
            assert (keys / "recovery.key").stat().st_mode & 0o077 == 0
            cmd = [BIN, "backup-share", genesis, work / f"{number}.key",
                   work / str(number), keys / "recovery.pub", dest]
            binding = execute(cmd)
            assert binding["recipient"] == recipient
            assert binding["validator"] in json.loads(genesis.read_bytes())["validators"]
            assert binding["network"] == call(number, "status")[1]["network"]
            assert binding["minimum_vote_view"] > 0
            assert dest.stat().st_mode & 0o077 == 0
            assert execute([BIN, "verify-share-backup", genesis,
                            keys / "recovery.key", dest]) == binding
            execute(cmd, valid=False)
        restore = [BIN, "restore-share", genesis, work / "3.key", directory, key, backup]
        execute(restore, valid=False, reason=b"directory is in use")
        execute([BIN, "verify-share-backup", genesis, public, backup], valid=False)
        wrong = work / "other-network.json"
        changed = json.loads(genesis.read_bytes())
        changed["chain_id"] += "-foreign"
        wrong.write_text(json.dumps(changed))
        execute([BIN, "verify-share-backup", wrong, key, backup], valid=False, reason=b"wrong network")
        execute([BIN, "backup-share", genesis, work / "3.key", directory, key,
                 work / "bad-recipient.json"], valid=False, reason=b"expected recovery public key")
        execute([BIN, "verify-share-backup", genesis, root / "offline-2/recovery.key", backup],
                valid=False, reason=b"wrong recovery key")
        damaged = work / "modified-backup.json"
        bad = json.loads(backup.read_bytes())
        encrypted = bad["envelope"]["ciphertext"]
        bad["envelope"]["ciphertext"] = ("01" if encrypted[:2] == "00" else "00") + encrypted[2:]
        damaged.write_text(json.dumps(bad))
        stop(3)

        def journal_hashes():
            return {p.relative_to(directory): hashlib.sha256(p.read_bytes()).digest()
                    for p in (directory / "journal").rglob("*") if p.is_file()}

        before = journal_hashes()
        assert before
        execute(restore, valid=False, reason=b"already exists")
        original = root / "previous-secrets" / "share-0"
        share.parent.rename(original.parent)
        execute(restore[:-1] + [damaged], valid=False, reason=b"invalid backup signature")
        execute(restore[:-2] + [root / "offline-2/recovery.key", other],
                valid=False, reason=b"another validator")
        votes = directory / "journal" / "votes"
        votes.rename(root / "kept-votes")
        execute(restore, valid=False, reason=b"missing vote journal")
        votes.mkdir()
        execute(restore, valid=False, reason=b"no recorded votes")
        (votes / "unrelated").write_bytes(b"not a vote")
        execute(restore, valid=False, reason=b"invalid vote section")
        votes.rename(root / "unrelated-files")
        votes.mkdir()
        assert binding["minimum_vote_view"] > 1
        oldest = min((root / "kept-votes").iterdir())
        (votes / "0000000000000001").write_bytes(oldest.read_bytes())
        execute(restore, valid=False, reason=b"predates this backup")
        votes.rename(root / "stale-votes")
        (root / "kept-votes").rename(votes)
        assert not share.parent.exists()
        # A symlink must never redirect a recovered secret to another path.
        share.parent.symlink_to(root, target_is_directory=True)
        execute(restore, valid=False, reason=b"invalid secrets directory")
        share.parent.rename(root / "rejected-link")
        assert not (root / "share-0").exists()
        assert execute(restore) == binding
        assert share.parent.stat().st_mode & 0o077 == 0
        assert list(share.parent.iterdir()) == [share]
        assert share.read_bytes() == original.read_bytes()
        assert share.stat().st_mode & 0o077 == 0
        assert journal_hashes() == before
        print("Recovered the encrypted BLS share and preserved the complete vote journal", flush=True)

    def rebuild_database():
        # Node 3 is offline. Preserve its journal and old database throughout.
        archive = work / "finalized.ves"
        damaged = work / "bad.ves"
        source = dict(pg_env, DATABASE_URL=database(0))
        export = [BIN, "snapshot", genesis, f"127.0.0.1:{base+nodes}", archive]
        offline = [BIN, "verify-snapshot", genesis, archive]
        restore = [BIN, "restore", genesis, archive]

        wait(lambda: call(0, "finality")[0] == 200)
        tip = execute(export, source)
        assert archive.stat().st_mode & 0o077 == 0
        raw = archive.read_bytes()
        assert execute(offline) == tip
        execute(export, source, valid=False)
        assert raw == archive.read_bytes()
        wrong = work / "foreign.json"
        committee = json.loads(genesis.read_bytes())
        committee["chain_id"] += "-other"
        wrong.write_text(json.dumps(committee))
        execute([BIN, "verify-snapshot", wrong, archive], valid=False)
        offset = 12 + int.from_bytes(raw[8:12], "big")
        bad_parent = bytearray(raw)
        # Skip the block frame length, network ID and height.
        bad_parent[offset + 4 + 32 + 8] ^= 1
        bad_signature = bytearray(raw)
        index = raw.index(b'"certificate":"') + len(b'"certificate":"')
        bad_signature[index] = ord("a" if raw[index] != ord("a") else "b")
        for data in (raw[:-1], raw + b"x", raw[:8] + b"\xff" * 4,
                     raw[:offset] + b"\xff" * 4, bad_parent, bad_signature,
                     raw[:-1] + bytes([raw[-1] ^ 1])):
            damaged.write_bytes(data)
            execute(offline[:-1] + [damaged], valid=False)

        execute(restore, dict(pg_env, DATABASE_URL=database(3)), valid=False)
        names[3] = "recovered3"
        subprocess.run([PG / "createdb", names[3]], env=pg_env, check=True)
        target = dict(pg_env, DATABASE_URL=database(3))
        execute(restore[:-1] + [damaged], target, valid=False)
        assert query(3, "SELECT to_regclass('ves_consensus_blocks') IS NULL") == "t"
        assert execute(restore, target) == tip
        assert query(3, "SELECT COUNT(*) FROM ves_consensus_outcomes") == "5"
        assert query(3, "SELECT COUNT(*) FROM ves_consensus_pending") == "0"
        print("Rebuilt a fresh database from certified history and rejected corrupt archives", flush=True)
        # Exercise automatic recovery independently of the manual restore.
        # A newer signed header alone cannot authorize a truncated body.
        def next_snapshot(path, previous):
            def advanced():
                code, finality = call(0, "finality")
                return code == 200 and finality["header"]["height"] > previous["height"]

            wait(advanced)
            snapshot = execute(export[:-1] + [path], source)
            assert snapshot["height"] > previous["height"]
            return snapshot

        recent = work / "newest-valid.ves"
        chosen = next_snapshot(recent, tip)
        later = work / "truncated.ves"
        newer = next_snapshot(later, chosen)
        later.write_bytes(later.read_bytes()[:-1])
        names[3] = "automatic3"
        subprocess.run([PG / "createdb", names[3]], env=pg_env, check=True)
        run = on_host(3, "run", genesis, identity(3), work / "3", addresses[3])
        candidates = ["--recover-from", archive, "--recover-from", later, "--recover-from", recent]
        execute([*run, *candidates, "--min-recovery-height", str(newer["height"])],
                validator_env(3), valid=False, reason=b"no valid certified archive")
        execute([*run, "--recover-from", damaged], validator_env(3), valid=False,
                reason=b"no valid certified archive")
        assert query(3, "SELECT to_regclass('ves_consensus_blocks') IS NULL") == "t"
        recovery_flags[3] = [*candidates, "--min-recovery-height", str(tip["height"])]
        print("Rejected corrupt and stale recovery sources before initializing PostgreSQL", flush=True)
        return chosen["height"]

    def verify(n, proof, valid=True):
        path = work / "proof.json"
        path.write_text(json.dumps(proof))
        check = subprocess.run([BIN, "verify", genesis, event(n), path], capture_output=True)
        assert (check.returncode == 0) == valid, check.stderr

    def prune_voter_one():
        # Voter 1 has a damaged checkpoint. Replay must cross both cold and
        # hot storage before this voter can join the next three-voter quorum.
        archive = work / "newest-valid.ves"
        target = validator_env(1)
        prune = [BIN, "prune-history", genesis, archive, "--keep-recent", "1"]
        execute(prune, validator_env(0), valid=False, reason=b"already in use")
        execute(prune[:-1] + ["0"], target, valid=False)
        execute([*prune[:3], work / "truncated.ves", *prune[4:]], target, valid=False)
        plan = execute([*prune, "--dry-run"], target)
        through = plan["archivedThrough"]
        assert plan["dryRun"] and through == min(plan["databaseHeight"] - 1, plan["certifiedHeight"])
        assert through >= int(query(1, "SELECT MIN(height) FROM ves_consensus_outcomes"))
        assert query(1, "SELECT COUNT(archive_offset) FROM ves_consensus_blocks") == "0"
        assert execute(prune, target) == dict(plan, dryRun=False)
        assert execute(prune, target)["changedBlocks"] == 0
        assert query(1, "SELECT COUNT(*) FROM ves_consensus_blocks WHERE archive_offset IS NOT NULL "
                        "AND octet_length(block)=180") == str(through)
        run = [BIN, "run", genesis, identity(1), work / "1", addresses[1]]
        execute(run, target, valid=False, reason=b"requires --history-archive")
        execute([*run, "--history-archive", work / "truncated.ves"], target, valid=False)
        flags = ["--history-archive", archive]
        query(1, "UPDATE ves_consensus_blocks SET archive_offset=1 WHERE height=1")
        execute([*run, *flags], target, valid=False, reason=b"archive disagrees")
        query(1, "UPDATE ves_consensus_blocks SET archive_offset=0 WHERE height=1")
        recovery_flags[1] = flags
        print(f"Pruned {through} blocks offline and rejected missing, truncated or misindexed history", flush=True)
        return through

    def compare_restores(archive, tip):
        """Replay one certified archive in fresh databases, alternating which build runs first."""
        from statistics import median
        from commonware_soak import binary_digest

        for i in list(processes):
            stop(i)
        # Hash every column except local wall-clock metadata. Keep the signed
        # event timestamps, receipt timestamps and commitment times.
        tables = dict(ves_consensus_blocks=None, ves_consensus_outcomes=None, ves_events=None,
                      ves_sequencer_receipts=None, ves_commitments=None, ves_command_dedupe="created_at",
                      ves_sequence_counters="updated_at", entity_versions="updated_at")

        def projection_digest(i):
            digest = hashlib.sha256()
            for table, local_time in tables.items():
                row = "to_jsonb(t)" + (f" - '{local_time}'" if local_time else "")
                # The live replica continues to finalize empty blocks after export.
                where = f"WHERE height <= {int(tip['height'])}" if table == "ves_consensus_blocks" else ""
                hashes = query(i, f"SELECT encode(sha256(convert_to(({row})::text,'UTF8')),'hex') "
                                  f"FROM {table} t {where} ORDER BY 1")
                digest.update(f"{table}\n{hashes}\n".encode())
            return digest.hexdigest()

        reference = projection_digest(3)
        binaries = dict(baseline=compare_restore, current=BIN)
        results = {k: dict(binarySha256=binary_digest(binary), restoreMs=[]) for k, binary in binaries.items()}
        for pair in range(6):
            for label in (reversed(binaries) if pair % 2 else binaries):
                name = f"restore_{label}_{pair}"
                subprocess.run([PG / "createdb", name], env=pg_env, check=True)
                i = len(names)
                names.append(name)
                env = dict(pg_env, DATABASE_URL=database(i))
                start_time = time.monotonic()
                restored = execute([binaries[label], "restore", genesis, archive], env, timeout=180)
                results[label]["restoreMs"].append(round(1000 * (time.monotonic() - start_time), 3))
                assert restored == tip, f"{label} restored the wrong tip"
                assert projection_digest(i) == reference, f"{label} restored different rows"
        for result in results.values():
            result["medianMs"] = round(median(result["restoreMs"]), 3)
        return dict(archiveSha256=binary_digest(archive), height=tip["height"],
                    projectionSha256=reference, **results)

    def check_index_recovery(result, read_order):
        # After crossing the spill threshold, restore a different voter from
        # a peer archive. Keep the original PostgreSQL database untouched.
        total = result["identicalRowsPerReplica"]
        assert all(index["indexedEvents"] > 0 for index in result["executionIndexByVoter"])
        original = read_order(1)
        stop(3)
        archive = work / "indexed.ves"
        source = dict(pg_env, DATABASE_URL=database(1), VES_VALIDATOR_API_KEYS=str(work / "access/read"),
                      VES_VALIDATOR_API_TLS_DIR=str(tls.client))
        tip = execute([BIN, "snapshot", genesis, addresses[1], archive], source, timeout=180)
        names[3] = "restored_index"
        subprocess.run([PG / "createdb", names[3]], env=pg_env, check=True)
        recovery_flags[3] = ["--recover-from", archive, "--min-recovery-height", str(tip["height"])]
        admin = (work / "access/admin" / f"{addresses[3]}.header").read_text().strip().split(": ", 1)[1]

        def check_restored():
            start(3)
            wait(lambda: call(3, "ready", authorization=admin)[0] == 200, timeout=240)
            code, status = call(3, "status", authorization=admin)
            assert code == 200 and status["restoredHeight"] == tip["height"]
            index = status["executionIndex"]
            assert index["indexedEvents"] > 0 and index["indexedEvents"] + index["bufferedEvents"] == total
            assert read_order(3) == original
            first = json.loads(event(0).read_bytes())["event_id"]
            code, proofs = call(3, f"receipts?ids={first}&waitMs=120", authorization=admin)
            assert code == 200 and len(proofs) == 1
            verify(0, proofs[0])
            assert call(3, "events", event(0).read_bytes(), authorization=admin)[0] == 200
            assert query(3, "SELECT COUNT(*) FROM ves_consensus_pending") == "0"
            return status

        restored = check_restored()["recovery"]
        assert restored["recoveredHeight"] == tip["height"]
        assert 0 <= restored["archiveRestoreMs"] <= restored["startupMs"]
        assert restored["replayedBlocks"] == restored["replayedEvents"] == 0
        code, checkpoint = call(3, "checkpoint", b"", authorization=admin, timeout=60)
        assert code == 200
        stop(3)
        target = validator_env(3)
        through = tip["height"] - 3
        assert through > 16
        head = int(query(3, "SELECT MAX(height) FROM ves_consensus_blocks"))
        prune = [BIN, "prune-history", genesis, archive, "--keep-recent", str(head - through)]
        checksum = (f"SELECT height,encode(sha256(block),'hex') FROM ves_consensus_blocks "
                    f"WHERE height <= {head} ORDER BY height")
        original_hashes = query(3, checksum)
        # A mismatch after a full SQL batch must roll back the entire maintenance transaction.
        flip = ("UPDATE ves_consensus_blocks SET block=set_byte(block,180,get_byte(block,180)#1) "
                f"WHERE height={through}")
        query(3, flip)
        execute(prune, target, valid=False, reason=b"archive disagrees", timeout=180)
        assert query(3, "SELECT COUNT(archive_offset) FROM ves_consensus_blocks") == "0"
        query(3, flip)
        before = int(query(3, "SELECT SUM(octet_length(block)) FROM ves_consensus_blocks"))
        report = execute(prune, target, timeout=180)
        after = int(query(3, "SELECT SUM(octet_length(block)) FROM ves_consensus_blocks"))
        assert report["changedBlocks"] == report["archivedThrough"] == through
        assert report["bodyBytes"] == before - after > 0
        # A signed checkpoint cannot bypass a bad archive or missing body.
        damaged = work / "damaged-history.ves"
        data = bytearray(archive.read_bytes())
        data[12 + int.from_bytes(data[8:12], "big") + 4 + 180] ^= 1
        damaged.write_bytes(data)
        run = on_host(3, "run", genesis, identity(3), work / "3", addresses[3])
        execute([*run, "--history-archive", damaged], target, valid=False)
        flags = ["--history-archive", archive]
        recovery_flags[3].extend(flags)
        status = check_restored()
        assert status["loadedCheckpointHeight"] >= checkpoint["height"]
        assert status["archivedThrough"] == through
        recovery = status["recovery"]
        assert recovery["archiveRestoreMs"] is None and recovery["checkpoint"]["bytes"] > 64
        assert recovery["recoveredHeight"] == head
        assert recovery["replayedBlocks"] == head - status["loadedCheckpointHeight"]
        assert recovery["replayedEvents"] == 0
        print(f"Verified {total} events through archive recovery, pruned checkpoint restart and old replay", flush=True)

        def advanced():
            code, body = call(3, "finality", authorization=admin)
            return code == 200 and body["header"]["height"] > tip["height"] + 2

        wait(advanced)
        newer = work / "reexported.ves"
        export = [BIN, "snapshot", genesis, addresses[3], newer]
        client_env = dict(source, DATABASE_URL=database(3))
        execute(export, client_env, valid=False, reason=b"requires --history-archive")
        assert not newer.exists()
        new_tip = execute([*export, *flags], client_env, timeout=180)
        assert execute([BIN, "verify-snapshot", genesis, newer], timeout=180) == new_tip
        stop(3)
        extended = execute([BIN, "prune-history", genesis, newer, "--keep-recent", "1"], target, timeout=180)
        assert extended["previousThrough"] == through and extended["archivedThrough"] > tip["height"]
        execute([*run, *flags], target, valid=False, reason=b"history archive is too old")
        # The imported certificate now points to an archived block.
        recovery_flags[3] = ["--history-archive", newer]
        assert check_restored()["archivedThrough"] == extended["archivedThrough"]
        stop(3)
        restore = execute([BIN, "rehydrate-history", genesis, newer], target, timeout=180)
        assert restore["archivedThrough"] == 0 and restore["changedBlocks"] == extended["archivedThrough"]
        assert restore["bodyBytes"] == report["bodyBytes"] + extended["bodyBytes"]
        assert query(3, checksum) == original_hashes
        assert query(3, "SELECT COUNT(archive_offset) FROM ves_consensus_blocks") == "0"
        # Include the later blocks covered only by the second snapshot.
        count = restore["changedBlocks"]
        wait(lambda: int(query(1, "SELECT MAX(height) FROM ves_consensus_blocks")) >= count)
        all_restored = ("SELECT height,encode(sha256(block),'hex') FROM ves_consensus_blocks "
                        f"WHERE height BETWEEN 1 AND {count} ORDER BY height")
        hashes = query(3, all_restored)
        assert len(hashes.splitlines()) == count and hashes == query(1, all_restored)
        recovery_flags.pop(3)
        assert check_restored()["archivedThrough"] == 0
        result["historyMaintenance"] = {"prune": report, "extend": extended, "rehydrate": restore,
                                        "rehydratedBlocksSha256": hashlib.sha256(hashes.encode()).hexdigest(),
                                        "originalBlockBytes": before, "remainingBlockBytes": after}
        print(f"Re-exported, extended and rehydrated {restore['changedBlocks']} blocks with matching hashes", flush=True)
        if compare_restore:
            result["restoreComparison"] = compare_restores(newer, new_tip)

    try:
        for i in range(4):
            with open(root / f"{i}.log", "ab") as log:
                processes[i] = subprocess.Popen(
                    on_host(i, "bootstrap", genesis, identity(i), work / str(i)),
                    env=validator_env(i), stdout=log, stderr=log)
        outputs = [work / str(i) / "committee.json" for i in range(4)]
        wait(lambda: all(item.is_file() for item in outputs), timeout=180 if hosts else 80)
        assert len({item.read_bytes() for item in outputs}) == 1
        # The controller must retain the agreed public committee even if
        # the first machine and all its local files disappear.
        genesis = work / "committee.json"
        genesis.write_bytes(outputs[0].read_bytes())
        print("Four nodes agreed on the BLS committee key", flush=True)
        for i in list(processes):
            stop(i)
        if partition:
            from commonware_network import Links
            links = Links(work, json.loads(genesis.read_bytes()), base, nodes)
        if rotate:
            execute([BIN, "join", genesis, identity(0), work / "4"], valid=False)
            for i in range(4):
                files = work / str(i) / "secrets"
                assert all(f.read_bytes().startswith(b"VESDKG01") for f in files.glob("dealing-*"))
                for record in ["share-0", "seed-0"]:
                    assert (files / record).read_bytes().startswith(b"VESDKG01")
                    key = keys(i) / f"bootstrap-{record}.key"
                    assert len(key.read_bytes()) == 32 and key.stat().st_mode & 0o077 == 0
            join = [BIN, "join", genesis, identity(4), work / "4"]
            missing = validator_env(4)
            missing.pop("VES_EPOCH_KEYS_DIR")
            execute(join, missing, valid=False, reason=b"VES_EPOCH_KEYS_DIR")
            assert not (work / "4").exists()
            execute(join, validator_env(0), valid=False)
            assert not (work / "4").exists()
            subprocess.run(join, env=validator_env(4), check=True)
        if api_auth:
            flags = ["--mtls"] if tls else []
            subprocess.run([BIN, "api-keygen", genesis, work / "access", *flags, *addresses], check=True)
            for i, address in enumerate(addresses):
                policies[i] = work / "access" / "policy" / f"{address}.json"
        offline = set(range(5, nodes))
        if failed_round:
            # Two of the four intended players are absent, while the old
            # committee retains three signers and can finalize the boundary.
            previous = json.loads(genesis.read_bytes())["validators"]
            offline = {4, int(previous[sorted(previous)[1]].rsplit(":", 1)[1]) - base}
        for i in range(nodes):
            if i in offline:
                continue
            subprocess.run([PG / "createdb", f"node{i}"], env=pg_env, check=True)
            start(i)
        if soak:
            from commonware_soak import Trial
            trial = Trial(BIN, genesis, work, addresses, tls, processes, query, call, wait, stop, start)
            result = trial.run(soak, simplex_profile, soak_report, peer_profile=peer_profile,
                               compare_restart=compare_restart, compare_receipts=compare_receipts,
                               compare_admission=compare_admission)
            print(json.dumps(result), flush=True)
            return
        if benchmark:
            from commonware_benchmark import measure

            def read_order(i):
                sql = "SELECT sequence_number, event_id FROM ves_events ORDER BY sequence_number"
                return query(i, sql).splitlines()

            result = measure(BIN, genesis, work, addresses, benchmark, tls, read_order, wait, stop,
                             start, pipeline, simplex_profile, hosts=hosts, peer_profile=peer_profile)
            if index_recovery:
                check_index_recovery(result, read_order)
            print(json.dumps(result), flush=True)
            return
        if api_auth and not serve:
            from commonware_access import check_access
            return check_access(BIN, genesis, work, addresses, policies, wait, execute,
                                validator_env, stop, start, rotate, identity, tls, hosts, simplex_profile,
                                peer_profile=peer_profile)
        authorization = {}
        if api_auth:
            for i in processes:
                path = work / "access" / "read" / f"{addresses[i]}.header"
                authorization[i] = path.read_text().strip().split(": ", 1)[1]
        wait(lambda: all(call(i, "head", authorization=authorization.get(i))[0] == 200 for i in processes))
        if stark:
            proof_env = {k: v for k, v in pg_env.items()
                         if not k.startswith(("PAYLOAD_ENCRYPTION_", "VES_PROOF_"))}
            proof_env.update(DATABASE_URL=database(0), PAYLOAD_ENCRYPTION_KEY=os.urandom(32).hex(),
                             VES_PROOF_POLICY_ID="aml.threshold", VES_PROOF_POLICY_PARAMS='{"threshold":10000}',
                             VES_PROOF_POLL_INTERVAL_MS="250", VES_PROOF_RETRY_DELAY_SECS="1")
            with open(root / "prover.log", "ab") as log:
                worker = subprocess.Popen([BIN, "prove", genesis], env=proof_env, stdout=log, stderr=log)
        if serve:
            api = f"{'https' if tls else 'http'}://{addresses[0]}/v1"
            def curl(role):
                header = f" -H '@{work}/access/{role}/{addresses[0]}.header'" if api_auth else ""
                if tls:
                    header += (f" --cacert '{tls.client}/ca.pem' --cert '{tls.client}/cert.pem'"
                               f" --key '{tls.client}/key.pem'")
                return f"curl --noproxy '*' -fsS{header}"

            prefix = f"VES_VALIDATOR_API_KEYS='{work}/access/submit' " if api_auth else ""
            if tls:
                prefix += f"VES_VALIDATOR_API_TLS_DIR='{tls.client}' "
            event_id = json.loads(event(0).read_bytes())["event_id"]
            print(f"Validator APIs on ports {base+nodes} through {base+2*nodes-1}. "
                  "Ctrl+C discards all keys and data.", flush=True)
            print(f"{curl('submit')} -H 'Content-Type: application/json' "
                  f"--data-binary @{event(0)} {api}/events", flush=True)
            print(f"{curl('read')} {api}/receipts/{event_id} -o {work}/proof.json", flush=True)
            print(f"{BIN} verify {genesis} {event(0)} {work}/proof.json", flush=True)
            if not rotate:
                print("For quorum admission and automatic receipt verification, run", flush=True)
                print(f"{BIN} prepare-request {genesis} 0 {work}/request.json {event(0)}", flush=True)
                print(f"{prefix}{BIN} submit {genesis} {work}/request.json {work}/proofs 30 "
                      f"127.0.0.1:{base+nodes} 127.0.0.1:{base+nodes+1}", flush=True)
                print(f"{BIN} verify-submission {genesis} {work}/request.json {work}/proofs", flush=True)
            if rotate:
                print(f"After height {length - 1}, check the first handoff with", flush=True)
                print(f"{curl('read')} {api}/epochs/1 -o {work}/epoch-1.json", flush=True)
                print(f"{BIN} verify-epoch {genesis} 1 {work}/epoch-1.json", flush=True)
            while True:
                time.sleep(1)
                if worker is not None and worker.poll() is not None:
                    raise RuntimeError("proof worker stopped")
                if any(p.poll() is not None for p in processes.values()):
                    raise RuntimeError("a validator stopped")
        if partition:
            return check_partition()
        if client_test:
            if rotate:
                from commonware_epoch_client import check_epoch_client
                return check_epoch_client(BIN, genesis, work, length, call, wait, execute)
            return check_client()
        if turnover:
            return replace_roster()
        if replace_lost is not None:
            return replace_lost_voter(replace_lost)
        if admit:
            return admit_validator()
        if failed_round:
            return check_failed_round()
        if rotate:
            return rotate_committee()
        bad = json.loads(event(0).read_bytes())
        bad["base_version"] = 55
        assert call(0, "events", json.dumps(bad).encode())[0] == 422
        batch = {"agentId": bad["source_agent_id"],
                 "events": [json.loads(event(n).read_bytes()) for n in [0, 1]]}
        invalid_batch = dict(batch, events=[batch["events"][1], bad])
        assert call(0, "batches", json.dumps(invalid_batch).encode())[0] == 422
        req = replication_request(0, 0, 1)
        replicate(0, dict(req, network="00" * 32), 422)
        replicate(0, dict(req, epoch=1), 422)
        replicate(0, dict(req, events=invalid_batch["events"]), 422)
        assert call(0, "status")[1]["pending"] == 0
        assert query(0, "SELECT COUNT(*) FROM ves_consensus_pending") == "0"
        assert call(0, "batches", json.dumps(batch).encode())[0] == 202
        for n, expected in enumerate([{"accepted": {"sequence": 1}},
                                      {"version_conflict": {"actual": 1}},
                                      {"accepted": {"sequence": 2}}, "duplicate_command"]):
            if n >= 2:
                assert call(n, "events", event(n).read_bytes())[0] == 202
            proof = wait(lambda: receipt((n+1) % 4, n))
            assert proof["outcome"]["decision"] == expected, proof
            if n < 2:
                assert proof["headers"][0]["count"] == 2
                assert proof["inclusion"]["leaf_index"] == n
            verify(n, proof)
            print(f"Cross-node proof {n}: {expected}", flush=True)
            if n == 1:
                wait(lambda: receipt(0, n) and receipt(1, n))
                for i in (0, 1):
                    code, checkpoint = call(i, "checkpoint", b"")
                    assert code == 200 and checkpoint["height"] > 0
                    assert call(i, "status")[1]["checkpointHeight"] == checkpoint["height"]
                saved_height = call(0, "status")[1]["checkpointHeight"]
        proof = wait(lambda: receipt(2, 0))
        assert call(2, "events", event(0).read_bytes())[0] == 200
        replicate(2, req)
        print("Verified a two-event replication proof and rejected reordered or altered requests", flush=True)
        verify(1, proof, False)
        proof["inclusion"]["leaf_index"] = 1
        verify(0, proof, False)
        proof = receipt(2, 0)
        proof["outcome"]["decision"]["accepted"]["sequence"] = 42
        verify(0, proof, False)
        proof = receipt(2, 0)
        proof["certificate"] = proof["certificate"][:-2] + ("ab" if not proof["certificate"].endswith("ab") else "cd")
        verify(0, proof, False)
        verify(2, wait(lambda: receipt(3, 2)))
        recover_share()
        assert call(1, "events", event(4).read_bytes())[0] == 202
        verify(4, wait(lambda: receipt(0, 4)))
        if stark:
            check_compliance()
        restored_height = rebuild_database()
        stop(2)
        stop(1)
        # Modify one cache after shutdown. Node 1 must replay the database.
        damaged = work / "1" / "ledger.checkpoint"
        content = bytearray(damaged.read_bytes())
        content[-1] ^= 1
        damaged.write_bytes(content)
        through = prune_voter_one()
        # There is no peer that could re-submit this event after node 0 crashes.
        for _ in range(2):
            assert call(0, "events", event(5).read_bytes())[0] == 202
        stop(0)
        assert query(0, "SELECT COUNT(*) FROM ves_consensus_pending") == "1"
        start(0)
        wait(lambda: call(0, "status")[0] == 200)
        recovered = call(0, "status")[1]
        assert recovered["pending"] == 1
        assert recovered["loadedCheckpointHeight"] == saved_height < recovered["height"]
        start(1)
        wait(lambda: (call(1, "status")[1] or {}).get("pending") == 1)
        fallback = call(1, "status")[1]
        assert fallback["loadedCheckpointHeight"] == 0 and fallback["archivedThrough"] == through
        assert fallback["recovery"]["checkpoint"] is None
        assert fallback["recovery"]["replayedBlocks"] == fallback["recovery"]["recoveredHeight"]
        assert fallback["recovery"]["replayedEvents"] == int(query(1, "SELECT count(*) FROM ves_consensus_outcomes"))
        print("Verified signed checkpoint recovery, tail replay and corrupt-cache fallback", flush=True)
        print("Recovered an isolated submission after a full stop and relayed it to a peer", flush=True)
        time.sleep(5)
        for i in processes:
            assert call(i, "head")[0] == 200
            event_id = json.loads(event(5).read_bytes())["event_id"]
            assert call(i, "receipts/" + event_id)[0] == 404, "two validators finalized an event"
        if stark:
            assert jobs(5) == [], "worker processed a pending event"
        # The recovered validator is required to reach 3/4 quorum.
        start(3)
        verify(4, wait(lambda: receipt(3, 4)))
        assert call(3, "status")[1]["restoredHeight"] == restored_height
        verify(5, wait(lambda: receipt(3, 5)))
        # On subsequent restarts a populated database must never be replaced.
        recovery_flags[3] = ["--recover-from", work / "missing.ves"]
        print("Restored validator served an old proof and voted in a new quorum", flush=True)
        start(2)
        roots = set()
        for i in processes:
            proof = wait(lambda: receipt(i, 5))
            verify(5, proof)
            roots.add(tuple(proof["headers"][0]["state_root"]))
            verify(0, receipt(i, 0))
            assert call(i, "status")[1]["pending"] == 0
            assert query(i, "SELECT COUNT(*) FROM ves_consensus_pending") == "0"
            counts = query(i,
                "SELECT COUNT(*),MAX(sequence_number),(SELECT COUNT(*) FROM ves_consensus_outcomes),"
                "(SELECT SUM(leaf_count) FROM ves_commitments) FROM ves_events")
            assert counts == "4|4|6|4", counts
        assert len(roots) == 1
        # Validate the imported certificate again at startup, even when a
        # locally authenticated checkpoint has superseded that height.
        code, saved = call(3, "checkpoint", b"")
        assert code == 200 and saved["height"] > restored_height
        stop(3)
        original = query(3, "SELECT certificate FROM ves_consensus_restore")
        query(3, "UPDATE ves_consensus_restore SET certificate='ff'")
        start(3)
        assert processes[3].wait(timeout=15) != 0
        processes.pop(3)
        assert all(c in "0123456789abcdef" for c in original)
        query(3, f"UPDATE ves_consensus_restore SET certificate='{original}'")
        start(3)
        verify(5, wait(lambda: receipt(3, 5)))
        assert call(3, "status")[1]["loadedCheckpointHeight"] == saved["height"]
        print("Rechecked the imported certificate and restarted from a newer checkpoint", flush=True)
        for n in [0, 2, 4, 5]:
            check_batch(n)
        print("Verified all certified stream updates", flush=True)
        if artifacts:
            check_relayer()
        if stark:
            wait(lambda: jobs(5) == ["proved"], timeout=90)
            assert query(0, "SELECT COUNT(*) FROM ves_compliance_proofs") == "3"
        print("Passed quorum loss, restart, catch-up and PostgreSQL checks", flush=True)
    except KeyboardInterrupt:
        if not serve:
            raise
    except BaseException:
        for log in root.glob("*.log"):
            if log.name == "local-chain.log":
                continue
            print(log, log.read_text()[-1700:])
        raise
    finally:
        if worker is not None:
            worker.kill()
            worker.wait(timeout=10)
        for i in list(processes):
            stop(i)
        if links:
            links.close()


if __name__ == "__main__":
    from commonware_private import PEER_NETWORKS, run as run_private

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--benchmark", nargs=3, type=int, metavar=("BATCHES", "SIZE", "CONCURRENCY"),
                        help="measure verified mTLS submissions with four and three voters online")
    parser.add_argument("--simplex-profile", choices=["standard", "lan", "wan"], default="standard",
                        help="select the same Simplex timeouts for all validators")
    parser.add_argument("--peer-profile", choices=PEER_PROFILES,
                        help="select peer dialing for all validators (directed profiles require a fixed committee)")
    parser.add_argument("--peer-network", choices=PEER_NETWORKS,
                        help="emulate peer delay and loss in a --private-net benchmark")
    parser.add_argument("--pipeline", action="store_true",
                        help="benchmark submit-many with a shared client pool per phase")
    admission = parser.add_mutually_exclusive_group()
    admission.add_argument("--soak", nargs=3, type=int, metavar=("SECONDS", "BATCHES_PER_SECOND", "SIZE"),
                           help="run mixed, paced mTLS traffic, a SQL stall and overload recovery on Linux")
    parser.add_argument("--soak-report", type=Path, metavar="NEW_JSON",
                        help="save all resource samples and per-batch timings for --soak")
    parser.add_argument("--compare-restart", type=Path, metavar="BASELINE_BINARY",
                        help="after --soak, alternate isolated restarts on the same signed checkpoint and SQL tip")
    parser.add_argument("--compare-receipts", type=Path, metavar="BASELINE_BINARY",
                        help="after --soak, time both clients verifying the same finalized batch")
    parser.add_argument("--compare-admission", type=Path, metavar="BASELINE_BINARY",
                        help="after --soak, alternate voter builds and time fresh quorum acknowledgments")
    admission.add_argument("--execution-parity", action="store_true",
                           help="compare standalone SQL ingestion with Commonware execution on signed traces")
    admission.add_argument("--index-recovery", action="store_true",
                           help="test the disk index, database recovery, checkpoint restart and reversible pruning")
    parser.add_argument("--compare-restore", type=Path, metavar="BASELINE_BINARY",
                        help="with --index-recovery, compare certified restores against another validator build")
    admission.add_argument("--private-net", action="store_true",
                           help="run mutual TLS with a separate Linux network namespace for each validator")
    admission.add_argument("--mtls", action="store_true",
                           help="generate independent validator keys and test the API over mutual TLS")
    admission.add_argument("--api-auth", action="store_true",
                           help="test scoped API access, credential rotation and authenticated clients")
    admission.add_argument("--client", action="store_true",
                           help="verify submission recovery and failover between validator endpoints")
    admission.add_argument("--partition", action="store_true",
                           help="split and reconnect live validators over delayed TCP links")
    admission.add_argument("--sync-admitted", nargs="?", type=int, choices=(1, 2), const=2,
                           help="start an observer at a certified archive in epoch 1 or 2 and restart it")
    admission.add_argument("--turnover", action="store_true",
                        help="replace the whole bootstrap roster, then admit another signer")
    admission.add_argument("--replace-lost", type=int, choices=range(4), metavar="RANK",
                           help="lose a voter by public key rank (0-3) before governed replacement")
    parser.add_argument("--replacement-evidence", type=Path, metavar="NEW_DIR",
                        help="keep the public proofs and archives from --replace-lost")
    admission.add_argument("--admit", action="store_true",
                        help="admit a fresh identity through a quorum-approved roster change")
    parser.add_argument("--failed-reshare", action="store_true",
                        help="exercise epoch fallback with two absent incoming players")
    parser.add_argument("--rotate", action="store_true",
                        help="rotate four voting seats across five identities")
    parser.add_argument("--serve", action="store_true",
                        help="leave a fresh test network running until Ctrl+C")
    parser.add_argument("--stark", action="store_true",
                        help="start a post-finality STARK worker and check compliance exports")
    parser.add_argument("--anvil-contracts", type=Path, metavar="OUT",
                        help="test anchoring on Anvil with SetRegistry and ERC1967Proxy Foundry artifacts")
    args = parser.parse_args()
    if args.replacement_evidence and (args.replace_lost is None or args.replacement_evidence.exists()
                                      or not args.replacement_evidence.parent.is_dir()):
        parser.error("--replacement-evidence requires --replace-lost and a new directory in an existing parent")
    if args.replace_lost is not None:
        if not __debug__:
            parser.error("--replace-lost requires Python assertions")
        args.admit = True
    if args.soak_report and (not args.soak or args.soak_report.exists()
                             or not args.soak_report.parent.is_dir()):
        parser.error("--soak-report needs --soak and a new filename in an existing directory")
    for option, baseline in (("--compare-restart", args.compare_restart), ("--compare-receipts", args.compare_receipts),
                             ("--compare-admission", args.compare_admission)):
        if not baseline:
            continue
        if not args.soak or not baseline.is_file() or not os.access(baseline, os.X_OK):
            parser.error(f"{option} needs --soak and an executable baseline validator")
        from commonware_soak import binary_digest
        if binary_digest(baseline) == binary_digest(BIN):
            parser.error(f"{option} needs a different validator build")
    if args.soak:
        if not sys.platform.startswith("linux") or not __debug__:
            parser.error("--soak requires Linux procfs and Python assertions")
        if any([args.benchmark, args.serve, args.rotate, args.stark, args.anvil_contracts, args.failed_reshare]):
            parser.error("--soak runs a separate fixed-committee test")
        from commonware_soak import validate_load
        try:
            validate_load(args.soak)
        except ValueError as exc:
            parser.error(str(exc))
        args.mtls = True
    if args.execution_parity and len(sys.argv) != 2:
        parser.error("--execution-parity runs a separate database test")
    if args.compare_restore and (not args.index_recovery or not args.compare_restore.is_file()
                                 or not os.access(args.compare_restore, os.X_OK) or not __debug__):
        parser.error("--compare-restore needs --index-recovery, an executable validator and Python assertions")
    if args.index_recovery:
        if args.benchmark:
            parser.error("--index-recovery provides its own 1040-event workload")
        args.benchmark = [64, 8, 2]
        args.pipeline = True
    if args.peer_network and not (args.private_net and args.benchmark):
        parser.error("--peer-network requires --private-net and --benchmark")
    if args.pipeline and not args.benchmark:
        parser.error("--pipeline requires --benchmark")
    if args.benchmark:
        if any([args.rotate, args.serve, args.failed_reshare, args.partition, args.client, args.admit,
                args.api_auth, args.turnover, args.sync_admitted, args.stark, args.anvil_contracts]):
            parser.error("--benchmark supports --private-net or --mtls")
        from commonware_benchmark import validate_load
        try:
            validate_load(args.benchmark)
        except ValueError as exc:
            parser.error(str(exc))
        args.mtls = True
    if args.private_net:
        if args.serve:
            parser.error("--private-net runs a disposable network test")
        args.mtls = True
    if args.mtls:
        args.api_auth = True
    if args.api_auth and (args.failed_reshare or args.stark or args.anvil_contracts):
        parser.error("--api-auth supports --serve and --rotate")
    if args.client and (args.failed_reshare or args.serve or args.stark or args.anvil_contracts):
        parser.error("--client can only be combined with --rotate")
    if args.partition and (args.failed_reshare or args.serve or args.stark or args.anvil_contracts):
        parser.error("--partition can only be combined with --rotate")
    if args.turnover or args.sync_admitted:
        args.admit = True
    if args.admit:
        if args.rotate or args.failed_reshare or args.serve:
            parser.error("--admit runs a separate test")
        args.rotate = True
    if args.failed_reshare and (args.rotate or args.serve):
        parser.error("--failed-reshare runs a separate test")
    if args.failed_reshare:
        args.rotate = True
    if args.rotate and args.peer_profile in DIRECTED_PROFILES:
        parser.error("directed peer dialing requires a fixed committee")
    if args.rotate and (args.stark or args.anvil_contracts):
        parser.error("--rotate runs a separate membership test")
    if args.serve and args.anvil_contracts:
        parser.error("--anvil-contracts is a disposable test and cannot be combined with --serve")
    if args.anvil_contracts:
        from commonware_anvil import load_artifacts
        try:
            args.anvil_contracts = load_artifacts(args.anvil_contracts)
        except (OSError, ValueError, KeyError) as exc:
            parser.error(str(exc))
    with tempfile.TemporaryDirectory(prefix="ves-simplex-") as tmp:
        root = Path(tmp)
        pg = root / "pg"
        subprocess.run([PG / "initdb", "-D", pg, "-U", "validator", "-A", "trust",
                        "-E", "UTF8", "--no-locale"], check=True, stdout=subprocess.DEVNULL)
        subprocess.run([PG / "pg_ctl", "-D", pg, "-l", root / "pg.log",
                        "-o", f"-k {root} -c listen_addresses=''", "-w", "start"], check=True)
        try:
            if args.execution_parity:
                database = f"postgresql://validator@localhost/postgres?host={parse.quote(str(root), safe='')}"
                subprocess.run(["cargo", "+1.99.0", "test", "--locked", "--features", "commonware-simulation",
                                "--lib", "consensus::tests::parity::", "--", "--ignored", "--test-threads=1"], check=True,
                               env=dict(os.environ, DATABASE_URL=database))
            elif args.private_net:
                run_private(root, args.rotate, args.benchmark, args.pipeline, args.simplex_profile,
                            args.peer_network, args.peer_profile)
            else:
                run_cluster(root, args.serve, args.stark, args.anvil_contracts, args.rotate,
                            args.failed_reshare, args.admit, args.turnover, args.sync_admitted, args.partition,
                            args.client, args.api_auth, args.mtls, benchmark=args.benchmark, pipeline=args.pipeline,
                            simplex_profile=args.simplex_profile, index_recovery=args.index_recovery,
                            peer_profile=args.peer_profile,
                            replace_lost=args.replace_lost, replacement_evidence=args.replacement_evidence,
                            soak=args.soak, soak_report=args.soak_report,
                            compare_restart=args.compare_restart.resolve() if args.compare_restart else None,
                            compare_receipts=args.compare_receipts.resolve() if args.compare_receipts else None,
                            compare_admission=args.compare_admission.resolve() if args.compare_admission else None,
                            compare_restore=args.compare_restore.resolve() if args.compare_restore else None)
        finally:
            subprocess.run([PG / "pg_ctl", "-D", pg, "-m", "fast", "-w", "stop"], check=True)

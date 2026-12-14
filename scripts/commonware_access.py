"""Exercise scoped loopback HTTP access against a live Simplex cluster."""

import json
import subprocess
from http.client import HTTPConnection, HTTPException, HTTPSConnection

from commonware_benchmark import check_peer_settings


def check_access(binary, committee, work, addresses, policies, wait, execute,
                 validator_env, stop, start, rotate, identity, tls, hosts=None, simplex_profile="standard",
                 peer_profile=None):
    original = work / "access"

    def credential(i, role, source=original):
        return (source / role / f"{addresses[i]}.header").read_text().strip().split(": ", 1)[1]

    def call(i, path, role=None, data=None, source=original, other=None):
        conn = (HTTPSConnection(addresses[i], context=tls.context, timeout=3) if tls
                else HTTPConnection(addresses[i], timeout=3))
        try:
            headers = {"Content-Type": "application/json"}
            if role:
                headers["Authorization"] = credential(i if other is None else other, role, source)
            conn.request("GET" if data is None else "POST", path, data, headers)
            response = conn.getresponse()
            if response.status == 401:
                assert response.getheader("WWW-Authenticate") == "Bearer"
            return response.status, response.read()
        except (OSError, HTTPException):
            return 0, b""
        finally:
            conn.close()

    wait(lambda: all(call(i, "/v1/ready", "read")[0] == 200 for i in policies))
    for i in policies:
        code, body = call(i, "/v1/status", "read")
        assert code == 200
        status = json.loads(body)
        assert status["simplex"]["profile"] == simplex_profile
        check_peer_settings(status.get("peerTransport"), peer_profile, loopback=hosts is None)
    if tls:
        tls.check_listener(addresses[0])
    for path in ["/metrics", "/v1/head", "/v1/ready", "/v1/status", "/v1/finality"]:
        assert call(0, path)[0] == 401
        assert call(0, path, "read")[0] == 200
    assert call(0, "/v1/head", "admin", other=1)[0] == 401
    for path in ["/v1/events", "/v1/replicate", "/v1/batches", "/v1/checkpoint", "/v1/membership"]:
        assert call(0, path, data=b"invalid")[0] == 401
        assert call(0, path, "read", b"invalid")[0] == 403
    for path in ["/v1/checkpoint", "/v1/membership"]:
        assert call(0, path, "submit", b"invalid")[0] == 403
    assert call(0, "/v1/checkpoint", "admin", b"")[0] == 200
    print("Checked monitoring, read, submission and admin access before body decoding", flush=True)

    # Losing a process setting must not silently re-enable anonymous requests.
    stop(0)
    command = [binary, "run", committee, identity(0), work / "0", addresses[0]]
    if tls:
        env = validator_env(0)
        env["VES_VALIDATOR_API_TLS_DIR"] = str(tls.wrong_ip)
        execute(command, env, valid=False, reason=b"server certificate does not cover")
        env.pop("VES_VALIDATOR_API_TLS_DIR")
        execute(command, env, valid=False, reason=b"mutual TLS requires")
        plaintext = work / "unencrypted"
        clear = [binary, "api-keygen", committee, plaintext, addresses[0]]
        if addresses[0].startswith("127."):
            subprocess.run(clear, check=True)
            env["VES_VALIDATOR_API_POLICY"] = str(plaintext / "policy" / f"{addresses[0]}.json")
            execute(command, env, valid=False, reason=b"mutual TLS is required")
        else:
            execute(clear, valid=False, reason=b"private API addresses require --mtls")
            assert not plaintext.exists()
    policies.pop(0)
    execute(command, validator_env(0), valid=False, reason=b"VES_VALIDATOR_API_POLICY is required")
    policies[0] = policies[1]
    execute(command, validator_env(0), valid=False, reason=b"wrong API policy address")
    replacement = work / "rotated-access"
    flags = ["--mtls"] if tls else []
    subprocess.run([binary, "api-keygen", committee, replacement, *flags, addresses[0]], check=True)
    policies[0] = replacement / "policy" / f"{addresses[0]}.json"
    start(0)
    wait(lambda: call(0, "/v1/ready", "read", source=replacement)[0] == 200)
    for role in ["read", "submit", "admin"]:
        assert call(0, "/v1/head", role)[0] == 401
        assert call(0, "/v1/head", role, source=replacement)[0] == 200
    print("Restart refused missing and mismatched policies, then rejected every retired key", flush=True)

    def client_env(role):
        env = dict(validator_env(1), VES_VALIDATOR_API_KEYS=str(original / role))
        if tls:
            env["VES_VALIDATOR_API_TLS_DIR"] = str(tls.client)
        return env

    if rotate:
        def advanced():
            code, data = call(1, "/v1/status", "read")
            return code == 200 and json.loads(data)["votingEpoch"] >= 1
        wait(advanced, timeout=95)

    # The first address will reject this client's old key. Other addresses
    # require their own keys and still have to supply independently valid proofs.
    request = work / "auth-request.json"
    proofs = work / "auth-proofs"
    subprocess.run([binary, "prepare-request", committee, "0", request, work / "event-0.json",
                    work / "event-1.json"], check=True)
    submit = [binary, "submit", committee, request, proofs]
    options = ["--through-epoch", "4"] if rotate else []
    no_keys = b"mutual TLS credentials" if tls else b"401"
    execute([*submit, "1", addresses[1]], validator_env(1), valid=False, reason=no_keys)
    if tls:
        env = client_env("submit")
        env.pop("VES_VALIDATOR_API_TLS_DIR")
        execute([*submit, "1", addresses[1]], env, valid=False, reason=b"mutual TLS requires")
        for invalid in [tls.foreign, tls.wrong_ca]:
            env["VES_VALIDATOR_API_TLS_DIR"] = str(invalid)
            execute([*submit, "1", addresses[1]], env, valid=False,
                    reason=b"no verified replication proof")
    execute([*submit, "1", addresses[1]], client_env("read"), valid=False, reason=b"HTTP 403")
    assert not list(proofs.iterdir())
    report = execute([*submit, "18", *options, *addresses], client_env("submit"))
    assert report["replicationVerified"]
    assert (report["replicationEpoch"] > 0) == rotate
    assert report["events"][0]["decision"] == {"accepted": {"sequence": 1}}
    assert report["events"][1]["decision"] == {"version_conflict": {"actual": 1}}
    group = "/v1/receipts?ids=" + ",".join(e["eventId"] for e in report["events"])
    assert call(1, group)[0] == 401
    def ready_group():
        code, data = call(1, group, "read")
        return code == 200 and len(json.loads(data)) == 2

    wait(ready_group)
    assert execute([binary, "verify-submission", committee, request, proofs, *options]) == report
    assert execute([*submit, "1", *options, addresses[1]], validator_env(1)) == report
    read = execute([binary, "wait-receipts", committee, request, work / "received", "8", *addresses],
                   client_env("read"))
    assert read == dict(report, replicationVerified=False, replicationEpoch=None)
    print("Verified authenticated admission and receipt failover past a retired credential", flush=True)

    archive = work / "access-snapshot"
    snapshot = [binary, "snapshot", committee, addresses[1], archive]
    execute(snapshot, validator_env(1), valid=False, reason=no_keys)
    assert not archive.exists()
    tip = execute(snapshot, client_env("read"))
    assert tip == execute([binary, "verify-snapshot", committee, archive])
    if tls:
        # One validator is offline throughout the write. On restart it must
        # serve the same certified outcome through its replacement credentials.
        stop(0)
        followup = work / "outage-request.json"
        subprocess.run([binary, "prepare-request", committee, "0", followup,
                        work / "event-2.json"], check=True)
        outcome = execute([binary, "submit", committee, followup, work / "outage-proofs",
                           "20", *options, *addresses], client_env("submit"))
        assert outcome["replicationVerified"]
        assert outcome["events"][0]["decision"] == {"accepted": {"sequence": 2}}
        start(0)
        wait(lambda: call(0, "/v1/ready", "read", source=replacement)[0] == 200)
        restored = dict(client_env("read"), VES_VALIDATOR_API_KEYS=str(replacement / "read"))
        recovered = execute([binary, "wait-receipts", committee, followup, work / "caught-up",
                             "15", addresses[0]], restored)
        assert recovered == dict(outcome, replicationVerified=False, replicationEpoch=None)
        print("Finalized with one validator offline and verified the receipt from the restarted node",
              flush=True)
    if hosts and not rotate:
        # Keep the client and two validators connected. A signed new event
        # can reach the inbox but neither a quorum proof nor a receipt exists.
        batch = work / "partition.json"
        partial = work / "partition-proofs"
        subprocess.run([binary, "prepare-request", committee, "0", batch, work / "event-4.json"], check=True)
        event_id = json.loads(batch.read_bytes())["events"][0]["event_id"]
        with hosts.disconnect(0, 1):
            execute([binary, "submit", committee, batch, partial, "5", *addresses[2:]],
                    client_env("submit"), valid=False, reason=b"no verified replication proof")
            assert not list(partial.iterdir())
            for i in (2, 3):
                status, data = call(i, "/v1/status", "read")
                assert status == 200 and json.loads(data)["pending"] == 1
                assert call(i, "/v1/receipts/" + event_id, "read")[0] == 404
        # No second send. The durable inbox itself must drive finalization.
        final = execute([binary, "wait-receipts", committee, batch, partial, "24", *addresses[1:]],
                        client_env("read"))
        assert not final["replicationVerified"]
        assert final["events"][0]["decision"] == {"accepted": {"sequence": 3}}
        for i, address in enumerate(addresses):
            env = restored if i == 0 else client_env("read")
            proof = execute([binary, "wait-receipts", committee, batch, work / f"node-{i}-proof",
                             "12", address], env)
            assert proof == final
        print("Withheld admission and finality without quorum, then all four nodes proved the same outcome",
              flush=True)
    for log in work.parent.glob("*.log"):
        contents = log.read_text()
        for i in policies:
            for role in ["read", "submit", "admin"]:
                assert credential(i, role).split()[1] not in contents
    print("Verified authenticated snapshot export and checked logs for raw API keys", flush=True)

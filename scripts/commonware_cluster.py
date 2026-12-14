#!/usr/bin/env python3
"""Deploy a disposable four-voter Commonware benchmark over SSH."""

import argparse
from concurrent.futures import as_completed, ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
from ipaddress import IPv4Address, IPv4Network
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import tempfile
from threading import Timer
import time
from types import SimpleNamespace

from commonware_benchmark import PEER_PROFILES, measure, validate_load
from commonware_tls import authority, context, issue, sign_request


PRIVATE = tuple(map(IPv4Network, ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]))
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


def terminate(signum, _frame):
    """Unwind the active SSH and temporary-directory contexts on termination."""
    raise SystemExit(128 + signum)


def endpoint(value, loopback):
    host, port = value.split(":")
    ip = IPv4Address(host)
    if not (str(ip) == host and port.isascii() and port.isdecimal()
            and str(int(port)) == port and 1024 <= int(port) <= 65535):
        raise ValueError("expected IPv4:port with an unprivileged port")
    if loopback:
        if host != "127.0.0.1":
            raise ValueError("loopback tests require 127.0.0.1")
    elif not any(ip in net for net in PRIVATE):
        raise ValueError("expected a private RFC 1918 address")
    return ip


def inventory(path, loopback=False):
    data = json.loads(path.read_bytes())
    if (not isinstance(data, dict) or set(data) != {"clientSite", "voters"}
            or not isinstance(data["clientSite"], str) or not LABEL.fullmatch(data["clientSite"])
            or not isinstance(data["voters"], list) or len(data["voters"]) != 4):
        raise ValueError("supply clientSite and four voters")
    targets, ips, sockets = set(), set(), set()
    for voter in data["voters"]:
        if (not isinstance(voter, dict) or set(voter) != {"ssh", "site", "peer", "api"}
                or not all(isinstance(v, str) for v in voter.values())
                or not all(LABEL.fullmatch(voter[k]) for k in ("ssh", "site"))):
            raise ValueError("each voter needs an SSH alias, site, peer and API endpoint")
        ip = endpoint(voter["peer"], loopback)
        if endpoint(voter["api"], loopback) != ip:
            raise ValueError("each voter must advertise one IP for its peer and API ports")
        targets.add(voter["ssh"])
        ips.add(ip)
        sockets.update([voter["peer"], voter["api"]])
    if len(targets) != 4 or len(sockets) != 8 or (not loopback and len(ips) != 4):
        raise ValueError("use distinct SSH aliases, voter IPs and sockets")
    return data


def host_groups(responses):
    """Only retain the first voter index sharing each observation, never the tokens."""
    if len(responses) != 4:
        raise ValueError("expected four SSH preflight responses")
    groups = {"boot": [], "machine": []}
    for response in responses:
        if not isinstance(response, dict) or response.keys() != groups.keys():
            raise ValueError("invalid SSH preflight response")
    for kind in groups:
        first = {}
        for voter, response in enumerate(responses):
            token = response[kind]
            if token is not None and (not isinstance(token, str) or not re.fullmatch("[0-9a-f]{64}", token)):
                raise ValueError("invalid host token")
            groups[kind].append(None if token is None else first.setdefault(token, voter))
    return groups


def check_host_groups(groups, *, require_distinct=False):
    if not isinstance(groups, dict) or set(groups) != {"boot", "machine"}:
        raise ValueError("missing Linux host observations")
    for kind, indices in groups.items():
        if (not isinstance(indices, list) or len(indices) != 4
                or any(index is not None and (type(index) is not int or not 0 <= index <= i
                                              or indices[index] != index)
                       for i, index in enumerate(indices))):
            raise ValueError(f"invalid {kind} groups")
        if require_distinct and indices != list(range(4)):
            raise ValueError(f"expected four distinct Linux {kind} IDs, observed voter groups {indices}")


class Session:
    """One bounded request at a time. Closing stdin tears down this voter's lab."""

    def __init__(self, alias, config):
        self.alias = alias
        command = ["ssh", "-T", "-a", "-x", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
                   "-o", "ClearAllForwardings=yes", "-o", "ConnectTimeout=15",
                   "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3"]
        if config:
            command.extend(["-F", str(config)])
        # The shell sees only the repository's worker source. Inventory,
        # binary, policies and certificates travel through the private pipe.
        source = Path(__file__).with_name("commonware_host.py").read_text()
        command.extend(["--", alias, "python3 -I -u -c " + shlex.quote(source)])
        self.child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def request(self, msg, binary=None, timeout=30):
        timer = Timer(timeout, self.child.kill)
        timer.start()
        try:
            self.child.stdin.write(json.dumps(msg).encode() + b"\n")
            if binary:
                with binary.open("rb") as src:
                    shutil.copyfileobj(src, self.child.stdin, length=1024 * 1024)
            self.child.stdin.flush()
            return json.loads(self.child.stdout.readline(2 * 1024 * 1024))
        except (OSError, ValueError) as exc:
            raise RuntimeError(f"{self.alias} failed to respond to the coordinator") from exc
        finally:
            timer.cancel()

    def disconnect(self):
        try:
            self.child.stdin.close()
        except BrokenPipeError:
            pass

    def close(self):
        self.disconnect()
        try:
            status = self.child.wait(timeout=35)
        except subprocess.TimeoutExpired:
            self.child.kill()
            self.child.wait()
            raise RuntimeError(f"could not confirm teardown on {self.alias}") from None
        finally:
            self.child.stdout.close()
        if status:
            raise RuntimeError(f"SSH worker failed on {self.alias} (exit {status})")


def binary_digest(binary):
    checksum = hashlib.sha256()
    with binary.open("rb") as src:
        for block in iter(lambda: src.read(1024 * 1024), b""):
            checksum.update(block)
    return checksum.hexdigest()


def check_committee(genesis, outputs):
    if len(outputs) != 4 or len(set(outputs)) != 1:
        raise ValueError("voters disagree on the BLS committee")
    agreed = json.loads(outputs[0])
    if not agreed.pop("public_polynomial", None) or agreed != json.loads(genesis):
        raise ValueError("committee does not match the signed roster and grants")


def bootstrap_committee(nodes, pool, genesis):
    # One failed ceremony can leave other voters waiting for shares. Closing
    # the pipes interrupts their wait without waiting out the request timeout.
    proposal = dict(genesis=genesis)
    pending = [pool.submit(node.request, proposal, timeout=200) for node in nodes]
    try:
        outputs = [future.result()["committee"] for future in as_completed(pending)]
        check_committee(genesis, outputs)
        return outputs[0]
    except BaseException:
        for node in nodes:
            node.disconnect()
        raise


def assemble(binary, root, voters, nodes, pool, fixture_args, profile, peer_profile):
    work = root / "network"
    setup = dict(sha256=binary_digest(binary), size=binary.stat().st_size, profile=profile, peerProfile=peer_profile)
    subprocess.run([binary, "init-local", work, "18200", *fixture_args], check=True)
    fixture = json.loads((work / "genesis.json").read_bytes())
    chain = fixture["chain_id"]
    setup["chain"] = chain
    grants = work / "grants.json"
    grants.write_text(json.dumps(fixture["agents"]))
    records = []
    servers = authority(root / "test-server-ca")
    clients = authority(root / "test-client-ca")
    client = issue(root / "client", clients, servers)
    certificates = []
    print("Deploying the validator and generating per-host keys", flush=True)
    enrollments = pool.map(lambda node: node.request(setup, binary, timeout=300), nodes)
    for i, enrollment in enumerate(enrollments):
        peer = enrollment["peer"]
        if peer["record"]["address"] != voters[i]["peer"] or peer["record"]["standby"]:
            raise ValueError(f"wrong peer address or role from voter {i}")
        directory = work / f"host-{i}"
        directory.mkdir()
        record = directory / "peer.json"
        record.write_text(json.dumps(peer))
        records.append(record)
        (directory / "request.pem").write_text(enrollment["csr"])
        certificates.append(sign_request(directory, servers, clients, voters[i]["api"].split(":")[0]))

    genesis = work / "distributed.json"
    subprocess.run([binary, "init-network", chain, grants, genesis, *records], check=True)
    print("Bootstrapping the four signed identities", flush=True)
    committee = work / "committee.json"
    committee.write_text(bootstrap_committee(nodes, pool, genesis.read_text()))
    keys = work / "access"
    addresses = [v["api"] for v in voters]
    subprocess.run([binary, "api-keygen", committee, keys, "--mtls", *addresses], check=True)

    def launch(i):
        files = dict(cert=(certificates[i] / "cert.pem").read_text(),
                     ca=(clients / "ca.pem").read_text(),
                     policy=(keys / "policy" / f"{addresses[i]}.json").read_text())
        if nodes[i].request(files) != "started":
            raise RuntimeError(f"voter {i} did not start")

    list(pool.map(launch, range(4)))
    return committee, SimpleNamespace(client=client, context=context(client)), setup["sha256"]


def run(args, plan, *, hosts=None, outage_report=None):
    voters = plan["voters"]
    crash_postgres = outage_report is not None and getattr(args, "crash_postgres", False)
    with ExitStack() as stack:
        nodes = []
        for voter in voters:
            node = Session(voter["ssh"], args.ssh_config)
            stack.callback(node.close)
            nodes.append(node)
        pool = stack.enter_context(ThreadPoolExecutor(max_workers=4))

        challenge = secrets.token_hex(32)

        def check(i):
            spec = {key: voters[i][key] for key in ("peer", "api")}
            if crash_postgres and i == args.outage_voter:
                spec["crashPostgres"] = True
                spec["waitForPending"] = crash_postgres == "pending"
            return nodes[i].request(dict(spec, challenge=challenge))

        groups = host_groups(list(pool.map(check, range(4))))
        if outage_report is not None:
            outage_report["hostGroups"] = groups
        check_host_groups(groups, require_distinct=getattr(args, "require_distinct_hosts", False))
        print(f"SSH preflight passed. Linux boot groups {groups['boot']}, machine groups {groups['machine']}",
              flush=True)
        if args.check:
            return None

        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="ves-control-")))
        if outage_report is None:
            batches, size, _ = args.benchmark
            fixture_args = ["--load-events", str(2 * (batches + 1) * size)]
        else:
            seconds, rate, size = args.load
            fixture_args = ["--soak-batches", str(3 * seconds * rate), str(size)]
        peer_profile = getattr(args, "peer_profile", None)
        committee, tls, digest = assemble(args.binary, root, voters, nodes, pool,
                                          fixture_args, args.simplex_profile, peer_profile)

        def wait(predicate, timeout):
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                for node in nodes:
                    if node.child.poll() is not None:
                        raise RuntimeError(f"lost SSH session to {node.alias}")
                value = predicate()
                if value:
                    return value
                time.sleep(.25)
            raise TimeoutError(f"timed out waiting for {predicate.__name__}")

        def stop(i):
            print(f"Stopping voter {i} at {voters[i]['site']}", flush=True)
            if crash_postgres:
                crash = nodes[i].request("stop", timeout=90)
                outage_report["postgresCrash"] = crash
                if crash["shutdownState"] != "in production":
                    raise RuntimeError("PostgreSQL did not retain an unclean shutdown state")
                if crash_postgres == "pending" and not crash["before"]["pending"]:
                    raise RuntimeError("no pending events at PostgreSQL shutdown")
                print(f"Confirmed immediate PostgreSQL shutdown on voter {i}", flush=True)
            elif nodes[i].request("stop") != "stopped":
                raise RuntimeError("voter did not stop")

        def restart(i):
            if crash_postgres:
                crash = outage_report["postgresCrash"]
                crash.update(nodes[i].request("restart", timeout=90))
                if not crash["started"] or crash["before"] != crash["after"]:
                    raise RuntimeError("PostgreSQL contents changed across crash recovery")
                print(f"Verified recovered database on voter {i} before validator replay", flush=True)
            elif nodes[i].request("restart") != "started":
                raise RuntimeError("voter did not restart")

        addresses = [v["api"] for v in voters]
        metadata = dict(binarySha256=digest, committeeSha256=hashlib.sha256(committee.read_bytes()).hexdigest(),
                        clientSite=plan["clientSite"], voterSites=[v["site"] for v in voters], hostGroups=groups,
                        topology="ssh-lab" if hosts else ("ssh-loopback" if args.loopback else "ssh"))
        if outage_report is None:
            report = measure(args.binary, committee, committee.parent, addresses,
                             args.benchmark, tls, lambda i: nodes[i].request("order"), wait,
                             stop, restart, True, args.simplex_profile, ssh_pool=pool, outage=args.outage_voter,
                             hosts=hosts, peer_profile=peer_profile)
            report.update(metadata)
        else:
            from commonware_outage import measure_outage
            report = outage_report
            report.update(metadata)
            measure_outage(report, args, committee, addresses, tls, pool, wait, stop, restart,
                           lambda i: nodes[i].request("ledger", timeout=90), hosts)
        if binary_digest(args.binary) != digest:
            raise RuntimeError("validator binary changed during the benchmark")
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("--ssh-config", type=Path)
    parser.add_argument("--binary", type=Path, default=Path(os.environ.get("VALIDATOR_BIN", "target/release/ves-validator")))
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="check login, tools, host identity and local binds only")
    parser.add_argument("--require-distinct-hosts", action="store_true",
                        help="require four different Linux boot IDs and machine IDs before deployment")
    mode.add_argument("--benchmark", nargs=3, type=int, metavar=("BATCHES", "SIZE", "CONCURRENCY"),
                      help="deploy, measure, stop and restart one voter, verify agreement, then tear down")
    parser.add_argument("--simplex-profile", choices=["standard", "lan", "wan"], default="standard")
    parser.add_argument("--peer-profile", choices=PEER_PROFILES,
                        help="request and verify the validator's peer dial settings")
    parser.add_argument("--outage-voter", type=int, choices=range(4), default=0)
    parser.add_argument("--output", type=Path, help="new JSON results file")
    parser.add_argument("--loopback", action="store_true", help="require 127.0.0.1 for the local SSH smoke test")
    args = parser.parse_args()
    if not __debug__:
        parser.error("verification requires Python assertions")
    try:
        plan = inventory(args.inventory, args.loopback)
        if args.benchmark:
            validate_load(args.benchmark)
            args.binary = args.binary.resolve(strict=True)
            if not args.binary.is_file() or not os.access(args.binary, os.X_OK):
                raise ValueError("supply an executable validator binary")
        if args.output and (args.check or args.output.exists() or not args.output.parent.is_dir()):
            raise ValueError("--output requires a benchmark and a new file in an existing directory")
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    os.umask(0o077)
    try:
        result = run(args, plan)
    except ValueError as exc:
        parser.error(str(exc))
    if result:
        if args.output:
            with args.output.open("x") as handle:
                json.dump(result, handle, indent=2)
                handle.write("\n")
        print(json.dumps(result), flush=True)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate)
    main()

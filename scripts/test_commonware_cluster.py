#!/usr/bin/env python3
"""Run the SSH benchmark using temporary local OpenSSH servers."""

from contextlib import ExitStack
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

from commonware_private import Hosts, netns
from commonware_ssh_lab import prepare


def smoke(stack, root, hosts, uid, gid):
    plan = prepare(stack, root, hosts, uid, gid)
    voters = json.loads(plan.read_bytes())["voters"]
    output = root / "results.json"
    command = [sys.executable, Path(__file__).with_name("commonware_cluster.py"), plan,
               "--ssh-config", root / "config"]
    if not hosts:
        command.append("--loopback")
    subprocess.run([*command, "--check"], check=True, timeout=60)
    # All four test SSH endpoints share the same Linux host, including
    # when they have four independent network namespaces and IP addresses.
    strict = subprocess.run([*command, "--require-distinct-hosts", "--benchmark", "1", "2", "1"],
                            text=True, capture_output=True, timeout=60)
    assert strict.returncode != 0 and "distinct Linux" in strict.stderr, strict.stderr
    assert "Deploying the validator" not in strict.stdout
    batches, size, outage = (40, 8, 3) if hosts else (4, 4, 1)
    subprocess.run([*command, "--benchmark", str(batches), str(size), "2", "--outage-voter", str(outage),
                    "--simplex-profile", "wan", "--peer-profile", "responsive",
                    "--output", output], check=True, timeout=550)
    result = json.loads(output.read_bytes())
    assert output.stat().st_mode & 0o077 == 0
    assert result["identicalRowsPerReplica"] == 2 * (batches + 1) * size
    assert all(len(result[key]) == 64 for key in ["eventOrderSha256", "binarySha256", "committeeSha256"])
    assert result["stoppedVoter"] == outage and result["sampledVoter"] == (1 if hosts else 0)
    assert result["topology"] == ("ssh" if hosts else "ssh-loopback")
    for indices in result["hostGroups"].values():
        assert indices in ([0] * 4, [None] * 4)
    assert result["voterSites"] == [voter["site"] for voter in voters]
    assert len(result["startup"]["statusRequestMs"]) == len(voters)
    assert result["simplexSettings"]["profile"] == "wan"
    assert result["peerTransport"] == dict(profile="responsive", dialFrequencyMs=250, reservationCooldownMs=1000)
    all_voters = {"0", "1", "2", "3"}
    assert [set(p["simplexByVoter"]) for p in result["phases"]] == [all_voters, all_voters - {str(outage)}]
    failed = result["phases"][1]
    assert failed["stopToFirstVerifiedMs"] >= failed["warmupLatencyMs"] > 0
    assert result["restartToAgreementMs"] > 0
    for voter in voters:
        for endpoint in ["peer", "api"]:
            ip, port = voter[endpoint].split(":")
            with socket.socket() as probe:
                probe.settimeout(2)
                assert probe.connect_ex((ip, int(port))) != 0, "a validator was left running"
    print("Verified deployment, failover, restart and teardown over four local SSH sessions")


if __name__ == "__main__":
    if sys.argv[1:] == ["--private-net"]:
        subprocess.run(["unshare", "--user", "--map-root-user", "--net", sys.executable, __file__,
                        os.readlink(netns("self")), str(os.getuid()), str(os.getgid())], check=True)
    else:
        os.umask(0o077)
        target = Path("target").resolve()
        target.mkdir(exist_ok=True)
        with ExitStack() as stack:
            directory = stack.enter_context(tempfile.TemporaryDirectory(dir=target, prefix="ves-ssh-test-"))
            if len(sys.argv) == 4:
                smoke(stack, Path(directory), Hosts(4, stack, sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]))
            elif len(sys.argv) == 1:
                smoke(stack, Path(directory), None, os.getuid(), os.getgid())
            else:
                raise SystemExit("usage: test_commonware_cluster.py [--private-net]")

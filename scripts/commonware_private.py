"""Linux-only integration lab. Every network device lives in a fresh namespace."""

from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import subprocess
import sys


# One-way delay and jitter in milliseconds, then random packet loss in %.
# Each entry applies at the receiver. Voter 3 remains online in both phases.
PEER_NETWORKS = {
    "regional": [(20, 5, 0)] * 4,
    "wan": [(80, 15, 0)] * 4,
    "lossy": [(80, 15, 0.5)] * 4,
    "long-haul": [(180, 30, 0.5)] * 4,
    "asymmetric": [(20, 5, 0)] * 3 + [(200, 30, 0)],
}


def netns(pid):
    return Path(f"/proc/{pid}/ns/net")


def run(root, rotate, benchmark, pipeline, simplex_profile, peer_network, peer_profile=None):
    # The parent runs the disposable PostgreSQL server as the original user.
    # Its filesystem socket is visible to the validators, with no TCP listener.
    subprocess.run(["unshare", "--user", "--map-root-user", "--net", sys.executable,
                    str(Path(__file__).resolve()), str(root), "rotate" if rotate else "fixed",
                    os.readlink(netns("self")), str(int(pipeline)), simplex_profile,
                    peer_network or "local", peer_profile or "default", *map(str, benchmark or [])],
                   check=True)


class Hosts:
    def __init__(self, count, stack, parent_network, peer_network="local"):
        interfaces = json.loads(subprocess.check_output(["ip", "-j", "link", "show"]))
        mapping = Path("/proc/self/uid_map").read_text().split()
        if (len(mapping) != 3 or mapping[0] != "0" or mapping[1] == "0" or mapping[2] != "1"
                or [link["ifname"] for link in interfaces] != ["lo"]
                or os.readlink(netns("self")) == parent_network):
            raise RuntimeError("private lab requires a new unprivileged user and network namespace")
        self.addresses = []
        self.commands = []
        self.peer_network = peer_network

        def ip(*args):
            subprocess.run(["ip", *args], check=True)

        ip("link", "set", "lo", "up")
        ip("link", "add", "lan", "type", "bridge")
        ip("addr", "add", "10.203.0.1/24", "dev", "lan")
        ip("link", "set", "lan", "up")
        for i in range(count):
            # A pipe keeps the namespace alive across validator restarts.
            # Closing the pipe also cleans up the holder if the parent exits.
            holder = subprocess.Popen(["unshare", "--net", "sh", "-ec", "echo ready; exec cat >/dev/null"],
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            stack.callback(holder.communicate, timeout=5)
            if holder.stdout.readline() != b"ready\n" or os.path.samefile(netns("self"), netns(holder.pid)):
                raise RuntimeError("unable to create validator namespace")
            command = ["nsenter", "--no-fork", f"--net={netns(holder.pid)}", "--"]
            link = f"port{i}"
            ip("link", "add", link, "type", "veth", "peer", "name", "eth0")
            ip("link", "set", "eth0", "netns", str(holder.pid))
            ip("link", "set", link, "master", "lan")
            ip("link", "set", link, "up")
            address = f"10.203.0.{11+i}"
            for args in [["link", "set", "lo", "up"], ["addr", "add", address + "/24", "dev", "eth0"],
                         ["link", "set", "eth0", "up"]]:
                subprocess.run([*command, "ip", *args], check=True)
            self.commands.append(command)
            self.addresses.append(address)
        print("Created isolated validator network with no external route at", *self.addresses, flush=True)

    def shape_peers(self):
        """Shape ingress to each voter on the bridge end of its private veth."""
        settings = PEER_NETWORKS[self.peer_network]
        assert len(self.addresses) == len(settings)
        receivers = []
        for i, (delay, jitter, loss) in enumerate(settings):
            link = f"port{i}"
            # All priorities go to band 1 by default. Only packets sourced
            # by the voters (.11-.14) enter band 2. The client (.1) bypasses it.
            subprocess.run(["tc", "qdisc", "add", "dev", link, "root", "handle", "1:",
                            "prio", "bands", "2", "priomap", *(["0"] * 16)], check=True)
            subprocess.run(["tc", "qdisc", "add", "dev", link, "parent", "1:2", "handle", "20:",
                            "netem", "delay", f"{delay}ms", f"{jitter}ms",
                            "loss", "random", f"{loss}%"], check=True)
            subprocess.run(["tc", "filter", "add", "dev", link, "parent", "1:", "protocol", "ip",
                            "priority", "1", "u32", "match", "ip", "src", "10.203.0.8/29",
                            "flowid", "1:2"], check=True)
            receivers.append(dict(voter=i, delayMs=delay, jitterMs=jitter, lossPercent=loss))
        return dict(name=self.peer_network, receivers=receivers)

    def peer_stats(self):
        """Take one snapshot of netem counters for all receivers."""
        queues = json.loads(subprocess.check_output(["tc", "-j", "-s", "qdisc", "show"]))
        by_link = {q["dev"]: q for q in queues if q["kind"] == "netem"}
        return [by_link[f"port{i}"] for i in range(len(self.addresses))]

    @contextmanager
    def disconnect(self, *indices):
        """Detach links from this test's private bridge until the block exits."""
        with ExitStack() as stack:
            for i in indices:
                link = f"port{i}"
                subprocess.run(["ip", "link", "set", link, "down"], check=True)
                stack.callback(subprocess.run, ["ip", "link", "set", link, "up"], check=True)
            yield


if __name__ == "__main__":
    from test_commonware import run_cluster
    _, root, mode, parent_network, pipeline, profile, peer_network, peer_profile, *benchmark = sys.argv
    rotating = mode == "rotate"
    with ExitStack() as stack:
        hosts = Hosts(5 if rotating else 4, stack, parent_network, peer_network)
        run_cluster(Path(root), serve=False, stark=False, artifacts=None,
                    rotate=rotating, failed_round=False, admit=False, turnover=False, sync_admitted=None,
                    partition=False, client_test=False, api_auth=True, mtls=True, hosts=hosts,
                    pipeline=bool(int(pipeline)), simplex_profile=profile,
                    peer_profile=None if peer_profile == "default" else peer_profile,
                    benchmark=list(map(int, benchmark)) or None)

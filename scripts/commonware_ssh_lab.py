"""Temporary SSH servers in local Linux network namespaces or on loopback."""

import json
import os
from pathlib import Path
import pwd
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from types import SimpleNamespace

from commonware_cluster import inventory, run, terminate
from commonware_private import Hosts, netns


def available_ports(count):
    with ExitStack() as sockets:
        ports = []
        for _ in range(count):
            sock = sockets.enter_context(socket.socket())
            sock.bind(("127.0.0.1", 0))
            ports.append(sock.getsockname()[1])
        return ports


def server(stack, root, address, port, user, command):
    host = root / "host"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", host], check=True)
    (root / "sshd").write_text(f"""
ListenAddress {address}
Port {port}
HostKey {host}
PidFile {root}/listener.pid
AuthorizedKeysFile {root.parent}/client.pub
AllowUsers {user}
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
UsePAM no
DisableForwarding yes
PermitTTY no
LogLevel ERROR
""")
    daemon = shutil.which("sshd") or "/usr/sbin/sshd"
    listener = stack.enter_context(subprocess.Popen([*command, daemon, "-D", "-e", "-f", root / "sshd"]))
    stack.callback(listener.terminate)
    for _ in range(100):
        if (root / "listener.pid").exists() or listener.poll() is not None:
            break
        time.sleep(.05)
    assert listener.poll() is None, "local OpenSSH server failed to start"
    return f"[{address}]:{port} " + (root / "host.pub").read_text()


def prepare(stack, root, hosts, uid, gid):
    user = pwd.getpwuid(uid).pw_name
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", root / "client"], check=True)
    known_hosts = ""
    config = ""
    voters = []
    ports = available_ports(12)
    for i in range(4):
        if hosts:
            address = hosts.addresses[i]
            # Hosts maps this user to namespace root for link setup. Run
            # sshd and PostgreSQL under the original unprivileged ID.
            command = [*hosts.commands[i], "bwrap", "--unshare-user", "--uid", str(uid),
                       "--gid", str(gid), "--ro-bind", "/", "/", "--bind", "/tmp", "/tmp",
                       "--bind", root, root, "--dev", "/dev", "--die-with-parent"]
            ssh, peer, api = 2222, 18200, 18300
        else:
            address, command = "127.0.0.1", []
            ssh, peer, api = ports[i], ports[i + 4], ports[i + 8]
        name = f"voter-{i}"
        directory = root / name
        directory.mkdir()
        known_hosts += server(stack, directory, address, ssh, user, command)
        config += f"Host {name}\n    HostName {address}\n    Port {ssh}\n"
        voters.append(dict(ssh=name, site=f"local-{i}", peer=f"{address}:{peer}", api=f"{address}:{api}"))
    (root / "known_hosts").write_text(known_hosts)
    (root / "config").write_text(config + f"""
Host voter-*
    User {user}
    IdentitiesOnly yes
    IdentityFile {root}/client
    UserKnownHostsFile {root}/known_hosts
""")
    plan = root / "inventory.json"
    plan.write_text(json.dumps(dict(clientSite="test-client", voters=voters)))
    return plan


def run_lab(command):
    # subprocess.run kills the child immediately if the parent is interrupted.
    # Let the child close its four SSH sessions and write the partial report.
    with subprocess.Popen(command) as child:
        try:
            status = child.wait()
        except BaseException:
            child.terminate()
            try:
                child.wait(timeout=120)
            except subprocess.TimeoutExpired:
                child.kill()
                raise RuntimeError("could not confirm SSH lab teardown") from None
            raise
        if status:
            raise subprocess.CalledProcessError(status, command)


def exercise(binary, load, profile, outage, network, *, outage_report=None, trace_peers=False, peer_profile=None,
             crash_postgres=None, trace_admission=False):
    """Run one independent SSH committee on an isolated bridge or loopback."""
    target = Path("target").resolve()
    target.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target, prefix="ves-ssh-lab-") as directory:
        prefix = [] if network == "loopback" else ["unshare", "--user", "--map-root-user", "--net"]
        mode = "outage" if outage_report is not None else "benchmark"
        if trace_peers:
            mode = "outage-peers"
        result = Path(directory) / "report.json"
        try:
            run_lab([*prefix, sys.executable, __file__, os.readlink(netns("self")),
                     str(os.getuid()), str(os.getgid()), directory, network, binary, profile,
                     str(outage), mode, peer_profile or "default", crash_postgres or "keep", str(int(trace_admission)),
                     *map(str, load)])
        finally:
            if outage_report is not None and result.exists():
                outage_report.update(json.loads(result.read_bytes()))
        return outage_report if outage_report is not None else json.loads(result.read_bytes())


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate)
    _, parent, uid, gid, directory, network, binary, profile, outage, mode, peer_profile, database, timed, *load = sys.argv
    os.umask(0o077)
    root = Path(directory)
    report = {} if mode in ("outage", "outage-peers") else None
    try:
        with ExitStack() as stack:
            loopback = network == "loopback"
            hosts = None if loopback else Hosts(4, stack, parent, peer_network=network)
            path = prepare(stack, root, hosts, int(uid), int(gid))
            args = SimpleNamespace(binary=Path(binary), check=False, ssh_config=root / "config",
                                   peer_profile=None if peer_profile == "default" else peer_profile,
                                   simplex_profile=profile, outage_voter=int(outage), loopback=loopback)
            if report is not None:
                args.load = list(map(int, load))
                args.trace_peers = mode == "outage-peers"
                args.trace_admission = timed == "1"
                args.crash_postgres = None if database == "keep" else database
            else:
                args.benchmark = list(map(int, load))
            report = run(args, inventory(path, loopback), hosts=hosts, outage_report=report)
    finally:
        if report is not None:
            (root / "report.json").write_text(json.dumps(report))

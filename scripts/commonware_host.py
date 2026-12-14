"""One disposable voter. Run over the coordinator's private SSH channel."""

from contextlib import ExitStack
import hashlib
import hmac
import json
import os
from pathlib import Path
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote
from uuid import UUID


def receive():
    line = sys.stdin.buffer.readline(1024 * 1024)
    if not line:
        raise EOFError
    return json.loads(line)


def reply(result):
    print(json.dumps(result), flush=True)


def ordered_digest(rows):
    digest = hashlib.sha256()
    for row in rows:
        digest.update((json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode())
    return digest.hexdigest()


def ledger_digests(query):
    """Match the controller's receipt order and per-store effects without shipping the database."""
    def outcomes():
        rows = query("""SELECT height,position,event_id,outcome->>'tenant_id',
                        outcome->>'store_id',outcome->'decision' FROM ves_consensus_outcomes
                        ORDER BY height,position""")
        for line in rows.splitlines():
            height, pos, event, tenant, store, decision = line.split("|")
            yield int(height), int(pos), event, tenant, store, json.loads(decision)

    def effects():
        rows = query("""SELECT tenant_id,store_id,sequence_number,event_id FROM ves_events
                        ORDER BY tenant_id,store_id,sequence_number""")
        for line in rows.splitlines():
            tenant, store, seq, event = line.split("|")
            yield tenant, store, int(seq), event

    return dict(orderedDecisionsSha256=ordered_digest(outcomes()), acceptedEventsSha256=ordered_digest(effects()))


def database_snapshot(query, pending_ids=None):
    """Fingerprint the quiescent database without exporting events or inbox payloads."""
    height, tip, count = query("""SELECT height, encode(digest, 'hex'),
                                (SELECT count(*) FROM ves_consensus_outcomes)
                                FROM ves_consensus_blocks ORDER BY height DESC LIMIT 1""").split("|")
    pending = query("""SELECT position,event_id,encode(envelope, 'hex')
                       FROM ves_consensus_pending ORDER BY position""").splitlines()
    if pending_ids is not None:
        pending_ids.update(row.split("|", 2)[1] for row in pending)
    return dict(height=int(height), tipSha256=tip, decisions=int(count), pending=len(pending),
                pendingSha256=ordered_digest(pending), **ledger_digests(query))


def shutdown_state(control):
    for line in control.splitlines():
        label, _, value = line.partition(":")
        if label == "Database cluster state":
            return value.strip()
    raise RuntimeError("missing PostgreSQL control file state")


def host_tokens(challenge):
    """Compare OS identities only within this SSH preflight."""
    key = bytes.fromhex(challenge)
    if len(key) != 32:
        raise ValueError("invalid preflight challenge")

    def token(kind, path):
        try:
            value = UUID(Path(path).read_text(encoding="ascii").strip())
        except (OSError, ValueError):
            return None
        if value.int in (0, (1 << 128) - 1):
            return None
        return hmac.digest(key, kind + value.bytes, "sha256").hex()

    return dict(boot=token(b"boot", "/proc/sys/kernel/random/boot_id"),
                machine=token(b"machine", "/etc/machine-id"))


def preflight(spec):
    if os.geteuid() == 0:
        raise RuntimeError("use an unprivileged SSH account")
    pg = Path(subprocess.check_output(["pg_config", "--bindir"], text=True).strip())
    programs = ["openssl", pg / "postgres", pg / "initdb", pg / "psql"]
    if spec.get("crashPostgres"):
        programs.append(pg / "pg_controldata")
    for program in programs:
        if not shutil.which(str(program)):
            raise RuntimeError(f"missing {program}")
    for address in [spec["peer"], spec["api"]]:
        ip, port = address.split(":")
        with socket.socket() as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((ip, int(port)))
            sock.listen(1)
    return pg


def install(binary, size, digest):
    if type(size) is not int or size <= 0:
        raise ValueError("invalid validator size")
    checksum = hashlib.sha256()
    with binary.open("xb") as output:
        while size:
            chunk = sys.stdin.buffer.read(min(size, 1024 * 1024))
            if not chunk:
                raise EOFError
            checksum.update(chunk)
            output.write(chunk)
            size -= len(chunk)
    if checksum.hexdigest() != digest:
        raise ValueError("validator transfer checksum mismatch")
    binary.chmod(0o700)


def finish(process, sig=signal.SIGKILL):
    if process.poll() is None:
        process.send_signal(sig)
        process.wait(timeout=20)


def alive(process):
    if process.poll() is not None:
        raise RuntimeError(f"{Path(process.args[0]).name} exited with {process.returncode}")


def wait_for(process, ready, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        alive(process)
        if ready():
            return
        # No further commands are sent during setup. Detect a closed SSH pipe.
        if select.select([sys.stdin.buffer], [], [], 0.2)[0]:
            raise EOFError
    raise TimeoutError(f"{Path(process.args[0]).name} did not become ready")


def stop_with_pending(validator, psql, options, sql):
    """Pause block writes until an actual submission reaches this disposable inbox."""
    # Keep the lock inside a dedicated client transaction. Both the server timer
    # and closing the pipe release it even if the SSH coordinator disappears.
    client_options = dict(options, stdin=subprocess.PIPE, env=dict(options["env"], PGAPPNAME="ves-pending-drill"))
    with subprocess.Popen(psql, **client_options) as blocker:
        try:
            blocker.stdin.write(b"""BEGIN;
                SET LOCAL lock_timeout = '2s';
                SET LOCAL idle_in_transaction_session_timeout = '10s';
                LOCK TABLE ves_consensus_blocks IN SHARE MODE;
            """)
            blocker.stdin.flush()

            def held_with_pending():
                return sql("""SELECT EXISTS (
                    SELECT 1 FROM pg_locks l JOIN pg_stat_activity a ON l.pid = a.pid
                    WHERE a.application_name = 'ves-pending-drill' AND l.mode = 'ShareLock'
                      AND l.granted AND l.relation = 'ves_consensus_blocks'::regclass
                ) AND EXISTS (SELECT 1 FROM ves_consensus_pending)""") == "t"

            wait_for(blocker, held_with_pending, 6)
            alive(validator)
            finish(validator)
        finally:
            blocker.stdin.close()
            blocker.wait(timeout=15)


def run(stack, spec, pg, setup):
    root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="ves-host-", dir="/tmp")))
    binary = root / "ves-validator"
    install(binary, setup["size"], setup["sha256"])
    log = stack.enter_context((root / "process.log").open("ab"))
    # Never inherit an operator's database, TLS or API settings.
    env = dict(PATH=os.environ["PATH"], HOME=str(root), LC_ALL="C",
               PGHOST=str(root), PGPORT="5432", PGUSER="validator", PGDATABASE="postgres")
    options = dict(cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
    subprocess.run([pg / "initdb", "-D", "db", "-U", "validator", "-A", "trust",
                    "-E", "UTF8", "--no-locale"], check=True, timeout=60, **options)
    psql = [pg / "psql", "-XAt", "-v", "ON_ERROR_STOP=1"]

    def start_database():
        child = subprocess.Popen([pg / "postgres", "-D", "db", "-k", root, "-c", "listen_addresses=",
                                  "-c", "unix_socket_permissions=0700"], **options)
        stack.callback(finish, child, signal.SIGINT)
        wait_for(child, lambda: subprocess.run([*psql, "-c", "SELECT 1"], timeout=5, **options).returncode == 0, 30)
        return child

    server = start_database()

    identity = root / "identity"
    key = identity / "identity.key"
    subprocess.run([binary, "identity-keygen", setup["chain"], spec["peer"], identity],
                   check=True, timeout=20, **options)
    tls = root / "tls"
    tls.mkdir()
    subprocess.run(["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-subj", "/CN=ves-benchmark", "-keyout", tls / "key.pem",
                    "-out", tls / "request.pem"], check=True, timeout=20, **options)
    reply(dict(peer=json.loads((identity / "peer.json").read_bytes()), csr=(tls / "request.pem").read_text()))

    genesis = root / "genesis.json"
    genesis.write_text(receive()["genesis"])
    state = root / "state"
    committee = state / "committee.json"
    bootstrap = subprocess.Popen([binary, "bootstrap", genesis, key, state], **options)
    stack.callback(finish, bootstrap)
    try:
        wait_for(bootstrap, committee.is_file, 180)
    except (RuntimeError, TimeoutError) as exc:
        # Keep the log private. Surface only known validator error categories.
        with (root / "process.log").open("rb") as handle:
            handle.seek(max(0, os.fstat(handle.fileno()).st_size - 4096))
            tail = handle.read(4096)
        categories = ("DKG failed", "missing DKG share", "ceremony stopped", "network stopped")
        reason = next((label for label in categories if label.encode() in tail), str(exc))
        raise RuntimeError(f"validator bootstrap failed ({reason})") from exc
    # Stay in bootstrap until all four nodes have finished exchanging shares.
    reply(dict(committee=committee.read_text()))
    launch = receive()
    finish(bootstrap)
    (tls / "cert.pem").write_text(launch["cert"])
    (tls / "ca.pem").write_text(launch["ca"])
    policy = root / "policy.json"
    policy.write_text(launch["policy"])
    env.update(DATABASE_URL=f"postgresql://validator@localhost/postgres?host={quote(str(root), safe='')}",
               VES_VALIDATOR_API_TLS_DIR=str(tls), VES_VALIDATOR_API_POLICY=str(policy))

    def start():
        command = [binary, "run", committee, key, state, spec["api"], "--simplex-profile", setup["profile"]]
        if setup.get("peerProfile"):
            command.extend(["--peer-profile", setup["peerProfile"]])
        child = subprocess.Popen(command, **options)
        stack.callback(finish, child)
        return child

    def sql(statement):
        return subprocess.check_output([*psql, "-c", statement], env=env, stdin=subprocess.DEVNULL,
                                       stderr=log, text=True, timeout=30).strip()

    before = None
    pending_ids = set()
    validator = start()
    reply("started")
    while True:
        if server:
            alive(server)
        if validator:
            alive(validator)
        if not select.select([sys.stdin.buffer], [], [], 1)[0]:
            continue
        command = receive()
        if command == "stop" and validator:
            if spec.get("waitForPending"):
                stop_with_pending(validator, psql, options, sql)
            else:
                finish(validator)
            validator = None
            if not spec.get("crashPostgres"):
                reply("stopped")
                continue
            # Let the terminated validator's last SQL transactions resolve before hashing.
            wait_for(server, lambda: sql("SELECT count(*) FROM pg_stat_activity WHERE "
                                         "backend_type='client backend' AND pid <> pg_backend_pid()") == "0", 15)
            before = database_snapshot(sql, pending_ids)
            # Immediate shutdown affects only the postmaster we started in this temporary directory.
            alive(server)
            finish(server, signal.SIGQUIT)
            server = None
            control = subprocess.check_output([pg / "pg_controldata", "-D", "db"], cwd=root, env=env,
                                              stdin=subprocess.DEVNULL, stderr=log, text=True, timeout=10)
            reply(dict(before=before, shutdownState=shutdown_state(control),
                       waitedForPending=spec.get("waitForPending", False)))
        elif command == "restart" and not validator:
            if not server:
                begin = time.monotonic()
                server = start_database()
                ready = time.monotonic()
                after = database_snapshot(sql)
                checked = time.monotonic()
                # Never let replay repair or obscure a difference in the recovered contents.
                if after == before:
                    validator = start()
                reply(dict(after=after, sqlReadyMs=round((ready - begin) * 1000, 3),
                           snapshotCheckMs=round((checked - ready) * 1000, 3), started=validator is not None))
                continue
            validator = start()
            reply("started")
        elif command == "order" and validator:
            query = "SELECT sequence_number, event_id FROM ves_events ORDER BY sequence_number"
            reply(sql(query).splitlines())
        elif command == "ledger" and validator:
            if sql("SELECT COUNT(*) FROM ves_consensus_pending") != "0":
                raise RuntimeError("durable inbox has not drained")
            if pending_ids:
                # Keep IDs local. An empty inbox alone cannot distinguish delivery from loss.
                decided = sql(f"SELECT event_id FROM ves_consensus_outcomes WHERE height > {before['height']}")
                if not pending_ids.issubset(decided.splitlines()):
                    raise RuntimeError("recovered inbox contains events without new decisions")
            reply(ledger_digests(sql))
        else:
            raise ValueError("invalid voter command or state")


def disconnected(*_):
    raise EOFError


if __name__ == "__main__":
    os.umask(0o077)
    signal.signal(signal.SIGHUP, disconnected)
    signal.signal(signal.SIGTERM, disconnected)
    try:
        spec = receive()
        pg = preflight(spec)
        reply(host_tokens(spec["challenge"]))
        with ExitStack() as stack:
            run(stack, spec, pg, receive())
    except EOFError:
        pass

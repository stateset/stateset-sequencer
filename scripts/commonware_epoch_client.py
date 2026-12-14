"""Test a client's epoch limit against real certificates and interrupted writes."""

import json
import socket
import subprocess
from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread


@contextmanager
def silent_endpoints(count):
    """Complete TCP handshakes but never answer HTTP requests."""
    with ExitStack() as stack:
        addresses = []
        for _ in range(count):
            listener = stack.enter_context(socket.socket())
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            addresses.append(f"127.0.0.1:{listener.getsockname()[1]}")
        yield addresses


def check_epoch_client(binary, committee, work, length, call, wait, execute):
    request = work / "initial-request.json"
    proofs = work / "submission"
    subprocess.run([binary, "prepare-request", committee, "0", request,
                    work / "event-0.json", work / "event-1.json"], check=True)
    original = request.read_bytes()
    batch = json.loads(original)

    # The original standby is an observer in epoch zero and a voter in both
    # subsequent epochs. Capture tips signed by the running network.
    def tip(epoch):
        code, value = call(4, "finality")
        if code != 200 or (value["header"]["height"] + 1) // length < epoch:
            return None
        assert (value["header"]["height"] + 1) // length == epoch
        return value

    initial = wait(lambda: tip(0), timeout=70)
    first = wait(lambda: tip(1), timeout=90)
    seen = []

    class Endpoint(BaseHTTPRequestHandler):
        current = initial
        next_tip = None
        forward = False

        def log_message(self, *args):
            pass

        def reply(self, code, value):
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(value).encode())

        def do_GET(self):
            if self.path == "/v1/finality":
                return self.reply(200, self.current)
            if self.path.startswith("/v1/receipts/"):
                code, value = call(4, self.path[len("/v1/"):])
                return self.reply(code or 503, value)
            self.reply(404, {})

        def do_POST(self):
            assert self.path == "/v1/replicate"
            body = self.rfile.read(int(self.headers["Content-Length"]))
            seen.append(json.loads(body))
            if self.next_tip:
                Endpoint.current, Endpoint.next_tip = self.next_tip, None
                return self.reply(503, {})
            if not self.forward:
                return self.reply(503, {})
            code, value = call(4, "replicate", body, timeout=7)
            self.reply(code or 503, value)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Endpoint)
    address = f"127.0.0.1:{server.server_port}"
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        submit = [binary, "submit", committee, request, proofs]
        offline = [binary, "verify-submission", committee, request, proofs]
        bounded = ["--through-epoch", "2"]
        retry = [*submit, "1", *bounded, address]

        # A higher height with an invalid certificate must never authorize
        # different admission bytes.
        Endpoint.current = dict(first, header=dict(first["header"], height=length * 2))
        execute(retry, valid=False, reason=b"no verified replication proof")
        assert seen and all(item == batch for item in seen)
        assert not list(proofs.iterdir())
        seen.clear()
        Endpoint.current = first
        execute(retry, valid=False, reason=b"no verified replication proof")
        assert seen and seen[0]["epoch"] == 1 and seen[0]["challenge"] != batch["challenge"]
        assert all(item == seen[0] for item in seen)
        advanced = seen[0]
        assert advanced["events"] == batch["events"]
        assert (proofs / "advance-1.json").is_file()
        assert not (proofs / "replication.json").exists()

        seen.clear()
        Endpoint.current = initial
        execute([*submit, "1", address], valid=False, reason=b"requires --through-epoch")
        assert not seen
        execute(retry, valid=False, reason=b"no verified replication proof")
        assert seen and all(item == advanced for item in seen)
        print("Rejected a forged tip and resumed the same challenge despite a stale tip", flush=True)

        second = wait(lambda: tip(2), timeout=90)
        seen.clear()
        Endpoint.current = second
        execute([*submit, "5", "--through-epoch", "1", address], valid=False,
                reason=b"exceeds authorized limit")
        assert not seen and not (proofs / "advance-2.json").exists()

        # The first attempt stalls in epoch one. Expose the newer certificate
        # only after the client has tried its saved request in this invocation.
        Endpoint.current, Endpoint.next_tip, Endpoint.forward = first, second, True
        result = execute([*submit, "15", *bounded, address])
        assert seen[0] == advanced and seen[-1]["epoch"] == 2
        assert seen[-1]["challenge"] not in (batch["challenge"], advanced["challenge"])
        assert all(r["network"] == batch["network"] and r["events"] == batch["events"] for r in seen)
        assert request.read_bytes() == original
        assert result["replicationEpoch"] == 2 and result["replicationVerified"]
        assert [r["decision"] for r in result["events"]] == [
            {"accepted": {"sequence": 1}}, {"version_conflict": {"actual": 1}}]
        assert result == execute([*offline, *bounded])
        execute(offline, valid=False)
        execute([*offline, "--through-epoch", "1"], valid=False)
        seen.clear()
        assert result == execute(retry)
        assert not seen

        record = proofs / "advance-2.json"
        raw = record.read_bytes()
        damaged = json.loads(raw)
        damaged["tip"]["header"]["height"] += 1
        record.write_text(json.dumps(damaged))
        execute([*offline, *bounded], valid=False, reason=b"invalid saved finality certificate")
        execute(retry, valid=False, reason=b"invalid saved finality certificate")
        assert not seen
        record.write_bytes(raw)
        print("Verified two certified advances, the caller's epoch limit and the original signed events",
              flush=True)
        # Four sockets accept TCP but never send HTTP replies. The only
        # responsive endpoint sits behind a full wave of certificate probes.
        with silent_endpoints(4) as silent:
            recovered = execute([binary, "submit", committee, request, work / "outage",
                                 "4", *bounded, *silent, address])
            assert recovered == result
            assert seen and all(r == seen[0] and r["epoch"] == 2 for r in seen)
        print("A fifth endpoint supplied the certificate and receipts while four were silent", flush=True)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

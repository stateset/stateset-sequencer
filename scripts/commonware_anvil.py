"""Throwaway local SetRegistry for the optional Commonware relayer test."""

from contextlib import contextmanager
import json
from pathlib import Path
import shutil
import socket
import subprocess
import time
from urllib import request


def load_artifacts(directory):
    """Check the local contract build before creating a validator network."""
    def artifact(name):
        return json.loads((directory / (name + ".sol") / (name + ".json")).read_bytes())

    implementation = artifact("SetRegistry")
    required = {"batchExists(bytes32)", "getHeadSequence(bytes32,bytes32)",
                "getBatchCommitment(bytes32)", "initialize(address,address)", "totalCommitments()",
                "commitBatch(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint64,uint64,uint32)"}
    missing = required.difference(implementation["methodIdentifiers"])
    if missing:
        raise ValueError(f"rebuild the SetRegistry artifact in {directory}, missing {sorted(missing)}")
    return implementation, artifact("ERC1967Proxy")


@contextmanager
def registry(root, artifacts):
    implementation, proxy_contract = load_artifacts(artifacts) if isinstance(artifacts, Path) else artifacts
    executable = shutil.which("anvil") or Path.home() / ".foundry/bin/anvil"
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    url = f"http://127.0.0.1:{port}"
    config = root / "anvil.json"
    # Never sign against an operator's RPC, wallet or contract. This test
    # generates its own funded accounts on an isolated loopback chain.
    with open(root / "local-chain.log", "wb") as log:
        chain = subprocess.Popen(
            [executable, "--host", "127.0.0.1", "--port", str(port),
             "--mnemonic-random", "12", "--config-out", config, "--chain-id", "31337",
             "--silent"], stdout=log, stderr=log)
    try:
        for _ in range(200):
            if chain.poll() is not None:
                raise RuntimeError("Anvil exited during startup")
            if config.exists() and config.stat().st_size:
                break
            time.sleep(.05)
        accounts = json.loads(config.read_bytes())
        owner = accounts["available_accounts"][0]
        client = request.build_opener(request.ProxyHandler({}))

        def rpc(method, params):
            body = json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)).encode()
            req = request.Request(url, body, {"Content-Type": "application/json"})
            with client.open(req, timeout=5) as response:
                data = json.load(response)
            if "error" in data:
                raise RuntimeError(data["error"]["message"])
            return data["result"]

        def deploy(contract, args=""):
            data = contract["bytecode"]["object"] + args
            tx = rpc("eth_sendTransaction", [{"from": owner, "data": data, "gas": "0xb71b00"}])
            for _ in range(100):
                receipt = rpc("eth_getTransactionReceipt", [tx])
                if receipt:
                    break
                time.sleep(.05)
            assert receipt and receipt["status"] == "0x1", "local deployment failed"
            return receipt["contractAddress"]

        selectors = implementation["methodIdentifiers"]
        target = deploy(implementation)
        init = selectors["initialize(address,address)"] + owner[2:].zfill(64) * 2
        # ERC1967Proxy(address implementation, bytes initialization)
        args = (target[2:].zfill(64) + f"{64:064x}{len(init)//2:064x}"
                + init.ljust(((len(init)+63)//64)*64, "0"))
        proxy = deploy(proxy_contract, args)

        def count():
            data = "0x" + selectors["totalCommitments()"]
            return int(rpc("eth_call", [{"to": proxy, "data": data}, "latest"]), 16)

        assert count() == 0
        env = dict(L2_RPC_URL=url, SET_REGISTRY_ADDRESS=proxy, L2_CHAIN_ID="31337",
                   SEQUENCER_PRIVATE_KEY=accounts["private_keys"][0],
                   ANCHOR_INTERVAL_SECS="5", ANCHOR_BATCH_THRESHOLD="10",
                   ANCHOR_FINALITY_CONFIRMATIONS="1", ANCHOR_FINALITY_POLL_SECS="5")
        yield env, count
    finally:
        chain.terminate()
        chain.wait(timeout=10)

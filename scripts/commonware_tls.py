"""Disposable certificate authorities and independently generated validator keys."""

import json
import os
import shutil
import socket
import ssl
import subprocess
from http.client import HTTPConnection, HTTPSConnection, HTTPException


def assemble(binary, work, peers, length, rotate):
    # Retain only the fixture agent's grants and events from init-local.
    # Each participant creates its own key, including the optional standby.
    template = json.loads((work / "genesis.json").read_text())
    chain = template["chain_id"]
    grants = work / "grants.json"
    grants.write_text(json.dumps(template["agents"]))
    records = []
    for i, address in enumerate(peers):
        host = work / f"host-{i}"
        cmd = [binary, "identity-keygen", chain, address, host]
        subprocess.run(cmd + (["--standby"] if i == 4 else []), check=True)
        records.append(host / "peer.json")
    genesis = work / "distributed.json"
    options = ["--rotating", str(length)] if rotate else []
    command = [binary, "init-network", chain, grants]
    subprocess.run([*command, genesis, *options, *records], check=True)
    rebuilt = work / "reconstructed.json"
    subprocess.run([*command, rebuilt, *options, *reversed(records)], check=True)
    assert rebuilt.read_bytes() == genesis.read_bytes()
    forged = work / "forged.json"
    record = json.loads(records[0].read_text())
    record["record"]["address"] = "127.0.0.1:1"
    forged.write_text(json.dumps(record))
    bad = work / "invalid.json"
    rejected = subprocess.run([*command, bad, *options, forged, *records[1:]], capture_output=True)
    assert rejected.returncode and b"invalid signed peer" in rejected.stderr and not bad.exists()
    print("Assembled identical genesis manifests from signed peer records and rejected an altered address",
          flush=True)
    return genesis


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def authority(path):
    path.mkdir(mode=0o700)
    # Some system profiles add their own basicConstraints to req -x509.
    profile = path / "authority.cnf"
    profile.write_text("[req]\ndistinguished_name=dn\n[dn]\n")
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-config", profile,
            "-nodes", "-days", "2", "-subj", f"/CN={path.name}",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", path / "key.pem", "-out", path / "ca.pem")
    return path


def issue(path, issuer, trust, ip=None):
    path.mkdir(mode=0o700)
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-subj", f"/CN={path.name}", "-keyout", path / "key.pem",
            "-out", path / "request.pem")
    (path / "key.pem").chmod(0o600)
    return sign_request(path, issuer, trust, ip)


def sign_request(path, issuer, trust, ip=None):
    """Sign a local or remote CSR with the address assigned by the coordinator."""
    extensions = "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
    extensions += f"extendedKeyUsage=serverAuth\nsubjectAltName=IP:{ip}\n" if ip else "extendedKeyUsage=clientAuth\n"
    (path / "extensions").write_text(extensions)
    openssl("x509", "-req", "-in", path / "request.pem", "-CA", issuer / "ca.pem",
            "-CAkey", issuer / "key.pem", "-set_serial", "0x" + os.urandom(16).hex(),
            "-days", "1", "-extfile", path / "extensions", "-out", path / "cert.pem")
    shutil.copyfile(trust / "ca.pem", path / "ca.pem")
    return path


def context(path, with_cert=True):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile=str(path / "ca.pem"))
    if with_cert:
        ctx.load_cert_chain(path / "cert.pem", path / "key.pem")
    return ctx


class Certificates:
    def __init__(self, root, addresses):
        servers = authority(root / "test-server-ca")
        clients = authority(root / "test-client-ca")
        foreign = authority(root / "test-foreign-ca")
        self.servers = [issue(root / f"server-{i}", servers, clients, addr.rsplit(":", 1)[0])
                        for i, addr in enumerate(addresses)]
        self.wrong_ip = issue(root / "other-host", servers, clients, "127.0.0.99")
        self.client = issue(root / "test-client", clients, servers)
        self.foreign = issue(root / "unauthorized", foreign, servers)
        self.wrong_ca = issue(root / "wrong-ca", clients, foreign)
        self.context = context(self.client)

    def check_listener(self, address):
        # A 401 is an HTTP response. These callers must fail before HTTP.
        for client in [HTTPConnection(address, timeout=3),
                       HTTPSConnection(address, context=context(self.client, False), timeout=3),
                       HTTPSConnection(address, context=context(self.foreign), timeout=3),
                       HTTPSConnection(address, context=context(self.wrong_ca), timeout=3)]:
            try:
                client.request("GET", "/v1/head")
                client.getresponse()
            except (HTTPException, OSError):
                pass
            else:
                raise AssertionError("untrusted caller reached the API")
            finally:
                client.close()
        host, port = address.rsplit(":", 1)
        with socket.create_connection((host, int(port)), timeout=3) as raw:
            try:
                self.context.wrap_socket(raw, server_hostname="127.0.0.2").close()
            except ssl.SSLCertVerificationError:
                pass
            else:
                raise AssertionError("unexpected server IP accepted")
        print("Rejected plaintext, missing and foreign client certificates, and wrong server IP or issuer",
              flush=True)

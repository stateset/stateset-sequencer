# Run Commonware validators on a private network

Use one validator per host, one database per validator and distinct signing
keys. This guide uses four voting hosts at `10.40.0.11` through `10.40.0.14`
on a routed private subnet. Replace these addresses with the actual addresses
on the hosts. Both the advertised peer address and the API address must be
local to the corresponding host. Keep the clocks synchronized.

| Traffic | Example port | Trust boundary |
| --- | --- | --- |
| Commonware peers and DKG | TCP 18200 | Ed25519 peer identities from the agreed manifest and Commonware's encrypted transport |
| Validator API | TCP 18300 | Mutual TLS 1.3 plus the validator's per-role bearer credential |
| PostgreSQL | Local socket or private database connection | Only the owning validator and its authorized workers |

Restrict the peer port to committee members and incoming participants.
Restrict the API port to authorized clients and operators. Peer IP checks
remain enabled. Use directly routed addresses with matching source IPs.
The private setup accepts RFC 1918 IPv4 or unique local IPv6 addresses.
Use bracketed IPv6 sockets. The CLI also supports loopback for local testing.
Keep public endpoints and wildcard binds out of the manifest.

To evaluate four candidate hosts before provisioning a persistent network,
use the [disposable SSH benchmark](COMMONWARE_SSH_BENCHMARK.md).
It generates fresh keys on each host and removes the test databases at exit.

## Try the complete flow locally

Use the [build prerequisites](COMMONWARE.md#run-four-validators) and OpenSSL.
These commands create temporary identities, databases, dedicated test
certificate authorities, TLS keys and credentials. The test verifies the
same manifest in two input orders, rejects an altered signed address,
exercises certificate failures and verifies receipts after a committee change.

```sh
cargo +1.99.0 build --locked --features commonware --bin ves-validator
python3 scripts/test_commonware.py --mtls --rotate
python3 scripts/test_commonware.py --serve --mtls
```

The launcher uses separate processes on **one machine**. Use the commands
below to provision separate hosts. Never distribute the launcher's temporary
private keys.

### Test private IPs and quorum loss on Linux

For a closer approximation of a routed deployment, run the integration
tests as a regular user on a machine with unprivileged user and network
namespaces, `iproute2` and `util-linux`.

```sh
python3 scripts/test_commonware.py --private-net
python3 scripts/test_commonware.py --private-net --rotate
python3 scripts/test_commonware.py --private-net --simplex-profile lan
python3 scripts/test_commonware.py --private-net --rotate --simplex-profile lan
python3 scripts/test_commonware.py --private-net --rotate --simplex-profile wan
```

The launcher creates a temporary bridge and a separate network namespace
for each validator. Each participant binds the same two ports on its own
`10.203.0.x` address. The client has a separate address. The test subnet
has no external route. PostgreSQL remains outside these namespaces with
one database per validator and a shared filesystem socket. No host bridge,
firewall rule or route needs to change.

Both committee modes stop one validator, submit a signed event and verify the receipt
from the restarted validator. The fixed test also drops two network links
and checks that the remaining pair cannot issue a quorum acknowledgment or
finalize a new event. After reconnecting the links, all four validators
must prove the same outcome without a second submission. The rotating test
exercises resharing and a certified admission in a later epoch.

### Measure verified submissions

For [measurements across sites](COMMONWARE_SSH_BENCHMARK.md#run-the-benchmark),
use the SSH controller. The local commands below share its proof and
replica checks and can also emulate peer delay and loss.

The benchmark runs on a fresh fixed committee. Set the number of measured
batches per phase, events per batch and maximum concurrent submissions.
For a repeatable comparison, use the repository's optimized benchmark
profile and the same binary for the clients and validators. These examples
use the consensus feature without STARK or other default features.

```sh
cargo +1.99.0 build --locked --profile bench --no-default-features --features commonware --bin ves-validator
export VALIDATOR_BIN="$PWD/target/release/ves-validator"
python3 scripts/test_commonware.py --private-net --benchmark 100 8 2
python3 scripts/test_commonware.py --private-net --benchmark 100 8 2 --pipeline
python3 scripts/test_commonware.py --private-net --benchmark 100 8 2 --pipeline --simplex-profile lan
python3 scripts/test_commonware.py --private-net --benchmark 100 8 2 --pipeline --simplex-profile wan
```

Omit `--private-net` to use loopback with mutual TLS. Both modes generate
independent signed events for one tenant and store. Each event targets a
different entity and has a distinct command ID. The first phase uses four
voters. The second stops one voter and directs requests to the remaining
three. Each phase starts with one warm-up batch. Its latency appears
separately in `warmupLatencyMs` and is excluded from throughput and
percentiles. The three-voter warm-up records the first submission after
the outage.

A quorum can advance before every pair of validators has connected.
Before the four-voter warm-up, the harness waits for every validator to
have an active connection and at least one observed vote from each peer.
The `startup` object records the counts per voter at readiness and after
request preparation, then any additional wait in milliseconds. This
check applies only to the initial benchmark setup. It adds no wait between
stopping voter 0 and testing the surviving committee.

The JSON result includes events per second, distinct blocks containing
measured events and nearest-rank p50, p95 and p99 batch latencies. Both
modes measure throughput from wall time including CLI startup, TLS setup,
quorum admission, finalization, proof verification and durable file writes.
Signing, preparation of request files and a second offline verification
happen outside the timed run.

* `submit` launches one process per batch and measures its full lifetime.
* `--pipeline` runs [one shared client](COMMONWARE.md#pipeline-independent-submissions)
  per phase. Each job's latency starts after dequeue and loading the request
  file. `stagesMs` separates local validation and cache checks, quorum
  admission including connection setup, and receipt collection. The last
  stage includes waiting for finality, polling, verification and saving
  receipts. It cannot isolate consensus time by itself.

The harness checks the active [Simplex settings](COMMONWARE.md#choose-simplex-timeouts)
on each voter, including after the stopped process rejoins. It samples
OpenMetrics on voter 1 before the warm-up, after it and after the timed
submissions. `warmupSimplex` and `simplex` report changes in the current
view, nullifications and local timeout counters by reason.
`offlineLeaderTimeoutsByReason` counts only timeouts attributed to voter 0
while it was stopped. Entries are local observations and may differ across
replicas. Each run creates a new committee, so leader schedules can vary.

Proposers wait up to 350 ms for idle blocks. When the durable inbox has
events missing from the proposed parent, the leader gathers submissions
for up to 50 ms within that interval. Actual block times also depend on
voting, leader availability and storage.

The harness fails on a rejected event, invalid proof, timeout or inconsistent
replica. It restarts the stopped voter and compares the ordered IDs and
sequence numbers on every replica, including warm-up events. Use identical
build profiles, hardware and parameters for comparisons. These measurements
include client overhead and share one machine's CPU and disk. They do not
establish regional network latency or maximum consensus throughput.

### Emulate peer delay and packet loss

Add `--peer-network` to a fixed-committee `--private-net --benchmark` run.
Use the optimized binary from the preceding section. The host needs
`tc` from iproute2 and kernel support for `prio`, `u32` and `netem`.
The harness applies the rules only inside the temporary network namespace.
Omit this option to leave all links unchanged.

The two options are independent. `--peer-network wan` emulates the
80 ms link below. `--simplex-profile wan` selects validator timers.
For example, to test those timers over a longer, lossy path, run

```sh
python3 scripts/test_commonware.py --private-net --benchmark 40 8 2 \
  --pipeline --peer-network long-haul --simplex-profile wan
```

| Peer network | One-way delay | Jitter | Random packet loss |
| --- | ---: | ---: | ---: |
| `regional` | 20 ms | 5 ms | 0 |
| `wan` | 80 ms | 15 ms | 0 |
| `lossy` | 80 ms | 15 ms | 0.5% |
| `long-haul` | 180 ms | 30 ms | 0.5% |
| `asymmetric` into voter 3 | 200 ms | 30 ms | 0 |
| `asymmetric` into every other voter | 20 ms | 5 ms | 0 |

Run the three profiles with the same load and repeat with fresh committees.

```sh
for network in regional wan lossy long-haul asymmetric; do
  for profile in standard wan lan; do
    python3 scripts/test_commonware.py --private-net --benchmark 40 8 2 \
      --pipeline --peer-network "$network" --simplex-profile "$profile" || exit 1
  done
done
```

The harness first completes key generation, discovery and the peer vote
check on local links. It then applies delay and loss at the receiving end
of each peer path, before the first warm-up. The rules stay active during
the outage and voter 0's recovery. In the asymmetric case, messages from
voter 1 to voter 3 take about 200 ms, and replies take about 20 ms.
Voter 3 stays online and is required for quorum once voter 0 stops.
The client API and PostgreSQL socket remain local. TCP retransmission,
packet reordering from jitter and scheduling on the shared host can all
affect the observed timings.

The JSON includes the configuration in `peerNetwork.receivers`. Each
phase reports `peerTraffic` with the change in Linux queue counters for
packets sent and dropped to each active voter during the measurement.
Each queue must forward traffic. Random loss can produce zero drops in
a short test. Check the counters before drawing conclusions about loss.
`simplexByVoter` and `warmupSimplexByVoter` provide local observations
from each active voter. Subtract `offlineLeaderTimeoutsByReason` from
`timeoutsByReason` per voter to identify timeouts attributed to running
leaders. Multiple voters can time out in the same view.

### Choose a profile for deployment

Start with `standard` for cross-region traffic, variable storage latency
or links you have yet to measure. Keep it if running leaders repeatedly
hit the shorter proposal or certification deadlines. In particular,
test the slowest voter with one of the faster voters offline. A healthy
four-voter quorum can conceal delays on a path that becomes essential
when only three voters remain.

Test `wan` if an offline voter repeatedly delays progress on a wide-area
network. It keeps the standard proposal, certification and retry timers.
With a recently active quorum, a voter can vote early to leave a view
whose leader has been silent throughout the five-second lookback. The
first missed proposal may still incur the full two-second wait. Check
both the warm-up and the sustained three-voter phase.

Consider `lan` on a low-latency private network. Compare candidate
profiles with `standard` on representative hosts and batch sizes.
Check all of the following across multiple leader schedules.

* Compare four-voter p95 and p99, the first submission after the outage
  and the sustained three-voter latencies against your service targets.
* Check each voter's timeout reasons. Early `Inactivity` votes for the
  stopped leader are expected. Recurring `LeaderTimeout` or
  `CertificationTimeout` for running leaders warrant investigation.
* Require verified receipts, catch-up after restart and identical event
  order on every replica. Include periods of peak disk and CPU use.

To revert, [restore the standard profile](COMMONWARE.md#choose-simplex-timeouts)
one voter at a time. Wait for each to catch up and resume voting before
restarting the next one.

### Example measurements

These are client-visible batch p95 latencies in seconds from the initial
comparison of standard and LAN. Each phase measured 40
batches of eight events with two concurrent submissions. All ten runs
verified the receipts and recovered the same 656 ordered events on
each replica, including both warm-ups.

| Peer network | Four voters, standard | Four voters, LAN | Three voters, standard | Three voters, LAN |
| --- | ---: | ---: | ---: | ---: |
| Regional | 0.39 | 0.36 | 4.72 | 1.04 |
| WAN | 0.60 | 0.59 | 5.34 | 2.22 |
| Lossy | 0.93 | 0.62 | 4.39 | 0.97 |
| Long-haul | 1.58 | 1.29 | 5.09 | 3.19 |
| Asymmetric | 1.27 | 2.09 | 7.60 | 3.06 |

Only the LAN runs on long-haul and asymmetric links recorded timeouts
against running leaders during the measured phases. A separate repeat
of long-haul with LAN timers recorded 1.64 s with four voters and 3.45 s
with three. All replicas agreed again, but every surviving voter reported
certification timeouts. The asymmetric example shows how faster failover
can coexist with higher four-voter latency.

Treat these as exploratory results. The tests shared a Linux host with
changing CPU load, some runs overlapped, and both the leader schedule
and the packet delays varied between runs.

### Compare WAN with standard and LAN

The following six runs used one optimized binary and ran sequentially
on a single Linux host. Each measured phase used the same 40 batches of
eight events with concurrency two. Times are in seconds. The first
submission after stopping voter 0 is the three-voter warm-up, excluded
from p95. All four replicas agreed on 656 events after each restart.

| Peer network | Simplex profile | Four voters p95 | First after stop | Three voters p95 |
| --- | --- | ---: | ---: | ---: |
| Long-haul | Standard | 1.21 | 1.19 | 4.03 |
| Long-haul | WAN | 1.56 | 0.95 | 1.94 |
| Long-haul | LAN | 1.16 | 0.85 | 3.14 |
| Asymmetric | Standard | 0.81 | 3.86 | 6.43 |
| Asymmetric | WAN | 0.81 | 4.93 | 1.64 |
| Asymmetric | LAN | 1.25 | 1.90 | 1.49 |

WAN reduced sustained three-voter p95 compared with standard in both
cases. In the asymmetric WAN run the first submission waited through
a leader timeout for the stopped voter. The later measured phase recorded
only `Inactivity` timeouts against that voter.

On long-haul links, only LAN recorded certification timeouts against
running leaders. With asymmetric links and all four voters online, the
voters reported a total of three leader timeouts on standard, three on
WAN and 16 on LAN. Each voter observed one nullification on standard,
one on WAN and five on LAN. Each profile ran once per network with
new keys, so the leader schedules differed. Repeat on the intended
hosts before selecting a profile.

## Generate each identity on its own host

Build the same locked binary on every host. Each operator sets the same
network name and their own local IP. Use a fresh network name for each
ceremony. The example below is for the first voter.

```sh
umask 077
V=target/debug/ves-validator
NODE="$HOME/ves-validator"
mkdir -p "$NODE"
CHAIN=ves-private-01
IP=10.40.0.11
"$V" identity-keygen "$CHAIN" "$IP:18200" "$NODE/identity"
```

The command creates a new directory. Keep `identity/identity.key` on this
host. Send only `identity/peer.json` to the operator assembling genesis. The
record signs the network name, identity, address and role. The operator must
also verify the identity and address against the intended participant
through a trusted channel. A new participant can sign its own record.

For rotation add a fifth host at `10.40.0.15`. That host uses
`identity-keygen "$CHAIN" "$IP:18200" "$NODE/identity" --standby`
instead of the voter command. The standby joins after bootstrap.

## Assemble and verify genesis

On the coordinating machine, collect the four public records as
`peers/11.json` through `peers/14.json`. Prepare `grants.json` as a JSON array
of authorized agent grants. Use your own UUIDs, key identifiers, policies and
32-byte Ed25519 public keys encoded as lowercase hex. The following template
shows the field names.

```json
[
  {
    "store_id": "<store UUID>",
    "key_id": 1,
    "public_key": "<agent public key hex>",
    "policy": {
      "tenantId": "<tenant UUID>",
      "agentId": "<agent UUID>",
      "allowedEventTypes": ["order.*"],
      "allowedEntityTypes": ["order"],
      "requireBaseVersion": true,
      "maxPayloadBytes": 65536,
      "enabled": true
    }
  }
]
```

Use an explicit list of approved records. For a fixed committee run

```sh
"$V" init-network "$CHAIN" grants.json genesis.json \
  peers/11.json peers/12.json peers/13.json peers/14.json
sha256sum genesis.json
```

For a rotating network use the following command in place of the previous
one. `--rotating 1024` selects 1,024 blocks per epoch. Use `--governed 1024`
to enable quorum-approved replacements. Both modes require protected storage.

```sh
"$V" init-network "$CHAIN" grants.json genesis.json --rotating 1024 \
  peers/11.json peers/12.json peers/13.json peers/14.json peers/15.json
sha256sum genesis.json
```

Distribute `genesis.json` to `$NODE/genesis.json`. Have every operator
check the roster, grants, rotation policy and digest before participating.
The manifest contains no validator signing keys. Operators can reproduce
the same output from the same grants and records in any peer order.

## Bootstrap the committee

For rotating networks set `VES_EPOCH_KEYS_DIR` to a separate private path on
each participant's secret volume before bootstrap, join and every run.
Follow the [epoch storage instructions](COMMONWARE.md#protect-and-retire-epoch-secrets).
For a fixed network leave the variable unset.

Start these commands on all four voters at approximately the same time.

```sh
"$V" bootstrap "$NODE/genesis.json" "$NODE/identity/identity.key" "$NODE/state"
```

Wait for all four `$NODE/state/committee.json` files. Compare their
SHA-256 digests through a trusted channel. Stop the bootstrap processes
after everyone agrees. Distribute the agreed committee file to clients
and, for rotation, to the standby. On the standby only, run

```sh
"$V" join "$NODE/committee.json" "$NODE/identity/identity.key" "$NODE/state"
```

Keep each state directory private and preserve its vote journal across
restarts. Never run the same identity on two hosts.

## Provision mutual TLS and API roles

Each server and each client needs a separate directory. Use a dedicated
issuer for server certificates and another for client certificates.
Generate each private key on its own host. For example, to request a
certificate from your issuer, run the following once per identity with
a unique common name. Use a new directory.

```sh
umask 077
TLS="$NODE/api-tls"
mkdir "$TLS"
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -subj "/CN=ves-server-$IP" -keyout "$TLS/key.pem" -out "$TLS/request.pem"
```

Send the CSR to the appropriate issuer. Keep the unencrypted PEM key
private and single-linked with mode 0600. Install the issued chain with
the leaf first. Configure the issuer to sign the extensions below.

| File | On each validator | On each client |
| --- | --- | --- |
| `key.pem` | Server private key | Client private key |
| `cert.pem` | Server certificate with `serverAuth` and exact IP subject alternative name, followed by intermediates | Client certificate with `clientAuth`, followed by intermediates |
| `ca.pem` | Trusted client issuer roots | Trusted server issuer roots |

The clients use these roots exclusively and verify the destination IP.
A DNS name alone is insufficient. The API requires a certificate and a
role token. Any certificate trusted for the client role can present a
valid token. Keep both private. Rotate certificates by replacing the
files and restarting the affected process. Remove retired trust roots
after migrating clients and servers.

Generate API policies and role credentials from the agreed committee on
a trusted provisioning machine. Include the standby address for a rotating
network.

```sh
"$V" api-keygen committee.json api --mtls \
  10.40.0.11:18300 10.40.0.12:18300 10.40.0.13:18300 10.40.0.14:18300
```

Distribute the matching `api/policy/<address>.json` file to each validator
as `$NODE/api-policy.json`. Give clients only the necessary
[role directory](COMMONWARE.md#restrict-the-local-api), including its
`network` file. New TLS credentials carry an HTTPS binding. A missing TLS
directory causes an error before sending the bearer token. Once a node
has accepted a mutual TLS configuration its state marker blocks a
plaintext restart. Preserve the marker with its journal.

## Run and verify

Create the validator's dedicated database and set `DATABASE_URL` through
the host's secret manager. Start each validator with its own IP.

```sh
export VES_VALIDATOR_API_POLICY="$NODE/api-policy.json"
export VES_VALIDATOR_API_TLS_DIR="$NODE/api-tls"
"$V" run "$NODE/state/committee.json" "$NODE/identity/identity.key" \
  "$NODE/state" "$IP:18300"
```

On the client, put the issuer material, client certificate and client key
in `client-tls/`. With a read credential for the first endpoint, check
progress using the following command.

```sh
export VES_VALIDATOR_API_TLS_DIR="$PWD/client-tls"
curl --noproxy '*' --cacert client-tls/ca.pem --cert client-tls/cert.pem \
  --key client-tls/key.pem -fsS -H '@api/read/10.40.0.11:18300.header' \
  https://10.40.0.11:18300/v1/ready
```

Submit an event signed by an agent in the grants file. The example assumes
a fixed committee. For rotation, select the authorized epoch and
[retry limit](COMMONWARE.md#retry-across-committee-changes).

```sh
export VES_VALIDATOR_API_KEYS="$PWD/api/submit"
"$V" prepare-request committee.json 0 request.json signed-event.json
"$V" submit committee.json request.json proofs 30 10.40.0.11:18300 10.40.0.12:18300
"$V" verify-submission committee.json request.json proofs
```

Use read credentials and client TLS material for `wait-receipts`,
`snapshot` and `anchor`. Verification of saved proofs remains offline.
Before serving traffic, check finality from every host, stop one voter,
submit and verify a second event with the remaining quorum, then confirm
the restarted voter catches up. Measure latency and throughput on the
actual deployment before setting service targets.

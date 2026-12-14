# Commonware Simplex validator

`ves-validator` runs a permissioned VES network. Each validator has an Ed25519
peer identity, a private BLS12-381 share, a durable vote journal and a dedicated
PostgreSQL database. Four validators require three votes and tolerate one
Byzantine fault under Simplex's assumptions. Two online validators cannot
finalize a new event.

This is a **development network**. Genesis pins the initial roster and agent grants.
The default committee stays fixed. New networks can enable
[live committee rotation](#live-committee-rotation) and
[quorum-approved replacements](#replace-a-validator-after-genesis).
For [separate hosts on a private network](COMMONWARE_PRIVATE_NETWORK.md),
generate identities independently and use mutual TLS with role credentials.
The local HTTP interface supports [optional role-based access](#restrict-the-local-api). The optional
`prove` and `anchor` commands run in separate processes. Voting continues if
either worker stops. An accepted receipt establishes the committee's order
for a signed event. Compliance, external payments and L2 confirmations are
separate claims.

## Run four validators

The Commonware 2026.11.0 crates require Rust 1.95 or newer. The commands below
use Rust 1.99.0. Install the normal build prerequisites including `protoc`,
Python 3 and the PostgreSQL server and client tools. Run as a non-root user
with `pg_config` on PATH and `initdb`, `pg_ctl`, `createdb` and `psql` in its
reported binary directory.

```sh
cargo +1.99.0 build --locked --features commonware --bin ves-validator
python3 scripts/test_commonware.py --serve
```

The launcher creates a temporary, socket-only PostgreSQL cluster and four
databases, chooses available loopback ports, runs distributed key generation
(DKG), checks that every node produced the same public committee file and
starts the sequencers. It prints commands to submit a signed fixture, retrieve
its proof and verify it offline. Run those commands in a second terminal.
Wait for finalization before fetching the proof. Ctrl+C discards the cluster,
keys and data.

To run the automated tests instead, use the following commands after building.

```sh
cargo +1.99.0 test --locked --features commonware --lib
python3 scripts/test_commonware.py --execution-parity
python3 scripts/test_commonware.py --index-recovery --simplex-profile wan
python3 scripts/test_commonware.py --soak 10 1 4 --simplex-profile wan
python3 scripts/test_commonware.py --client
python3 scripts/test_commonware.py --client --rotate
python3 scripts/test_commonware.py --api-auth --rotate
python3 scripts/test_commonware.py --mtls --rotate
python3 scripts/test_commonware.py
```

The [Commonware workflow](../.github/workflows/commonware.yml) is required
by CI. It tests the [standalone release archive's binary](RELEASING.md)
and runs the library
tests, simulated Byzantine votes, the four-node test with the STARK worker
enabled, live network partitions, rotation, admission, archive sync and
complete roster turnover.
The [execution comparison](SEQUENCER_READINESS.md#compare-the-two-execution-paths)
checks the same signed commands against PostgreSQL and the validator's
deterministic execution rules.
On Linux, the [sustained load drill](SEQUENCER_READINESS.md#exercise-sustained-load-and-overload)
paces signed batches across two stores, pauses one projection, and fills
a validator's durable inbox during a quorum outage. Use an optimized build
and a longer run for capacity measurements.
The client test withholds a receipt, replays valid proofs for unrelated
requests and checks recovery with another validator. It also checks a
submission whose events originally finalized in different blocks.
With `--client --rotate`, it interrupts admission during two committee
changes, replays stale and altered certificates and stalls four endpoints
ahead of a healthy fifth validator.
The API access test rotates one node's credentials, rejects unauthorized
requests and verifies authenticated submission, recovery and archive export.
Omit `--rotate` to run it against the fixed committee.
The `--mtls` variant requires OpenSSL. It assembles genesis from signed
peer records and repeats the access test with dedicated certificate
authorities and mutual TLS. Use `--serve --mtls` for interactive testing.
The cluster test checks an invalid batch, accepted events, stale versions,
duplicate commands, cross-node receipts, certified stream updates, proof
tampering, quorum loss, crash recovery, catch-up and agreement on the final
history root. It also kills the only node holding a pending event, restores
the entire network and checks that the event appears exactly once. It exercises
both checkpoint recovery and fallback after corruption. It backs up two
independent BLS shares and restores one after simulated loss. It checks every
file in the stopped validator's journal for changes, rebuilds its database
from another node's archive and requires it to complete a three-vote quorum.

Exercise the optional workers with the same binary. The first command checks
proof generation and offline verification. The second also starts an isolated
Anvil chain and deploys SetRegistry behind an ERC1967 proxy. Pass a current
Foundry output directory containing `SetRegistry.sol/SetRegistry.json` and
`ERC1967Proxy.sol/ERC1967Proxy.json`. Install Anvil on PATH or in
`~/.foundry/bin`. The harness creates random local keys and ignores configured
L2 credentials.

```sh
python3 scripts/test_commonware.py --stark
python3 scripts/test_commonware.py --stark --anvil-contracts /path/to/set/contracts/out
```

The Anvil test checks the contract interface before starting the cluster.
It enables API authentication on one running validator, gives the relayer
read access, checks the chain ID and corrupts one Merkle root in a
disposable projection. The relayer must withhold that transaction and its
successors. After restoring the root, the test checks the registry's batch
count and all four local confirmations. The older `StateSetAnchor.sol` in
this repository has a different interface. Use the SetRegistry build
that exposes `batchExists(bytes32)` and `getBatchCommitment(bytes32)`.

## Operate the processes separately

For a persistent **local** example, create a new private directory outside
the repository. The following command creates four validator identity keys,
the genesis manifest and six signed test events. The fixture agent's private
key is discarded.

```sh
V=target/debug/ves-validator
NET="$HOME/ves-local"
"$V" init-local "$NET" 18200
```

Run the following command in four terminals with `i` set to 0, 1, 2 and 3.
Set `V` and `NET` in each shell. All processes use the same manifest and
different state directories.

```sh
i=0
"$V" bootstrap "$NET/genesis.json" "$NET/$i.key" "$NET/$i"
```

The bootstrap command uses a separate Ed25519-authenticated Commonware log
to agree on the public polynomial. Each validator stores its own share.
Leave every process running until all four files exist and their hashes agree.

```sh
sha256sum "$NET"/[0-3]/committee.json
```

Stop the bootstrap processes with Ctrl+C. Save a trusted copy of
`committee.json` for clients. Create four **fresh** databases on a PostgreSQL
instance you control. With your PostgreSQL credentials configured, run once
per terminal, using the same index as before.

```sh
createdb "ves_node_$i"
DATABASE_URL="postgresql://localhost/ves_node_$i" \
  "$V" run "$NET/$i/committee.json" "$NET/$i.key" "$NET/$i" "127.0.0.1:$((18300+i))"
```

On restart repeat only the `run` command with the same files and database.
Never clone an active signing identity, roll back its vote history or share
a database between validators. Treat the entire state directory as secret.
The working files are stored on disk without application-level encryption.
Preserve each validator's latest vote journal independently of its share
backup. Recovery after loss of voting history remains unsupported.

## Restrict the local API

The default devnet accepts anonymous requests from the local host. To try
authenticated access on a disposable network, run the following command.
The launcher prints examples that reference private files without displaying
the tokens. Add `--rotate` for a rotating committee.

```sh
python3 scripts/test_commonware.py --serve --api-auth
```

For a persistent network, generate one set of keys after bootstrap. Use the actual HTTP
addresses, including ports, and the trusted committee file. The command
requires a new output directory and prints no secrets.

```sh
C="$NET/0/committee.json"
API="$NET/api-keys"
"$V" api-keygen "$C" "$API" \
  127.0.0.1:18300 127.0.0.1:18301 127.0.0.1:18302 127.0.0.1:18303
```

Give each validator its own file from `policy/`. It contains the network,
listen address and SHA-256 hashes of three independent random tokens.
Use the following command in each validator terminal with its own `i`.
Stop the old process first if it is running.

```sh
ADDR="127.0.0.1:$((18300+i))"
VES_VALIDATOR_API_POLICY="$API/policy/$ADDR.json" \
  DATABASE_URL="postgresql://localhost/ves_node_$i" \
  "$V" run "$NET/$i/committee.json" "$NET/$i.key" "$NET/$i" "$ADDR"
```

The first valid policy creates `api-required` in the validator state
directory. Preserve it with the voting journal. Subsequent starts require
a valid policy for this committee and address. To rotate credentials,
generate a fresh set in another directory and restart one validator at a time
with its new policy. Switch clients to the corresponding new header files.
The old tokens stop working on that validator when it restarts.

| Client directory | Allowed operations |
| --- | --- |
| `read/` | GET and HEAD on the control API, including readiness, metrics, proofs and status |
| `submit/` | All reads plus POST to `/v1/events`, `/v1/batches` and `/v1/replicate` |
| `admin/` | All of the above plus checkpoint and membership requests |

Distribute only the necessary role directory. It includes a `network` file
and a private `<address>.header` per endpoint. Keep the filenames intact.
The Rust HTTP clients read `VES_VALIDATOR_API_KEYS`, check the network and
require an entry for every requested address before sending any request.
`submit` needs submission rights for new writes. `wait-receipts`, `snapshot`
and `anchor` need only read access. Offline verification needs no tokens.

```sh
"$V" prepare-request "$C" 0 "$NET/auth-request.json" "$NET/event-0.json"
VES_VALIDATOR_API_KEYS="$API/submit" \
  "$V" submit "$C" "$NET/auth-request.json" "$NET/auth-proofs" 30 \
  127.0.0.1:18300 127.0.0.1:18301
curl --noproxy '*' -fsS -H "@$API/read/127.0.0.1:18300.header" \
  http://127.0.0.1:18300/v1/ready
```

Add the appropriate header file to the other curl examples on a protected
node. Missing, invalid or duplicate bearer credentials return HTTP 401.
A valid token without the required permission returns 403. Existing event
signatures, membership approvals and consensus proof checks still apply.
Bearer tokens travel in plaintext over loopback. Use trusted local processes
and protect the key files. Anyone who obtains a token can use its permissions
on that endpoint until rotation. Keep these credentials out of shell
arguments, source control and logs.

## Choose Simplex timeouts

`ves-validator run` uses `standard` by default. For wide-area links, test
`--simplex-profile wan` to enable early voting on inactive leaders while
keeping the standard deadlines. For a private LAN with low network and
storage latency, test `--simplex-profile lan`. Either option works with
fixed and rotating committees and can be combined with `--peer-routes FILE`.
Rust callers can use `run_with_profile` and `SimplexProfile::Wan` or
`SimplexProfile::Lan`. The setting is local to the process and can be
changed at restart without replacing the committee or vote journal.

| Simplex setting | Standard | WAN | LAN |
| --- | ---: | ---: | ---: |
| Wait for a leader proposal | 2,000 ms | 2,000 ms | 800 ms |
| Certification deadline | 4,000 ms | 4,000 ms | 1,800 ms |
| Retry a vote to abandon the view | 1,000 ms | 1,000 ms | 400 ms |
| Inactivity window for early voting | Disabled | 5,000 ms | 2,500 ms |

In the WAN and LAN profiles, Commonware can vote to abandon a view early when it
has observed recent activity from a quorum and the selected leader has
been inactive. It can also respond early to the leader's own vote to
abandon the view. Commonware bounds these early attempts by the participant
count. A timeout never grants a signature, reduces the quorum, changes
committee membership or finalizes a block. The 350 ms idle proposal
interval is the same under all three profiles.

The WAN inactivity window covers one certification deadline plus one
retry interval. Each voter looks back at recent peer activity when it
enters a view. A leader that just stopped can still appear active, so
the first missed proposal can cost the full two seconds. Later views
led by the same silent voter can advance earlier once the remaining
quorum is active and that leader is absent from the window.

LAN's shorter deadlines leave less time for payload transfer, execution and
disk stalls. Compare the profiles with representative batch sizes, network
delay and a voter offline using the [private benchmark](COMMONWARE_PRIVATE_NETWORK.md#emulate-peer-delay-and-packet-loss).
The [WAN comparison](COMMONWARE_PRIVATE_NETWORK.md#compare-wan-with-standard-and-lan)
reports the first submission after an outage separately from sustained latency.
Use the [profile comparison runner](COMMONWARE_SSH_BENCHMARK.md#compare-all-three-timing-profiles)
to repeat all three profiles across multiple outage targets.
Check `GET /v1/status` on each node for the active `simplex` settings.
If healthy leaders repeatedly time out, check resource pressure and latency
and restart with `--simplex-profile standard` to restore the original timers.

## Configure peer reconnection

`ves-validator run` accepts an optional `--peer-profile`.
This selects how Commonware schedules outbound connections and how long
it waits between reservations for the same peer. A failed outbound dial
can temporarily delay an incoming connection from that peer.

| Profile | Dial interval across peers | Cooldown per peer |
| --- | ---: | ---: |
| `standard` (default) or `directed` on a private network | 1,000 ms | 5,000 ms |
| `standard` or `directed` on loopback | 500 ms | 1,000 ms |
| `responsive` or `directed-responsive` on either network | 250 ms | 1,000 ms |

The intervals control scheduling. Actual retries include jitter and
depend on the available peer addresses. The two responsive profiles
can generate more TCP attempts while a peer is down. The same
handshake limits still apply. A new attempt may arrive too soon for
the listener to accept it.

The experimental `directed` profile assigns one dialer per pair in a
**fixed committee**. It uses the standard timers. The experimental
`directed-responsive` profile uses the same assignment with faster
retries. Voters sort the
committee by Ed25519 public key. In a four-voter committee, each dials
the next voter in circular order. The lower index dials the higher
index in each opposite pair. The indices here are key ranks, which can
differ from the SSH inventory order. The other endpoint accepts the
connection. Both ends send messages over the authenticated link.

Only Commonware lookup uses this split. Broadcast and block recovery
retain the full fixed roster. The validator rejects both directed profiles with
scheduled or governed membership changes. Check that each assigned dialer
can reach its peer. A one-way routing failure can leave that pair
disconnected because the other side will never initiate a connection.
If using local peer forwarders, configure the route at the dialing end.

Bootstrap retains the standard settings. The choice for `run` is local
to each validator and leaves the committee, Simplex timers, signatures
and commit rules unchanged. Set the flag consistently on all voters and
on every restart. Inspect `peerTransport` in `GET /v1/status` for the
effective profile, dial frequency and reservation cooldown. To return
to the default, remove the option or specify `--peer-profile standard`
on restart. Use the [paired outage test](COMMONWARE_SSH_BENCHMARK.md#compare-peer-reconnection-profiles)
to measure the tradeoff on disposable hosts. The
[local comparison](SEQUENCER_READINESS.md#compare-directed-dialing-during-database-recovery)
includes catch-up times and missed latency targets for both profiles.

Rust callers that construct `ValidatorOptions` with an exhaustive struct
literal must add `peer_profile: PeerProfile::Standard` to keep the default
behavior. Callers using `..Default::default()` already select this profile.
Exhaustive matches on `PeerProfile` must now handle `PeerProfile::Directed`.

## Monitor finality

The validator's control API exposes a readiness probe and an
OpenMetrics endpoint. Use the address passed to `run`. All HTTP examples
below assume a local devnet. For private addresses, use HTTPS, a client
certificate and the appropriate [role credential](COMMONWARE_PRIVATE_NETWORK.md#run-and-verify).

```sh
curl -si http://127.0.0.1:18300/v1/ready
curl -fsS http://127.0.0.1:18300/metrics | grep '^ves_'
```

| Status | HTTP | Meaning |
| --- | --- | --- |
| `starting` | 503 | No new block has advanced this database since the process started. |
| `stalled` | 503 | The last advance was at least 15 seconds ago. |
| `catching_up` | 503 | The node recently advanced but knows of at least two more finalized blocks. |
| `advancing` | 200 | The local projection recently advanced and trails the known tip by at most one block. |

`height` is the last finalized block committed to PostgreSQL. Commonware
can announce a higher `knownHeight` before it delivers the intervening
blocks. The difference is `lagBlocks`. One block may be in flight while
the database transaction commits. The timer uses the local monotonic
clock. Loading a checkpoint or replaying an already committed block does
not reset it. Empty blocks count as progress.

Use this signal to route clients. A healthy observer can serve reads.
Readiness alone cannot establish voting authority or guarantee that the
next request will finalize. During a partition a node can still accept a
submission into its local inbox. Verify a receipt before treating it as
final. A 503 during quorum loss is expected and restarting every validator
can slow recovery.

The scrape includes Commonware runtime, networking and consensus metrics.
It also exposes `ves_finalized_height`, `ves_known_height`,
`ves_projection_lag_blocks`, `ves_finalized_epoch`, `ves_pending_events`,
`ves_ready` and `ves_last_advance_age_ms` (−1 before the first advance).
Concurrent scrapes can receive HTTP 429. Keep the endpoint private since
network metrics include peer identities.

For a fixed committee, inspect `simplex_voter_state_current_view`,
`simplex_voter_state_timeouts_total` by `leader` and `reason`, and
`simplex_voter_state_nullifications_total`. Compare changes over the same
interval on one running voter. `LeaderTimeout` records expiry of the normal
proposal timer. `Inactivity` indicates an early attempt after a quiet
leader was selected. Nullifications count certified abandoned views.
A timeout on its own does not establish misconduct.

### Monitor conflicting votes

Both fixed and rotating validators check pairs of votes reported by Simplex.
A worker looks up the committee for the reported epoch and verifies both
signatures before counting a conflict. Watch for increases in these counters.

| OpenMetrics counter | Meaning |
| --- | --- |
| `ves_faults_conflicting_notarize_total` | Two notarization votes for different proposals in the same view. |
| `ves_faults_conflicting_finalize_total` | Two finalization votes for different proposals in the same view. |
| `ves_faults_nullify_finalize_total` | Votes to skip and finalize the same view. |
| `ves_faults_rejected_total` | A reported pair failed verification or its epoch was unavailable. |
| `ves_faults_dropped_total` | The verification queue was full or closed. Voting continues independently. |

Each report increments one local counter. Multiple nodes may see the same
pair, and counters reset on restart. The queue holds 64 pairs. A drop
means monitoring coverage is incomplete. Zero conflicts can also mean that
no single node saw both votes. The counters have no peer labels and expose
no signatures. Threshold BLS shares cannot prove individual responsibility
to a third party. Use these signals to investigate, never to authorize
automatic removal or slashing.

### Simulate Byzantine votes

```sh
cargo +1.99.0 test --locked --features commonware-simulation --lib consensus::tests::simulation
```

The tests run three honest Simplex engines with the fixed committee's
validator settings and one simulated peer. Three runs exercise conflicting
votes, voting to skip and finalize the same view, and an invalid signer claim.
All three honest replicas must block the faulty peer and continue finalizing.
The invalid signer claim must leave the verified conflict counters at zero.

In a fourth run, the first leader sends two different orderings of the same
signed updates to separate groups of voters. Both orderings are valid and
pick different winners for order version zero. The test requires first-view
votes on both branches before checking agreement. In all four runs, every
honest replica must verify the same six accepted updates and one version
conflict across six blocks. The tests replay VES execution, verify the BLS
certificates and check all seven event receipts against the finalized headers.

All three profiles run these four scenarios. A separate simulation leaves
the first leader silent, checks the same verified history and compares
time to first finality on identical simulated links. A long-haul test
uses 180 ms mean latency, 30 ms jitter and the same seed for standard
and WAN. Both must wait through the initial leader deadline. The test
checks that WAN later reports inactivity for that silent key and all
honest voters verify the six updates sooner in virtual time.

The one-way loss test leaves the first leader silent and arranges the
other three voters in a directed ring for eight simulated seconds. Each
voter hears just one other voter. The test checks vote traffic in both
directions and requires finality to stall. It then restores the missing
directions and checks agreement and receipt proofs under all three profiles.
Working links have 80 ms mean latency, 15 ms jitter and 2% independent
message loss. The [private network benchmark](COMMONWARE_PRIVATE_NETWORK.md#emulate-peer-delay-and-packet-loss)
exercises packet loss with live TCP connections and retransmission.

The simulations use seeded virtual time and share an in-memory store for
block availability. They require no PostgreSQL instance or live sockets.
Build the validator with `--features commonware` to omit the test actors.

### Test network partitions

```sh
python3 scripts/test_commonware.py --partition
python3 scripts/test_commonware.py --partition --peer-profile directed
python3 scripts/test_commonware.py --partition --rotate
```

Both fixed committee tests briefly hold a write lock on one replica's block table.
It checks that consensus advances while the local API reports the last
durable height and a growing backlog. After that replica catches up, the
test splits four live validators into two pairs. They queue conflicting
updates to the same order version. After reconnection, all
four must agree on one accepted update and one version conflict. A second
split leaves three voters together. The isolated node retains a submission
until it can reconnect. The test blocks one of the three inbox writes and
requires replication to time out. After the lock is released, concurrent
retries must return identical proofs. The test then stops the submitting
validator immediately after another quorum acknowledgment. The other
three replicas must verify the event without it. After restart, the test
compares every block digest through the common height and verifies each
event receipt on each node.

The directed run also checks all six dial directions in the validators'
per-peer counters before each split, after healing and after restart.
Each disconnected pair must retry in the assigned direction while the
proxies block traffic between groups. Each voter must report the
selected [peer profile](#configure-peer-reconnection) and timers. Use
`--peer-profile` with the private network, benchmark and soak tests to
exercise the same transport settings there.

The rotating test isolates an outgoing voter across a reshare, then
isolates a different voter. The newly activated standby must help finalize
the queued event. The original voter must rejoin as an observer and later
regain a signing share.

Both tests use temporary loopback TCP forwarders after bootstrap. The
forwarders close affected connections, reject new dials during the split
and delay traffic on restored links. The validator processes keep running.
This is a local fault simulation with no host firewall changes.

For a custom local setup, append `--peer-routes FILE` to `run`. The file
is a JSON array. Each entry has a `peer` field containing the peer's
lowercase hex Ed25519 public key and a `via` field containing a unique
loopback socket such as `127.0.0.1:19101`. Configure the TCP forwarder
to relay bytes to that peer's original listener. The option changes only
outbound dialing for peers already tracked by Commonware. The original
peer identity, inbound source IP check, certified directory and committee
still apply. Omit the flag to use direct connections.

## Live committee rotation

Use a fresh rotating network to exercise Commonware's Feldman–Desmedt
resharing protocol. Four identities vote at a time. The fifth follows the
chain and participates in dealings for its upcoming seat. Each successful
ceremony changes the shares while retaining the BLS group public key.
The same trusted committee file verifies receipts from every epoch.

```sh
python3 scripts/test_commonware.py --rotate
python3 scripts/test_commonware.py --failed-reshare
python3 scripts/test_commonware.py --rotate --serve
```

The launcher uses protected storage for rotating networks. The first test
checks two handoffs and restarts. It takes the outgoing validator and one
current signer offline and requires the incoming signer to complete quorum.
It restarts an original voter after its epoch-zero secrets have been retired,
checks failures with missing or damaged keys and requires a vote from the
restarted signer. It also verifies receipts, an archive and both epoch
proofs against the bootstrap committee. The second
test withholds two intended recipients. A failed ceremony keeps the existing
committee and advances to the next epoch. One signer restarts with its
carried share before all three remaining voters finalize a new event.
The last command leaves an interactive network running until Ctrl+C.

### Set up a rotating network manually

Use the same build and PostgreSQL prerequisites as for the fixed network.
The example generates five independent identities on one development host.

```sh
V=target/debug/ves-validator
NET="$HOME/ves-rotating"
"$V" init-rotating "$NET" 18200 32 --protected
```

Use a different private key directory for each validator. The validator
creates the directory at bootstrap or join. Its parent must already exist
outside the validator state. Choose a separate protected filesystem for
the key directories when available. The example uses sibling directories
on a development host.

Run the following in four terminals with `i` set to 0 through 3. Set `NET`
and `V` as above in each terminal.

```sh
i=0
VES_EPOCH_KEYS_DIR="$HOME/ves-epoch-keys-$i" \
  "$V" bootstrap "$NET/genesis.json" "$NET/$i.key" "$NET/$i"
```

After matching the four committee files and stopping bootstrap, give the
standby a trusted copy of the public committee file and initialize it once.

```sh
VES_EPOCH_KEYS_DIR="$HOME/ves-epoch-keys-4" \
  "$V" join "$NET/0/committee.json" "$NET/4.key" "$NET/4"
```

Run the following in five terminals with `i` set to 0 through 4 and
`NET` and `V` set as above. Create each database only once.

```sh
i=0
createdb "ves_rotating_$i"
VES_EPOCH_KEYS_DIR="$HOME/ves-epoch-keys-$i" \
DATABASE_URL="postgresql://localhost/ves_rotating_$i" \
  "$V" run "$NET/$i/committee.json" "$NET/$i.key" "$NET/$i" "127.0.0.1:$((18300+i))"
```

The epoch length is part of genesis. In this example genesis is height 0,
height 31 closes epoch 0 and height 32 starts epoch 1. The initial public
keys in ascending order followed by the standby define the roster. Each
epoch targets a window shifted by one position, wrapping at the end.
The target schedule advances even when a ceremony fails. The finalized
record determines which identities actually hold the seats.

During the first half of each epoch dealers send private messages to the
incoming players. Round-robin leadership gives dealers turns to propose
signed logs during the second half. Commonware verifies the next epoch's
record in the last block and starts a new Simplex engine after finality.
The reshare actor, epoch orchestrator and VES projection all acknowledge
delivery through Marshal.

### Protect and retire epoch secrets

The `--protected` option sets a flag in genesis. It applies to all voters
and the standby. Use the same `VES_EPOCH_KEYS_DIR` path on every restart
of that validator. The variable contains a directory path only. On Unix
the directory and records must be private to the owner. The validator
creates them with modes `0700` and `0600`.

The validator encrypts every BLS share, dealer seed and private dealing
with an independent random AES-256-GCM key. It binds the ciphertext to the
vault, network, validator identity, ceremony phase and record name. The
name identifies the epoch and, for dealings, the corresponding public
message and dealer. The key directory holds the raw keys and an Ed25519
signed inventory of required records and the oldest retained epoch.
Startup checks the inventory and authenticates the records. If anything is
missing or corrupted, preserve both directories and the original journal.
Never fix startup errors by running another bootstrap or deleting a journal.

On the first run a voter verifies its bootstrap share against the public
polynomial, encrypts it under a fresh key and retires the bootstrap records.
Commonware then signals when to retire older keys. Once epoch 2 is durable,
for example, the validator keeps epochs 1 and 2. It records the retirement
boundary before deleting keys and ciphertext, and resumes interrupted
cleanup on restart. The registry releases its references to older signers
and retains public verification material. Receipts and vote journals
remain available. A failed ceremony can carry the same underlying signing
share into another epoch.

**Limits of protection.** The external key directory contains usable keys.
Protect it separately from the state and the validator's Ed25519 identity
file. Anyone with both state and keys can read the secrets. File removal
does not guarantee physical erasure or remove old backups, snapshots or
copies held in memory. Restoring an older matching set of files can roll
back safety state. This design has no hardware security module or trusted
rollback counter. It provides no recovery mechanism for lost epoch keys.

Omitting `--protected` keeps the original rotating development format,
which stores plaintext secrets and retains historical records. Existing
networks keep their original format. Changing the flag changes the network
identity, so use a fresh network to enable it.

### Verify the installed committee

For epoch 1 and later, obtain the proof after the preceding boundary
finalizes. Epoch 0 is specified directly by the trusted committee file.

```sh
curl -fsS http://127.0.0.1:18300/v1/status
curl -fsS http://127.0.0.1:18300/v1/epochs/1 -o "$NET/epoch-1.json"
"$V" verify-epoch "$NET/0/committee.json" 1 "$NET/epoch-1.json"
```

The verifier checks the requested boundary height, header chain, threshold
certificate, metadata commitment and group key. For a genesis-pinned roster
it also reconstructs the schedule. It prints the actual validators, the
next two target committees, any approved change, the outcome and identities
flagged by the DKG output as
potentially revealed. The rotating block format commits separately to
public epoch metadata and the hash of the event array. The proof omits
customer envelopes. Status reports the local role as `signer`, `member`
(without an available share) or `observer`.

**Operating limits.** Keep intended players online during dealings. Missing
acknowledgements can cause dealers to publish reveal evidence. Treat any
share flagged in `revealed` as potentially public. Protect the full state
directory including `reshare-secrets` and each epoch's vote journal.
The fixed-network share backup commands do not cover this mode.
For an existing validator, epoch activation requires the local protocol
state and any missing boundary blocks from peers, even after a database
restore. Existing fixed or scheduled networks retain their original membership
rules. A network that needs roster replacements must opt in at genesis.

## Replace a validator after genesis

Run the full demonstration on a disposable PostgreSQL cluster with

```sh
python3 scripts/test_commonware.py --admit
```

This creates a sixth identity after bootstrap, has three of four voters
approve it, stops the entire cluster before the boundary and verifies that
the pending ballot survives. The new node verifies the admission, catches
up from genesis, receives a new BLS share and restarts. One active voter
then goes offline. The remaining three, including the newcomer, must finalize
an event. The test also checks an archive across the roster change.

Additional disposable tests cover longer histories and new observers.

```sh
python3 scripts/test_commonware.py --turnover
python3 scripts/test_commonware.py --sync-admitted 1
python3 scripts/test_commonware.py --sync-admitted
```

The turnover test replaces all five original identities, stops them and
admits a sixth replacement. That node retrieves an early receipt from the
new roster and helps finalize a new event at epoch 24. The archive tests
start a newcomer in epoch 1, before peers accept it, or during catch-up in
epoch 2 (the default). Each restarts the observer and then the signer,
checks rejection of a modified epoch boundary and verifies that the signer
refuses to run without its vote journal.

### Replace a voter after losing its state

Use this drill on a disposable governed network to test the loss of an
active signer **before nomination**. Choose the initial voter's index in
sorted public key order, from 0 to 3. The node number can differ from
this index. For example, rank 3 sits out epoch 4 and first votes in epoch 5.

```sh
export VALIDATOR_BIN=target/release/ves-validator
python3 scripts/test_commonware.py --replace-lost 3 --simplex-profile lan \
  --replacement-evidence target/lost-rank-3
```

Record the committee SHA256 printed before the failure independently of
the evidence directory. The launcher checks agreement on the committee
across all four bootstrap processes. It obtains a finalized receipt from
the outgoing voter, kills it, disables connections to its test database
and moves its state, vote journal, identity and external keys out of use.
The launcher refuses to start that identity again. The original three
survivors must acknowledge another update and approve a fresh identity.
Two approvals must fail. The new identity restores a certified archive as
an observer and receives its own share through resharing.

After activation the replacement restarts and accepts a retry of the
original event. The drill takes a second signer offline, leaving the
replacement essential to a three-voter quorum. All five live replicas,
including the resting member, must agree after reconnection. A separate
empty database replays the final archive without creating another signer.
Every replica and the restored database must match the ordered decisions,
accepted events and block hashes through the exported height.

To recheck the saved proofs without a database or running validators, set
`COMMITTEE_SHA256` to the recorded digest and supply the same rank.

```sh
python3 scripts/check_commonware_replacement.py target/lost-rank-3 \
  --lost-rank 3 --committee-sha256 "$COMMITTEE_SHA256" --binary "$VALIDATOR_BIN"
```

The checker verifies both archives, the signed epoch boundaries, the
approvers, both replication proofs and the three event receipts against
the pinned committee. It matches their block headers to the final archive
and checks that the observer archive is an exact prefix of that history.
The checker ignores the launcher's timing summary in `result.json`.
The proofs alone cannot establish the timing of a process failure, the
absence of another copy of a key or the physical separation of hosts.
The directory contains signed test events and public network information.
Use a new directory per trial. Omit the option to discard the files after
the automatic check.

For a real loss, fence the old host and prevent the old identity from
signing again. A threshold of eligible current voters must still be
available. Never recreate the old signer with a blank voting journal.
Use the following approval procedure with a new identity and address.
Fixed committees have no governed replacement mechanism.

### Collect approvals

For a manual run, start a **fresh** network following the rotating setup
above. Substitute the initialization command below. Use unused key paths,
state paths, ports and database names. The longer epoch gives operators
more time to submit approvals and start the new node.

```sh
V=target/debug/ves-validator
NET="$HOME/ves-governed"
"$V" init-rotating "$NET" 18200 256 --governed
```

This flag includes protected storage. After the four bootstrap processes
agree on the committee, prepare the epoch-zero request before starting
the validators. In this single-host example the outgoing member is the
first key in the ordered roster. The applicant creates its own Ed25519
identity and signs its consent to the network, voting epoch, replacement
and endpoint. Only the public JSON request goes to the voters.

```sh
C="$NET/0/committee.json"
NEW="$HOME/ves-applicant"
OLD=$(python3 -c 'import json,sys; print(min(json.load(open(sys.argv[1]))["validators"]))' "$C")
"$V" nominate "$C" 0 "$OLD" 127.0.0.1:18205 "$NEW"
"$V" approve-change "$C" "$NET/0.key" "$NEW/change.json" > "$NET/vote-1.json"
"$V" approve-change "$C" "$NET/1.key" "$NET/vote-1.json" > "$NET/vote-2.json"
"$V" approve-change "$C" "$NET/2.key" "$NET/vote-2.json" > "$NET/vote-3.json"
```

Each operator should review the request independently, sign on their own
host and pass the resulting JSON to the next operator. Keep identity keys
local. Approval uses a distinct signing domain from candidate consent.
Validators check the signatures against the voting set for the requested
epoch. In a committee of `3f+1` members the threshold is `2f+1`.
The signing command alone cannot establish current voter eligibility.

### Submit and verify

Start the initial five nodes as in the protected rotating example. Submit
the approved ballot to one of their control APIs while epoch 0 is open.

```sh
API=http://127.0.0.1:18300/v1
curl -fsS "$API/membership"
curl -fsS -H 'Content-Type: application/json' --data-binary "@$NET/vote-3.json" "$API/membership"
```

A 202 response means the request is durable on that node. Peers relay
pending ballots. Each validator queues a single ballot and accepts identical
retries. A conflicting pending ballot returns 409. Insufficient approvals,
non-voters, altered signatures and wrong voting epochs return 422.
The leader can include a ballot only in the last block of its voting
epoch. Finalizing that block clears the pending row in the same PostgreSQL
transaction, including when another proposal wins or no ballot is included.
An expired request requires new consent and approvals.

After height 255, retrieve the signed epoch boundary. Check that `change`
matches the approved request. Transfer this proof and an independently
trusted copy of the original committee to the applicant.

```sh
curl -fsS "$API/epochs/1" -o "$NET/admission.json"
"$V" verify-epoch "$C" 1 "$NET/admission.json"
```

### Start the admitted validator

Use a new state directory, external key directory and database. Start
promptly so the candidate can synchronize before its dealing window.
The new validator checks the boundary proof, its identity and address.
It needs no signing material from the outgoing member.

```sh
export VES_EPOCH_KEYS_DIR="$HOME/ves-epoch-keys-5"
"$V" join-admitted "$C" "$NEW/identity.key" 1 "$NET/admission.json" "$NEW/state"
createdb ves_rotating_5
DATABASE_URL=postgresql://localhost/ves_rotating_5 \
  "$V" run "$C" "$NEW/identity.key" "$NEW/state" 127.0.0.1:18305
```

For a ballot submitted in voting epoch E the schedule is as follows.

| Epoch | Effect |
| --- | --- |
| E | The current committee may finalize the request in its last block. |
| E+1 | The admission proof becomes available. The next boundary can use the finalized change. |
| E+2 | The nominee can appear in `nextPlayers` and connect to catch up. |
| E+3 | The outgoing committee deals shares to the target players. |
| E+4 | The new identity owns the roster slot. It can vote if selected and successfully reshared. |

A replacement preserves the slot index, committee size and group public
key. A resting slot may enter a later voting set. A failed reshare can
keep the old voters in place. Keep outgoing validators available until a
verified boundary shows the actual change. The `validators` field of
`verify-epoch` identifies the installed committee. Standalone proofs
authenticate the certified result and ballot signatures. Verifying a full
archive also reconstructs the evolving schedule and checks voter eligibility
at every boundary.

For later requests read `GET /v1/membership` for the voting epoch, ordered
roster, actual voters, threshold and earliest eligible epoch. A second
replacement can be approved from E+4 onward. Identities and addresses
cannot be recycled. The protocol replaces one slot at a time and does not
resize committees.

The admission proof includes the new epoch's certified peer directory.
While replaying older epochs, the observer also dials voters from that
directory. This lets it find peers after every bootstrap node has gone
offline. Each epoch still uses its own committee for voting and resharing.
The observer needs reachable peers that can serve the missing blocks.
Nodes that started at an archive height may lack older protocol blocks.

### Start an observer from a certified archive

For a long history, the candidate can restore a recent archive before
its **first** `run`. Use the `join-admitted` and `createdb` steps above.
An approval in epoch E allows a starting height in E+1 or E+2, excluding
each epoch's closing block. In the 256-block example, use heights 256–510
or 512–766. Leave enough time to transfer and replay the archive and
connect before dealings in E+3.

On a healthy peer, export the archive and check the height printed by
`snapshot`. Transfer it privately to the candidate. It contains the original
event envelopes.

```sh
ARCHIVE="$NET/observer.ves"
DATABASE_URL=postgresql://localhost/ves_rotating_0 \
  "$V" snapshot "$C" 127.0.0.1:18300 "$ARCHIVE"
```

On the candidate host, set `ARCHIVE` to the transferred file and use the
trusted committee file from bootstrap. Supply the same external key
directory that was used for `join-admitted`.

```sh
export VES_EPOCH_KEYS_DIR="$HOME/ves-epoch-keys-5"
export DATABASE_URL=postgresql://localhost/ves_rotating_5
"$V" restore "$C" "$ARCHIVE"
"$V" run "$C" "$NEW/identity.key" "$NEW/state" 127.0.0.1:18305
```

Startup replays the database and checks the finalization, the exact
admission and the candidate's observer role. It binds the starting block
and epoch boundary to the unused key vault. Commonware starts Marshal and
the epoch actors from that certified block and the matching epoch record.
The node skips earlier peer downloads and verifies history locally from
genesis.
`GET /v1/status` reports `restoredHeight` and `committee.role`. Preserve
the journal and both key and state directories for all subsequent runs.

## Back up and recover a validator share

On a fixed network a backup covers one validator's epoch-zero BLS share. Create it **before**
losing the share. The command works while that validator is running, after
it has recorded votes. Each validator operator should generate and retain
a separate recovery key. Collecting a quorum of shares under one recovery
key would place the committee's signing power under that key.

### Prepare a recovery key offline

For the example below, use validator 3 from the local network. Set `V` to
the validator binary on each machine. Run the following on the offline
machine with a new directory on protected storage.

```sh
REC="$HOME/ves-recovery-3"
"$V" recovery-keygen "$REC"
sha256sum "$REC/recovery.pub"
```

Keep `recovery.key` private. Transfer only `recovery.pub` to the validator
host as `$NET/3-recovery.pub`. Compare its SHA-256 digest with the one above
through a trusted channel before using it. Replacing this file could redirect
a new backup to someone else's key.

### Export and verify

On the validator host, use the trusted committee manifest, the existing
Ed25519 key and the original state directory.

```sh
sha256sum "$NET/3-recovery.pub"
"$V" backup-share "$NET/3/committee.json" "$NET/3.key" "$NET/3" \
  "$NET/3-recovery.pub" "$NET/3-backup.json"
```

The command creates a new file. It encrypts the share with HPKE using
X25519, HKDF-SHA256 and AES-256-GCM, then signs the envelope with the local
Ed25519 identity. The public metadata includes the network, validator,
recipient, epoch and highest observed vote journal section.

Take the encrypted file and a trusted copy of `committee.json` to the offline
machine. From the directory containing both, check the backup.

```sh
"$V" verify-share-backup committee.json "$REC/recovery.key" 3-backup.json
```

Compare the returned validator and network with your records and the recipient
with the public key printed by `recovery-keygen`. Verification checks the
validator signature, decrypts the share and matches its public key against
the indexed committee polynomial. It prints only public metadata. Keep the
encrypted backup and private recovery key separately.

### Restore a missing share

Stop the validator and keep it offline. Use the original state directory,
the original Ed25519 key and the latest intact vote journal. Make the private
recovery key available on protected media only during recovery. Set `REC`
to its directory. The example assumes the backup is at `$NET/3-backup.json`.

```sh
"$V" restore-share "$NET/3/committee.json" "$NET/3.key" "$NET/3" \
  "$REC/recovery.key" "$NET/3-backup.json"
```

Restore locks the state directory and atomically installs only the missing
`secrets/share-0` file. If necessary, it creates a private `secrets` directory.
The backup excludes DKG seeds and dealings. Restore refuses to overwrite
an existing share. Preserve damaged files separately for investigation.
Remove the recovery media before restarting with the usual `run` command.

**Do not resume signing if the vote journal may have rolled back.** The
restore command requires a nonempty vote journal with valid section names.
It checks that the highest nonempty section reaches the view recorded at backup.
That check cannot detect every rollback or loss of later votes. A share backup
does not recover the journal, the Ed25519 key, the PostgreSQL database or
a compromised committee. Re-encrypting a share does not revoke older copies.

## Restart and database recovery

### Repeated signature checks

After database recovery, each running validator keeps up to 1,024 successful
strict Ed25519 checks in memory. The key contains the full public key, VES
signing hash and signature. A pending event can arrive repeatedly through
peer relay, a client retry and a proposed block. Matching inputs can reuse
the signature result across those paths. The validator still checks the
envelope, payload hash and current grant, recomputes the signing hash and
executes the event against the exact parent ledger.

The cache evicts the oldest entries first. Invalid signatures never enter it.
A miss runs strict verification, including when a proposal contains events
the node has never seen. The cache starts empty on restart. Loading the
durable inbox populates it after replay. Archives, checkpoints and client
proofs contain no cached signature results.

### Execution index memory

Each validator buffers event IDs and signing hashes, accepted command IDs
and entity versions. When any buffer reaches 1,024 entries at a committed
block boundary, the validator writes all three to a temporary redb index
with an 8 MiB page cache. A newer buffered version takes precedence over
the indexed version. Lookups use the complete keys, including the tenant
and store for commands and entities. A version conflict still consumes
the event ID without claiming the command. Replaying an old event cannot
create another sequence number.

Proposals and checkpoint writers keep an immutable view of their parent.
Only committed blocks advance the shared index. Archive verification
and startup replay build separate indexes from the history they verify.
The scratch file is disposable. Keep enough free space on a disk-backed
temporary filesystem and protect it like the validator database. Set
`TMPDIR` for the validator and archive commands if the default temporary
directory is memory-backed. A storage failure can prevent progress or
stop the node. Restore free space and restart with the original journal.

Inspect `executionIndex` in `GET /v1/status`. The sum of `indexedEvents`
and `bufferedEvents` counts all finalized decisions, including rejections.
`bufferedCommands` and `bufferedEntities` describe the other two buffers.
`bufferLimit` is the threshold per buffer and `cacheBytes` is the configured
page cache size. A block can temporarily cross the threshold before
publication. Forks, queues, stream heads, membership history, storage
metadata and checkpoint serialization also use memory. Historical data
and scratch disk usage still grow with the chain.

The `--index-recovery` drill submits 1,040 events, restarts a voter,
replays the first batch with a fresh proof directory, then rebuilds a
different voter from a peer archive. It checks event order and retrieves
an old receipt again after a signed checkpoint restart. It also exercises
[pruning and rehydration](#prune-archived-block-bodies) on the rebuilt database.

### Compare finalized block writes

The live validator and archive restore share a PostgreSQL writer. It checks
each accepted sequence in block order, locks each affected store counter
once and checks the preceding head. It writes outcomes, accepted events,
command reservations, receipts and entity version increments in batches.
Multiple updates to one entity add their full count to its version.
Rejected events receive outcomes and consume no sequence or command ID.
A conflict aborts the transaction. Live delivery still acknowledges one
block at a time after durable commit. Archive restore keeps the replay in
one transaction.

To measure restore time against a compatible older binary, save that binary
before rebuilding. Use the same build profile for both.

```sh
VALIDATOR_BIN=target/release/ves-validator python3 scripts/test_commonware.py \
  --index-recovery --simplex-profile wan --compare-restore /path/to/previous/ves-validator
```

The drill stops the voters, then runs six pairs of restores from the same
certified archive. It alternates which binary runs first. Each restore uses
a new database and must reproduce the certified tip and the live replica's
rows across eight tables. The comparison ignores local creation and update
times on command reservations, stream counters and entity versions.
`restoreComparison` includes the build and archive digests, projection
digest, individual durations and medians. Timings include process startup,
archive verification, migrations and replay. Database creation and the
subsequent row comparison fall outside the timed interval.

### Signed restart checkpoints

The validator periodically saves `ledger.checkpoint` under its state directory.
It takes a consistent view of the stream heads, entity versions, command IDs
and finalized event IDs every 128 blocks. A background task signs the file with
the local Ed25519 key and atomically replaces the previous file. To request
one immediately after the first block, run the following on the validator host.

```sh
curl -fsS -X POST http://127.0.0.1:18300/v1/checkpoint
curl -fsS http://127.0.0.1:18300/v1/status
```

On restart the node checks its local signature, network and matching database
header, then replays later blocks. An absent or invalid cache triggers replay
from genesis. A signed checkpoint conflicting with a stored block stops startup.
The 256 MiB cache limit does not stop voting. Keep the database, any backing
archive and the vote journal. The cache trusts the local key and cannot
establish quorum finality.

Small checkpoints stay in memory. Once any execution buffer reaches
1,024 keys, the validator builds a private scratch index. It imports the
remaining signed records in transactions of up to 16,384 records. Inserts
check for duplicate keys across transactions, including entity versions.
Live execution can still advance those versions. The validator opens a
read view only after the whole import succeeds. A failed import discards
the scratch file. The signed file format and live spill threshold are
unchanged.

Inspect `recovery` in `GET /v1/status` for the last startup. All durations
are monotonic elapsed times rounded down to whole milliseconds.

| Field | Meaning |
| --- | --- |
| `databaseInitMs` | Database connection, exclusive lock, preparation and history setup. |
| `checkpoint` | Size in `bytes` and time to read (`readMs`), verify the signature (`verifyMs`) and decode and rebuild the ledger (`rebuildMs`). Null if no cache was successfully decoded. |
| `replayMs`, `replayedBlocks`, `replayedEvents` | Local SQL history recovery through `recoveredHeight`, including any archived block reads and rejected decisions. |
| `archiveRestoreMs` | Time spent restoring an empty database from a certified archive, otherwise null. The replay counters exclude this restore. |
| `startupMs` | Validator startup through local initialization, immediately before building the HTTP router. Includes other work such as journal and committee checks. |

Use the top-level `loadedCheckpointHeight` to identify the actual replay
base. A decoded cache can be skipped if the database lacks its block or
needs an archive restore. The live `height` can advance past
`recoveredHeight` after peer synchronization. Check `/v1/ready` for
recent finality progress. A successful status request alone is insufficient.

### Recover a lost PostgreSQL database

Stop the affected validator. Preserve its original state directory and keys.
Obtain a snapshot from a healthy node on the same network, using a trusted
copy of the DKG committee file. For example, export from node 0 and recover
node 3 on the local network described above.

```sh
COMMITTEE="$NET/0/committee.json"
ARCHIVE="$NET/finalized.ves"
DATABASE_URL=postgresql://localhost/ves_node_0 \
  "$V" snapshot "$COMMITTEE" 127.0.0.1:18300 "$ARCHIVE"
"$V" verify-snapshot "$COMMITTEE" "$ARCHIVE"
createdb ves_recovered_3
DATABASE_URL=postgresql://localhost/ves_recovered_3 \
  "$V" restore "$COMMITTEE" "$ARCHIVE"
DATABASE_URL=postgresql://localhost/ves_recovered_3 \
  "$V" run "$COMMITTEE" "$NET/3.key" "$NET/3" 127.0.0.1:18303
```

The three archive commands print the verified header. The exporter reads
a directly certified height from the control API, streams the corresponding
block history and verifies it before publishing a new file. For a pruned
source database, supply its backing file with `--history-archive FILE`.
Protect this file like the event database. It contains the original signed
envelopes, including plaintext payloads, and has no application encryption.

Offline verification checks the BLS finalization against the supplied committee
and re-executes each block from genesis through the signed tip. The history
root alone cannot authenticate an arbitrary dump of the in-memory ledger.
Verification takes time proportional to history. A valid archive can be stale.
Use one at least as recent as the recovering validator's last acknowledged
height. Startup refuses a database behind that journal.

Restore preflights the file before initializing a fresh database. It repeats
verification while writing the finalized history, VES projection and certificate
in one transaction. If this transaction fails, the schema and genesis row may
remain. Retry with another fresh database. On startup the validator verifies
the certificate again. Fixed committees and newly admitted observers can
use it as a starting point. Existing rotating validators resume from their
local protocol state. Existing journal progress takes precedence.

The archive excludes voting history, secret shares, unfinalized submissions,
local proof jobs and openings, and L2 transaction tracking. Reconcile those
separately before restarting workers. Never replace a lost vote journal with
an archive or reuse a signing key on two running nodes.

### Automatic recovery at startup

Use this option on an existing validator with its original keys and voting
journal intact. Stop the failed instance first. Provide a dedicated empty
PostgreSQL database and one or more locally accessible archives from the
[export procedure](#recover-a-lost-postgresql-database). Keep the old
database available for investigation. Set `MIN_HEIGHT` to a known safe
lower bound, ideally the last acknowledged height recorded before failure.

```sh
createdb ves_replacement_3
DATABASE_URL=postgresql://localhost/ves_replacement_3 \
  "$V" run "$COMMITTEE" "$NET/3.key" "$NET/3" 127.0.0.1:18303 \
  --recover-from "$NET/previous.ves" --recover-from "$NET/latest.ves" \
  --min-recovery-height "${MIN_HEIGHT:?set a positive recovery height}"
```

Under the database lock, the validator verifies the archive headers against
the pinned committee and tries candidates from highest certified block to
lowest. The optional minimum and the height of a valid local checkpoint
both apply to an empty target. A missing, foreign, damaged or stale archive
can be skipped during preflight. If none passes a complete replay, the
database stays empty. After writes begin, any error stops recovery. Use
a fresh empty target if initialization left partial state.

The existing journal check still runs before voting. A valid archive can
be behind that journal even after meeting the specified minimum. If the
node reports this, obtain a newer archive and use another empty database.
On later restarts, an initialized validator database with finalized history
takes precedence. The node checks its network and any requested minimum
without importing archives again. Check `restoredHeight`, readiness and
an earlier receipt before returning the voter to service. The command
does not create databases, fetch backups or recover a lost journal.

### Prune archived block bodies

Use this optional procedure to remove a second copy of older block bodies
from a validator's PostgreSQL database. The **archive becomes part of live
storage**. Keep a separate verified backup on independent storage. Protect
both copies like the database. The file contains signed events in plaintext.
Use a durable local filesystem, keep the archive immutable and provision
space for the archive, the temporary execution index and PostgreSQL WAL.

Start the upgraded validator once so it installs the archive offset column
and index. The first schema change can scan and lock the block table. Take
a [certified snapshot](#recover-a-lost-postgresql-database) from the running
node or a healthy peer. Here node 0 supplies the snapshot for node 3.

```sh
COMMITTEE="$NET/0/committee.json"
HISTORY="$NET/history-3.ves"
DATABASE_URL=postgresql://localhost/ves_node_0 \
  "$V" snapshot "$COMMITTEE" 127.0.0.1:18300 "$HISTORY"
"$V" verify-snapshot "$COMMITTEE" "$HISTORY"
```

Stop node 3 and keep its keys and state directory intact. Maintain one
voter at a time. Set a positive number of recent blocks to retain in SQL.
The example keeps at least 1,024. Review the dry run before applying it.

```sh
export DATABASE_URL=postgresql://localhost/ves_node_3
"$V" prune-history "$COMMITTEE" "$HISTORY" --keep-recent 1024 --dry-run
"$V" prune-history "$COMMITTEE" "$HISTORY" --keep-recent 1024
"$V" run "$COMMITTEE" "$NET/3.key" "$NET/3" 127.0.0.1:18303 \
  --history-archive "$HISTORY"
```

Both commands require the validator database lock and replay the archive
from genesis through its BLS-certified tip. The cutoff is the smaller of
the archive height and the database height minus the retention window,
with a minimum of zero. Genesis always stays in SQL. The command checks
each affected row against the archive and writes all changes in one
transaction. It refuses to shrink an existing archived prefix. Repeating
the same operation at the same heights changes zero rows.

The report gives `previousThrough`, `archivedThrough`, `changedBlocks` and
`bodyBytes`. The last field counts encoded bytes moved out of or back into
the block column. Actual storage depends on compression, offsets, indexes
and vacuuming. Small empty blocks can cost more after pruning. The event
projection, decisions, commitments, certificates, Commonware archives and
vote journal remain in place. Total storage still grows with history.

Supply `--history-archive` on every subsequent start and snapshot export.
The validator checks the complete archive chain, each archived SQL header
and its offset before voting, even with a signed checkpoint. Startup time
therefore includes a scan proportional to archive size. The node checks
block bodies again on access. Receipts use the retained headers and
decisions. Check `archivedThrough` in `/v1/status`, readiness and an old
receipt before servicing another voter. If the file is unavailable or
damaged, provide an intact certified archive covering the same prefix.
`--recover-from` only initializes an empty replacement database.

To extend coverage, export a new complete archive while node 3 is running.
The new file includes both the archived prefix and the later SQL blocks.

```sh
NEXT="$NET/history-3-next.ves"
"$V" snapshot "$COMMITTEE" 127.0.0.1:18303 "$NEXT" --history-archive "$HISTORY"
"$V" verify-snapshot "$COMMITTEE" "$NEXT"
```

Stop the voter, repeat the pruning procedure using `$NEXT`, and point
`--history-archive` at that file. Retain the old copy until the new one
has passed restart and backup checks. To return to a self-contained
database, stop the voter and restore the duplicate bodies from its
current archive. Allow enough SQL space for all of them. Run this step
before downgrading to a version without archive support.

```sh
"$V" rehydrate-history "$COMMITTEE" "$NEXT" --dry-run
"$V" rehydrate-history "$COMMITTEE" "$NEXT"
```

After a successful rehydration, restart without `--history-archive` and
check that `archivedThrough` is zero. Neither operation removes files.

## Submit and verify

### Submit and resume with the client

For the fixed devnet, start with epoch zero and the two validator addresses
below. On rotating networks, use the expected voting epoch for the next block.
`GET /v1/status` reports it as `votingEpoch`. Use a trusted committee file.
The client needs no validator keys or database access.

```sh
V=target/debug/ves-validator
C="$NET/0/committee.json"
REQ="$NET/order-request.json"
PROOFS="$NET/order-proofs"

"$V" prepare-request "$C" 0 "$REQ" "$NET/event-0.json" "$NET/event-1.json"
"$V" submit "$C" "$REQ" "$PROOFS" 30 127.0.0.1:18300 127.0.0.1:18301
"$V" verify-submission "$C" "$REQ" "$PROOFS"
```

`prepare-request` validates the signed event files, binds them to the network
and epoch, and generates a random challenge. It refuses to overwrite an
existing request. Keep the file private because it contains the signed events.
Use a separate proof directory for each request.

`submit` waits for a [quorum acknowledgment](#replicate-a-submission) and
then verifies each event's finality proof. The timeout in seconds covers
both phases. The client contacts only the supplied loopback or private IP addresses,
disables redirects and proxies, and tries another endpoint if a proof is
missing, invalid or slow. It limits each response and each saved proof to 4 MiB. The client tries up
to two addresses at once for each proof and reserves time for later addresses
if the first ones stall. After admission it tries the voter that returned a
verified acknowledgment first for receipts. One reachable voter can collect
the quorum signatures.

The client saves the verified acknowledgment as `replication.json` and
each verified receipt as `<event_id>.json`. After an interruption, rerun
the same `submit` command. It checks the saved files first, skips the POST if
the acknowledgment is valid and fetches only missing receipts. A corrupt or
mismatched file stops the operation. Keep the original files for inspection
and use a fresh directory to recover the receipts.

**Check every decision.** A successful command means all events have verified
final outcomes. A version conflict or duplicate command is a final outcome.
The JSON report follows request order. Use each event's `height` and
zero-based `index` to recover its actual position. The two example updates
compete for order version zero, so one wins and one has a version conflict.

`verify-submission` checks the quorum acknowledgment and every receipt
offline. If an interrupted write left no acknowledgment, or if the original
epoch has ended, use `wait-receipts` to check for final decisions without
submitting anything. This also works with an observer.

```sh
"$V" wait-receipts "$C" "$REQ" "$NET/receipt-recovery" 30 127.0.0.1:18301
```

In a fresh directory, this command reports `replicationVerified` as false
and `replicationEpoch` as null because it only fetches final receipts.
A timeout does not establish that an event failed.
Rust callers can use `consensus::submission::Client` with a
`ReplicationRequest` and call `consensus::submission::verify` offline.

For a batch, the client requests up to 32 missing receipts per GET. A
validator can return a subset while it waits for finality. The client
rotates peers on empty results. After repeated empty replies it probes
one ID individually alongside the remaining groups. If only that probe
succeeds, or grouped requests fail, the client switches to individual
lookups. Grouped reads can use at most half the
remaining receipt deadline so that clients can still reach older validators.
The client rejects duplicate and unsolicited IDs.
Each event retains its own inclusion proof. Receipts that share an identical
header chain and certificate can reuse a successful BLS check within the
same validated request. This also applies during offline verification.

The client verifies an entire response before staging any of its files.
It syncs every temporary file, publishes each without overwriting an
existing path and syncs the directory once per nonempty response. A
crash can leave a subset of complete receipts. Resume with the original
request to validate that subset and recover any missing files.

### Inspect client latency

Pass `--timings` immediately after the timeout for `submit` or
`wait-receipts`. This returns the usual result under `report`, alongside
`timings`. The default output stays unchanged. For example, use a fresh
directory when measuring GET-only retrieval.

```sh
"$V" wait-receipts "$C" "$REQ" "$NET/timed-read" 30 --timings 127.0.0.1:18301
```

The top-level durations cover preparation (including cached proof checks),
admission (including the durable replication proof) and receipt collection.
`directoryMs` is part of `preparationMs`. It covers the directory check
and, for a fresh directory, creation and parent sync.

Use `timings.admissionStages` to separate local work from requests.
The GET-only path and a resume with a valid saved acknowledgment have
zero admission time and no winning request.

During admission the client gives the first endpoint up to 150 ms
before racing a second request. A failed connection, unsuccessful
response or invalid acknowledgment releases one waiting endpoint
immediately. At most two probes can be active per request.

| Field | What it measures |
| --- | --- |
| `clientSetupMs` | Loading credentials and configuring the HTTP client, or obtaining an existing pool. |
| `refreshAndEncodeMs` | Optional certified epoch refresh and request serialization across all rounds. |
| `requestsMs` | Remaining wall time including the connection, HTTP, response decoding, hedged requests and scheduling. |
| `verificationMs` | Client verification of returned acknowledgments, including invalid replies. |
| `backoffMs` | Time sleeping between rounds after all probes fail. |
| `publicationMs` | Encoding and durably publishing `replication.json`. |
| `rounds` | Admission attempts. Multiple validators can be contacted in one round. |

`winningRequest.elapsedMs` covers the HTTP probe that returned the first
verified proof. `connectMs` measures connector work including TCP and
any TLS handshake. It is null when no connection setup was observed,
as on a reused HTTP connection. These intervals overlap the request
clock. Do not add them to the admission total.

Updated validators report three optional elapsed durations in microseconds
in the `x-ves-admission-us` header. The client shows them in milliseconds
under `winningRequest.server`. `validationMs` includes request hashing,
voter checks, event validation and scheduling. `writerMs` covers the wait
for the serialized writer, including any PostgreSQL writes. An already
finalized retry can avoid a new write. `quorumMs` includes the epoch
recheck and collection of signed acknowledgments. These durations are
unsigned observations. A missing, malformed or out-of-range header
leaves the field null. Only cryptographic verification determines which
acknowledgment is accepted.

The client also reports the following receipt measurements in
`timings.receiptStages`.

| Field | What it measures |
| --- | --- |
| `lookupMs` | Remaining elapsed time, including HTTP requests, server waits, response decoding and scheduling. Overlapping requests share one clock. |
| `verificationMs` | Checks of newly returned receipt groups and individual proofs, including invalid replies. |
| `publicationMs` | Serialization, private file writes, syncs and publication of verified receipts. |
| `backoffMs` | Time spent sleeping between receipt polling rounds. |
| `groupedLookups`, `individualLookups`, `emptyGroups` | Logical lookups scheduled and successful empty group replies. A lookup can contact multiple peers. |
| `publishedFiles`, `publicationBatches` | Newly published files and the number of directory syncs for them. Cached receipts are excluded. |
| `awaitingCertificateResponses` | Grouped HTTP responses carrying `x-ves-awaiting-certificate: 1`. This is an untrusted observation. It never controls verification, retries or finality. |

A validator sets the header when it finds a committed outcome but cannot
yet build the chain to a certificate. Pending events without a committed
row can also produce an empty list. An absent header gives no guarantee
of certificate availability, especially with older validators.

For groups of two or more missing receipts, the client asks the validator
to wait up to 120 ms for delivery. Consecutive empty rounds extend this
wait to 220, 320 and finally 420 ms. A delivery wakes the validator
immediately. Time spent waiting counts toward the client's retry
interval. An endpoint that returns empty lists immediately still
encounters a delay between requests. The client rotates endpoints and
reserves the second half of the remaining receipt budget for individual
lookups. The original submission deadline applies to every attempt.
Inspect both `lookupMs` and `backoffMs` when comparing clients. Long
polling moves time from client sleep into the HTTP request.

### Pipeline independent submissions

Use `submit-many` to keep authenticated connections open between requests.
Prepare each request separately. Put the paths in a JSON array such as
`jobs.json`. Relative paths start at the CLI's working directory.

```json
[
  {"request": "order-a.json", "proofDir": "proofs-a"},
  {"request": "order-b.json", "proofDir": "proofs-b"}
]
```

```sh
"$V" submit-many "$C" jobs.json 30 2 127.0.0.1:18300 127.0.0.1:18301
```

The example allows 30 seconds per active request and two concurrent jobs.
Use 1–16 concurrent jobs and 1–8192 entries in a manifest up to 4 MiB.
The CLI reads up to 1 MiB per request file. The signed event batch still
has to meet the validator’s 512 KiB limit.
Each proof directory must be distinct and its parent must already exist.
On rotating committees, place `--through-epoch N` after the concurrency
argument to set the same ceiling for every request.

The output array follows manifest order. Each entry includes a zero-based
`index` and either a verified `report` with `timings`, or an `error`.
The command finishes all jobs and exits with a failure status if any failed.
Keep the request files and rerun the same manifest to resume. Completed
jobs are verified from disk. Concurrent jobs may finalize in any order.
Submit dependent updates sequentially if one requires a particular outcome
from another.

Rust callers can use `client.pooled(&genesis)?` to bind a pool to one
network, clone the client across tasks and call `submit_timed`. The pool
loads credentials on first network use. Recreate the pool after rotating
client certificates or API credentials.

### Retry across committee changes

By default, `submit` stays in the voting epoch selected by `prepare-request`.
If the committee changes before a quorum acknowledgment arrives, use
`--through-epoch` to authorize retries up to an inclusive epoch number.
Choose the limit independently of the validator. The example permits an
epoch-zero request on a rotating network to advance as far as epoch two.
Use the same original request file and proof directory throughout.

```sh
C="$NET/0/committee.json"
REQ="$NET/rotating-request.json"
PROOFS="$NET/rotating-proofs"
"$V" prepare-request "$C" 0 "$REQ" "$NET/event-0.json"
"$V" submit "$C" "$REQ" "$PROOFS" 30 --through-epoch 2 127.0.0.1:18300 127.0.0.1:18304
"$V" verify-submission "$C" "$REQ" "$PROOFS" --through-epoch 2
```

Before retrying admission, the client fetches `/v1/finality` from the supplied
addresses. It verifies each tip under the original BLS group key and uses the
highest certified height to determine the epoch for the next block. A tip
proves that the network reached a height. A disconnected endpoint can still
serve an older valid tip. Provide multiple addresses, including current voters.
The client gives slow probes a separate timeout and tries validators with the
highest verified heights first. If a verified tip exceeds the limit, it stops
before posting. The limit applies to admission. Finalization can happen later.

Each advance saves a certificate in `advance-N.json` before a write. The client
derives a repeatable challenge from the original request digest and target
epoch. The signed events and their order stay unchanged. On restart, it checks
the saved certificates and resumes at the highest verified epoch. Preserve the
whole directory and supply the limit again on resume and offline verification.
The acknowledgment still has to prove the actual committee at that epoch,
including when a failed reshare carries the old voters forward.

Once an acknowledgment is saved, receipt recovery skips admission entirely.
The report's `replicationEpoch` identifies the voters that acknowledged the
batch. Use `wait-receipts` with the same option to resume without posting,
or use a fresh directory to recover receipts alone. Rust clients can call
`Client::through_epoch` and `submission::verify_through`.

### Submit through HTTP

```sh
event="$NET/event-0.json"
id=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["event_id"])' "$event")
curl -fsS -H 'Content-Type: application/json' --data-binary "@$event" http://127.0.0.1:18300/v1/events
curl -fsS http://127.0.0.1:18301/v1/head
# Repeat the fetch if the second validator is still catching up.
curl -fsS "http://127.0.0.1:18301/v1/receipts/$id" -o "$NET/receipt.json"
"$V" verify "$NET/0/committee.json" "$event" "$NET/receipt.json"
```

| Endpoint | Behavior |
| --- | --- |
| `POST /v1/events` | Takes one signed, unsequenced `VesEventEnvelope`. |
| `POST /v1/replicate` | Takes a network ID, voting epoch, fresh challenge UUID and signed events. Returns 202 with a verifiable quorum acknowledgment. |
| `POST /v1/batches` | Takes the existing `VesIngestRequest` shape with `agentId` and `events`. A batch must have one tenant, store and source agent. Admission is atomic on this node. Final ordering can span blocks. |
| `GET /v1/head` | Returns the last block header committed to this node's database. |
| `GET /v1/ready` | Reports local finality progress, last advance age and known lag. Returns 200 or 503. |
| `GET /metrics` | Exposes the local Commonware and VES OpenMetrics registry. |
| `GET /v1/status` | Returns network ID, active `simplex` timing settings, voting epoch for the next block, committed height, pending count, capacity, execution index counts, latest and loaded checkpoint heights, [startup recovery timings](#signed-restart-checkpoints), `archivedThrough` and optional restore height. A live node may lack quorum. |
| `POST /v1/checkpoint` | Writes a local signed cache and returns its height. Returns 503 when unavailable. |
| `GET /v1/membership` | Returns the governed roster, voters, approval threshold, next eligible epoch, pending request and most recent change. Returns 404 when governance is disabled. |
| `POST /v1/membership` | Queues an approved, epoch-bound replacement request on a governed network. |
| `GET /v1/epochs/{epoch}` | Returns a verifiable committee record for a positive epoch on a rotating network. Returns 404 before its boundary is committed. |
| `GET /v1/finality` | Returns the most recent directly certified header and certificate within 128 committed blocks, or 503 while catching up. |
| `GET /v1/receipts?ids=UUID,UUID` | Returns an array of available proofs for 1–32 distinct event IDs. Match by `outcome.event_id`. Missing entries can still finalize later. Optional `waitMs` allows up to 500 ms for a requested outcome to appear. |
| `GET /v1/receipts/{event_id}` | Returns the outcome and proof. A 404 means no outcome is visible here. A 503 means the finalizing certificate is still unavailable. |
| `GET /v1/compliance/{event_id}` | Lists up to 64 local policy hashes, job statuses and attempt counts. An empty list means there is no recorded job. |
| `GET /v1/anchors/{event_id}` | Returns the accepted event's batch ID and local L2 observations. The transaction and confirmation fields can be null. |
| `GET /v1/commitments/{batch_id}` | Returns the stream update and its Simplex proof for independent verification. |

The `events` and `batches` routes return 202 for pending work or 200 when all
submitted event IDs and signing hashes are already final. On these routes,
a 202 means the receiving validator committed the submission to its local
PostgreSQL inbox. It can recover the event after a crash and retries peer
relay in rotating batches. A 202 gives
no guarantee that another node holds a copy. Clients can resubmit the same
signed event to another validator. A 409 reports a conflicting event ID,
422 reports a validation error and 429 reports a full queue.
A successful verification can prove `accepted`, `version_conflict`
or `duplicate_command`. Check the decision before acting. Conflicts consume
no sequence number. To revise a conflicting event, sign a new event ID.

Verify with the original event and a committee file authenticated independently
of the receipt server. The verifier checks the agent signature, decision leaf,
Merkle path, linked headers, network, epoch and threshold finalization.
A descendant certificate also finalizes its ancestors. The ordinary VES
receipt rows in PostgreSQL are unsigned compatibility records. The proof
returned by the validator carries the committee certificate.

### Replicate a submission

Use `POST /v1/replicate` on a voting validator to collect signed acknowledgments
from `2f+1` distinct voters. In the four-node devnet this requires three voters.
Each honest voter signs after committing every missing event to its PostgreSQL
inbox and checking any existing event IDs against pending or finalized records.
This also works for a retry after finalization.

The example uses the devnet's local status endpoint to select the network and
epoch. Pin the expected network and epoch independently when freshness matters.
Keep the original request and generate a new random challenge for each new
submission. The events must follow the same scope and size limits as a batch.

```sh
url=http://127.0.0.1:18300/v1
curl -fsS "$url/status" -o "$NET/status.json"
python3 - "$NET/status.json" "$NET/event-0.json" > "$NET/request.json" <<'PY'
import json, sys, uuid
with open(sys.argv[1]) as f:
    status = json.load(f)
with open(sys.argv[2]) as f:
    event = json.load(f)
print(json.dumps(dict(network=status["network"], epoch=status["votingEpoch"],
                      challenge=str(uuid.uuid4()), events=[event]), separators=(",", ":")))
PY
curl -fsS -H 'Content-Type: application/json' --data-binary "@$NET/request.json" \
  "$url/replicate" -o "$NET/replication.json"
"$V" verify-replication "$NET/0/committee.json" "$NET/request.json" "$NET/replication.json"
```

Verification checks the network, epoch, challenge, ordered event signing
hashes, agent signatures and distinct validator Ed25519 signatures. Epoch
zero uses the genesis voters. Later proofs include a BLS-certified epoch
boundary that identifies the actual voters, including after a failed reshare.
The response omits the event bodies. A proof attests to admission at signing
time. It gives no guarantee of future retention, inclusion order or execution
success. Fetch and verify each finality receipt before acting on its outcome.

The collector waits up to three seconds for peer acknowledgments after local
admission. A 503 can mean too few responses or an unavailable epoch proof.
Events may already be durable or finalized. Check receipts and retry with
the same signed events. A 422 can indicate an observer, a stale epoch or an
invalid request. After rotation, select a current voter and refresh the
epoch and challenge. A 409 indicates an event ID collision and a 429
indicates full admission capacity.

## Prove compliance after finalization

Use the default `stark` feature together with `commonware`. Start one worker
on the database of an initialized validator. It needs no validator key or
share. In a separate terminal with `NET` and `V` set as above, load a persistent
32-byte hex storage key from a private secret store into
`PAYLOAD_ENCRYPTION_KEY`. The proof worker always requires encryption of
the stored proof and its private opening. Keep the key for later exports.

```sh
export DATABASE_URL=postgresql://localhost/ves_node_0
export VES_PROOF_POLICY_ID=aml.threshold
export VES_PROOF_POLICY_PARAMS='{"threshold":10000}'
"$V" prove "$NET/0/committee.json"
```

The worker reads accepted plaintext events after the block transaction
commits. It extracts the canonical integer amount, proves the configured
policy and self-verifies each proof. Missing amounts are skipped. An amount
that fails the policy produces a `not_compliant` job. The worker excludes
encrypted events and rejected outcomes. These results cannot change the
consensus decision. Proof retries and polling use the existing
[`VES_PROOF_*` settings](CONFIGURATION.md).

The generated `policy.json` matches this example. Once the job reports
`proved`, run the export with the same database and storage key. The CLI
creates a new private file and refuses to overwrite an existing one.

```sh
curl -fsS "http://127.0.0.1:18300/v1/compliance/$id"
"$V" export-compliance "$NET/0/committee.json" "$event" "$NET/receipt.json" \
  "$NET/policy.json" "$NET/bundle.json"
"$V" verify-compliance "$NET/0/committee.json" "$event" "$NET/policy.json" "$NET/bundle.json"
```

Verification works offline with the original signed event, independently
trusted committee and required policy. It verifies the receipt, derives the
amount commitment from the signed payload and opening, and checks the STARK
against the accepted sequence and policy. **Keep the exported bundle
private.** The opening lets a recipient test guesses about low-entropy
amounts. Share it only with a verifier authorized to read the plaintext.

## Relay certified batches to SetRegistry

Use `verify-batch` to check a stream update offline. Get the batch ID from
the event's anchor record. This works before an L2 transaction exists.

```sh
batch_id=$(curl -fsS "http://127.0.0.1:18300/v1/anchors/$id" | \
  python3 -c 'import json,sys; print(json.load(sys.stdin)["batchId"])')
curl -fsS "http://127.0.0.1:18300/v1/commitments/$batch_id" -o "$NET/batch.json"
"$V" verify-batch "$NET/0/committee.json" "$NET/batch.json"
```

**The `anchor` command signs and submits transactions and can spend gas.**
For an isolated test use the Anvil harness above. To operate a relayer,
configure one designated process with `DATABASE_URL`, `L2_RPC_URL`,
`L2_CHAIN_ID`, `SET_REGISTRY_ADDRESS` and an authorized L2 signing key in
`SEQUENCER_PRIVATE_KEY`. Use the address of a running validator.
The relayer never requires a validator signing share.

```sh
"$V" anchor "$NET/0/committee.json" 127.0.0.1:18300
```

The relayer checks the chain and registry, pins the destination in that
validator database and checks each proposed transaction against a certified
stream update. It recomputes the stream root, verifies its inclusion in the
history hash and checks the threshold signature. It waits for preceding
sequences and uses the existing confirmation and reorganization worker.
The advisory lock covers one database. Separate validators have independent
databases, so run only one relayer for the network.

SetRegistry receives the VES batch commitment through `commitBatch`. The
relayer verifies BLS off-chain. The contract trusts its authorized signer.
Per-event STARK proofs stay off-chain and do not gate the batch. The HTTP
anchor record is a local observation. Confirm the recorded transaction and
contract state independently for an L2 finality decision.

## Execution and trust boundaries

- Genesis fixes the chain ID, peer addresses, validator identities, agent keys,
  store grants and policies. Use a unique chain ID and separate agent keys for
  each network. VES v2 signs the command and base version but has no chain ID.
  This implementation accepts Ed25519 agent signatures. There is no live
  database-backed policy, schema or key registry in consensus.
- Validators admit at most 512 pending events. A block carries at most 256
  events and 512 KiB of encoded events. Rotating networks allow another
  128 KiB for the consensus context and resharing metadata. The proposer
  selects from its local queue. Fixed networks use randomized leaders and
  rotating networks use round-robin leaders. Both verify inline. Every
  validator recomputes the proposal from its exact parent before voting.
- Each accepted event advances its tenant/store sequence and entity version.
  The block commits to the event body, a Merkle root over all decisions and a
  history hash chaining the previous root and ordered VES stream updates.
  The history hash does not provide arbitrary state membership proofs.
- Marshal delivers finalized blocks in order. One PostgreSQL transaction
  writes the block, outcomes, accepted events, deduplication records,
  counters, entity versions and per-stream VES commitments, and deletes
  finalized inbox entries. The node acknowledges delivery after commit.
  History, certificates and the disk-backed execution index grow with the chain.
- Use the same locked build on every validator. Keep the loopback HTTP
  interface on a trusted host even with API access controls enabled.
  The launcher uses loopback test networking
  and generates all local identities on one machine. It exercises failure
  behavior without providing independent administrative fault domains.

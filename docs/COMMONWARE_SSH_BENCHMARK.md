# Benchmark Commonware across four private hosts

Run the controller from the site where clients will submit events. It
creates a fresh fixed committee on four Linux hosts, measures verified
submissions with four voters, stops one validator and repeats with three.
It restarts the same validator, checks that all four databases agree and
tears down the test before writing the result.

Use disposable hosts or dedicated test accounts. The controller starts
its own PostgreSQL servers and generates temporary keys, certificates,
policies and events. For a network you plan to keep, follow the
[private network guide](COMMONWARE_PRIVATE_NETWORK.md#generate-each-identity-on-its-own-host).

## Prepare the hosts

* Use compatible Linux machines with synchronized clocks. The same
  executable must run on the controller and all four hosts. Check CPU
  architecture, shared libraries and available space before uploading.
* Install Python 3 and OpenSSL on all machines. Each voter needs an
  unprivileged SSH account, writable and executable `/tmp`, and
  `pg_config` on the noninteractive shell's path. Its reported binary
  directory must contain `postgres`, `initdb` and `psql`.
* Route private IPv4 traffic directly between voters, preserving each
  peer's advertised source IP. Allow the peer TCP port between all four
  voters. Allow the controller to reach SSH and each API TCP port.
  The benchmark sends API requests over mutual TLS directly to each voter.
* Configure the controller's OpenSSH client for noninteractive login.
  Verify host keys through a trusted channel and provision known hosts
  in advance. The controller requires strict host key checking and
  disables forwarding. Keep SSH credentials out of the inventory.

For example, configure one entry per voter in `~/.ssh/config`.

```sshconfig
Host ves-west
    HostName 10.40.0.11
    User vesbench
    IdentityFile ~/.ssh/vesbench
    IdentitiesOnly yes
```

On the controller, install the [build prerequisites](COMMONWARE.md#run-four-validators).
From the repository root, build the binary and copy the
[example inventory](../examples/commonware-hosts.json) to a private working file.

```sh
umask 077
cargo +1.99.0 build --locked --profile bench --no-default-features --features commonware --bin ves-validator
export VALIDATOR_BIN="$PWD/target/release/ves-validator"
cp -n examples/commonware-hosts.json target/hosts.json
```

Edit `target/hosts.json`. Set `clientSite` to the controller's location.
For each voter, set `ssh` to a distinct SSH alias, `site` to its location,
and `peer` and `api` to two different sockets on the same local RFC 1918
IPv4 address. Each host needs a unique address. Use ports 1024–65535.
Aliases and site names start with a letter or digit and may contain
letters, digits, dots, underscores and hyphens. The array order defines
voter indices 0 through 3.

## Run the benchmark

First check SSH login, required programs and local port availability.
This step skips the binary upload. It cannot verify inter-host routing,
database initialization or executable compatibility. To use a separate
OpenSSH configuration, append `--ssh-config FILE` to both commands.

```sh
python3 scripts/commonware_cluster.py target/hosts.json --check --require-distinct-hosts
python3 scripts/commonware_cluster.py target/hosts.json \
  --require-distinct-hosts --benchmark 40 8 2 --simplex-profile wan --outage-voter 1 \
  --output target/wan-voter1-run1.json
```

### Check for shared Linux hosts

Separate addresses and SSH aliases can point to one operating system.
Each preflight compares Linux boot IDs and machine IDs using a fresh
random key. Workers return keyed hashes through the SSH pipe. The
controller saves only `hostGroups.boot` and `hostGroups.machine`.
Each position contains the first voter index with the same ID, or
`null` if the worker could not read a valid ID. For example,
`[0, 1, 0, 3]` means voters 0 and 2 reported the same ID.

Use `--require-distinct-hosts` for independent-host trials. Both arrays
must equal `[0, 1, 2, 3]` before any binary upload. The flag is also
available on the timing profile and continuous outage runners. Without
the flag, preflight records shared or missing IDs and proceeds. Cloned
VMs can share a machine ID. Separate VMs can share a physical host or
power supply. Confirm physical placement and failure domains with your
infrastructure provider.

### Select the workload

The three numbers specify measured batches per phase, events per batch
and maximum concurrent batches. The example submits 320 measured events
and eight warm-up events per phase, for 656 events per replica. Supply
1–256 events per batch and 1–16 concurrent batches. Concurrency cannot
exceed the batch count. Keep at most 512 events in flight and 8,192
events per phase including the warm-up.

The controller uses [`submit-many`](COMMONWARE.md#pipeline-independent-submissions)
for each measured phase. The default profile is `standard` and the default
outage targets voter 0. For a baseline, repeat with `--simplex-profile standard`
and a fresh output name. Keep the binary, workload, client location and
target voter constant when [comparing profiles](COMMONWARE_PRIVATE_NETWORK.md#choose-a-profile-for-deployment).
Repeat across leader schedules, then vary the outage target to exercise
different surviving quorums. Each invocation creates a new committee.

## Compare all three timing profiles

Run the comparison from the same client site after preflight. This
example creates 36 committees in sequence, one for each combination of
three rounds, four outage targets and three profiles. For a short first
pass, use one round and a single outage target.

```sh
python3 scripts/commonware_compare.py --inventory target/hosts.json \
  --require-distinct-hosts --benchmark 40 8 2 --rounds 3 --outage-voters 0 1 2 3 \
  --output-dir target/region-comparison
```

For a local rehearsal, install the [Linux lab dependencies](#exercise-the-workflow-locally)
and enable the kernel's netem support. This command starts four private SSH
servers on one machine. The [asymmetric peer network](COMMONWARE_PRIVATE_NETWORK.md#emulate-peer-delay-and-packet-loss)
delays packets arriving at voter 3 more than those arriving at the other
voters. Stopping voter 0 makes voter 3 necessary for quorum. Client and
SSH traffic bypass the delays.

```sh
python3 scripts/commonware_compare.py --lab asymmetric \
  --benchmark 20 8 2 --outage-voters 0 --output-dir target/asymmetric-comparison
```

Choose a new output directory for each comparison. The runner records
`plan.json`, rotates which profile runs first and saves each verified run
after teardown. It checks the executable digest, workload, voter sites,
chosen profile, outage target and fresh committee for every run. A failure
stops the comparison and preserves completed runs. Only a successful
comparison writes `summary.json`.

Read each profile separately for each stopped voter. The summary reports
the median of the individual runs' p95 and p99 latencies, the worst p95,
median throughput and median time to first verification and recovery.
Timeout counts sum local observations across voters and runs, excluding
the stopped leader. Several voters can observe the same timeout. Inspect
the individual records before attributing a delay to one link. Use repeated
runs on independent hosts to choose a profile. Each run has a new leader
schedule, and the lab shares CPU and disk.

## Keep traffic running through a voter outage

Use `commonware_outage.py` to measure the client experience from before
a crash through recovery. After [preflight](#run-the-benchmark), run the
following from the client site. Each specified voter gets a separate
trial with a fresh committee, four PostgreSQL servers and mutual TLS.

```sh
python3 scripts/commonware_outage.py --inventory target/hosts.json \
  --require-distinct-hosts --load 30 5 12 --simplex-profile wan --outage-voters 0 1 2 3 \
  --trace-peers --trace-admission --output-dir target/host-outages
```

The load arguments are seconds **per phase**, scheduled batches per
second and events per batch. The example schedules 5,400 events in
90 seconds per trial. Use at least 10 seconds per phase, 1–32 batches
per second and 2–64 events per batch. The three phases together can
contain up to 131,072 events. Choose a fresh output directory.

With `--trace-admission`, the client and all four servers must support
[admission timings](COMMONWARE.md#inspect-client-latency). The report
includes the stage breakdown for each phase. The outage summary compares
admission p50 and p95 when the first endpoint was offline with requests
that tried an online voter first. Only submissions started and completed
entirely within the confirmed outage count toward this comparison. The
checker recomputes each summary from the raw observations. Use
`--require-admission-stages` on the checker to require both groups in
each trial. The HTML report charts the medians and lists p95 for each
voter. Use the same tracing mode on both sides of a comparison. Omit
both admission flags when running older binaries.

To catch delays in switching endpoints, pass `--max-offline-first-gap-ms 75`
to the checker. This example allows up to 75 ms of additional median
admission time when the stopped voter is first. The limit applies to
each current trial and requires both groups. It compares separate
sets of requests. Use `--max-gap-ms` separately to cap the longest time
without a verified receipt.

1. The controller waits until each voter has observed votes from the
   other three. It then starts the [mixed two-store workload](SEQUENCER_READINESS.md#interpret-the-load-phase)
   on a fixed schedule with up to 16 concurrent clients.
2. At the first boundary it kills the selected validator. The database
   and voting journal remain intact. The client rotates through **all**
   four API endpoints, including the stopped one. No pause or queue
   drain separates the phases.
3. At the second boundary it restarts the validator. Clients continue
   submitting for another phase. The controller waits for all four
   voters to drain, reconstructs decisions from the verified receipts
   and compares two SHA-256 digests with each host's database. These
   cover all decisions in block order and all accepted event IDs with
   their tenant, store and sequence.

For a [local rehearsal](#exercise-the-workflow-locally), use
`--lab loopback` for four SSH servers on one machine or `--lab regional`
for four isolated Linux network namespaces. The latter also requires
kernel netem support. It adds a 20 ms one-way peer delay with 5 ms
jitter. Client API and SSH traffic stay local.

```sh
python3 scripts/commonware_outage.py --lab regional --load 30 5 12 \
  --simplex-profile wan --outage-voters 0 1 2 3 \
  --output-dir target/lab-outages
```

### Repeat a validator and PostgreSQL crash

By default the outage stops only the validator. Add `--crash-postgres`
to stop the validator first, then force an immediate shutdown of the
PostgreSQL server that the worker created for that voter. The worker
needs `pg_controldata` in the same directory as `postgres`. It leaves
the voting journal and database files in place. The host, SSH session
and operating system remain up throughout the trial.

For a repeated drill, use the same four disposable hosts and select the
timing profile appropriate for their links. This example assumes LAN
timing. Each target runs once per round with a new committee. The first
target rotates between rounds. With `--pair-peer-profiles`, each voter
also alternates which profile runs first.

```sh
python3 scripts/commonware_outage.py --inventory target/hosts.json \
  --require-distinct-hosts --load 15 5 12 --simplex-profile lan \
  --peer-profile standard --outage-voters 0 1 2 3 --rounds 2 \
  --trace-peers --crash-postgres --output-dir target/host-crash-rounds
python3 scripts/check_commonware_outage.py target/host-crash-rounds \
  --require-distinct-hosts --require-all-voters --min-rounds 2 \
  --require-postgres-crash --require-rejoin --html target/host-crash-rounds.html
```

Use `--lab regional` in place of `--inventory target/hosts.json` and
remove both `--require-distinct-hosts` flags for a single-host rehearsal.
For multiple rounds the raw files are named `round-R-voter-N.json`.
The checker requires a complete schedule, a distinct committee for every
trial and matching rounds and crash modes in comparisons. It applies
each service limit to **every trial**. A fast round cannot cancel out
a missed target in another round.

1. After the validator exits and its SQL sessions close, the worker
   records the block height and tip digest, the decision count and
   digests of decisions, accepted stream order and pending envelopes
   in inbox order. Raw envelopes stay on the host.
2. The worker sends `SIGQUIT` to its own temporary postmaster and checks
   that the stopped database still has the control state `in production`.
   The confirmed outage starts after this check.
3. On restart the worker opens the same database and compares the
   recovered snapshot with the first one **before** starting the validator.
   A mismatch stops the drill. The `postgresCrash` record includes both
   snapshots, the local time to a successful SQL query (`sqlReadyMs`) and
   the time to recompute the snapshot (`snapshotCheckMs`). Both intervals
   are included in the controller's restart-to-ready measurement.
4. After drain the worker checks that each pending ID has a decision
   above the old tip. The controller checks agreement across all four
   replicas and compares the pre-crash decisions and accepted events
   with the receipt history through that height. Offline checks can
   verify recorded counts, timings and digest equality. The live run
   performs the proof and database checks.

### Require a nonempty inbox

An immediate crash can land between batches with nothing waiting in the
inbox. For a dedicated test, change `--crash-postgres` to
`--crash-postgres pending` and add `--require-pending` to the checker.
The worker holds a share lock on the disposable block table while
clients keep submitting. It waits up to six seconds for actual pending
events before stopping the validator. The transaction ends before
the snapshot. A ten-second server timeout also releases the lock if
the worker disconnects. An empty inbox fails this drill.

This artificial pause can affect client latency and shorten the
confirmed outage. Report its results separately. The checker can also
apply `--require-pending` to ordinary database crash trials to require
a nonempty inbox in each one.

### Interpret the outage measurements

`plan.json` records the binary digest and requested workload.
Each voter file includes per-batch timings, acknowledgment signer indices,
readiness samples and the observed stop and restart times. An interrupted
trial can leave a partial report marked `failed`. A success summary is
written only after verification and teardown of every requested trial.

| Field | Interpretation |
| --- | --- |
| `phases[].scheduledToVerifiedMs` | Time from the scheduled start to verification. A late batch stays in its original phase, including any delay waiting for a client. |
| `phases[].verifiedInWindow` | Events scheduled for that phase whose batches finished by its end. A phase boundary is a planned time, and an SSH action takes time to complete. |
| `outage.verifiedWhileDown` | Events whose clients started after the stop was confirmed and finished before restart was requested. The acknowledgments must be signed by exactly the three survivors. |
| `outage.freshVerifiedPerSecond` | The preceding event count divided by the confirmed outage duration. This excludes batches crossing either boundary. |
| `outage.failedEndpointFirstEvents` | Subset that tried the stopped endpoint first and succeeded through another endpoint. The test requires at least one such batch. |
| `outage.stopToFirstFreshVerifiedMs` | From requesting the stop through the first verification of a batch started after confirmation. |
| `outage.longestVerificationGapMs` | Longest stretch without a client completion during the confirmed outage. Includes the leading and trailing intervals and counts completions of earlier requests. |
| `outage.restartToVerifiedHeightMs` | From requesting restart until the voter reports ready at or above the highest receipt height verified before restart. Includes polling. |
| `outage.caughtUpUnderLoad` | Whether at least one new batch started after the returning voter reached that height. |
| `outage.returningVoterAcknowledgedEvents` | Events in new requests whose acknowledgment included the restarted validator. These signatures attest to durable admission. Finality has its own proof. |
| `outageMetrics` | Simplex counter changes between the first and last complete samples taken on the survivors during the confirmed outage. Several voters can observe the same timeout. |

The `recovery` section breaks down catch-up for the returning voter. Every
time starts at the restart request. The target is the highest receipt height
the clients verified before that request. The controller waits for the
restart command to return before using a poll. Times include the delay
until that poll finishes, so several milestones can share a timestamp.

| Field | First observation after restart |
| --- | --- |
| `firstResponseMs` | A valid readiness response, including HTTP 503. |
| `firstAdvanceMs` | The local projection has advanced at least once since startup. |
| `targetKnownMs` | The highest tip the voter knows about reaches the target. |
| `targetCommittedMs` | The local database reaches the target, even if it still trails the network. |
| `readyMs` | The database reaches the target and the voter reports ready. Equals `outage.restartToVerifiedHeightMs`. |

`peakLagBlocks` is the largest sampled difference between known and
committed height through that first qualifying ready response. It can
underestimate the backlog before the voter learns of a newer tip. Each
poll keeps HTTP 200 responses in `voters` and HTTP 503 responses in
`unready`. Two null entries for one voter mean no response was received.
Older reports lack these extra observations and retain the original
catch-up check.

### Diagnose a slow rejoin

Add `--trace-peers` to the outage command for a diagnostic run. After
restart, the controller requests metrics from the returning voter after
each successful readiness poll, including HTTP 503 responses. It records
counts and the time the metrics request finished. Each sample counts
connected committee peers and the subset for which the voter has a
positive latest vote. A disconnected peer's earlier votes are excluded.

`peerRecovery` gives the first observed connection, all three connections,
the first connected peer with a vote and all three connected peers with
votes. Each time is relative to the restart request. A null means the
controller did not observe the milestone before the run ended. Compare
these times with `targetKnownMs` and `targetCommittedMs` to narrow down
the delay. A peer count alone cannot establish quorum or finality. Use
the same tracing mode on both sides of a comparison because these extra
requests can affect polling frequency.

Use the raw reports to check the latency and recovery budgets for each
outage target. A successful agreement check can coexist with long gaps
between verified batches. A run on one host cannot measure the effects
of independent infrastructure failures.

### Check a completed run against service targets

The offline checker reads the plan, summary and individual JSON files.
It recalculates phase latencies, outage counts and catch-up time from
the samples. The online clients verify the original cryptographic proofs
during the run. The JSON reports alone cannot authenticate a committee
or prove that a host was physically independent.

```sh
python3 scripts/check_commonware_outage.py target/lab-outages --binary "$VALIDATOR_BIN" --require-all-voters
```

Use `--binary` to check the SHA-256 of the local executable against the
plan and every trial. Save a copy before rebuilding at the same path.
Omit the flag to review archived reports when the executable is unavailable.

Set limits for your service before testing. The following numbers are
illustrative. Each latency limit applies separately to all three phases
for every stopped voter. A missed limit returns exit code 1 and reports
each violation. Incomplete results and invalid arguments return code 2.

```sh
python3 scripts/check_commonware_outage.py target/host-outages \
  --require-distinct-hosts --require-all-voters --require-rejoin \
  --max-p95-ms 2000 --max-p99-ms 4000 --max-gap-ms 3000 \
  --max-recovery-ms 5000 --min-outage-rate 55
```

`--require-inventory` rejects lab data. `--require-distinct-hosts` also
requires complete, distinct [Linux host observations](#check-for-shared-linux-hosts)
in every current and reference trial. Older runs without these observations
remain readable without the stricter check. `--require-rejoin` requires a
ready voter at the verified height while new requests are still starting
and its signature on at least one fresh admission after restart. All
limits are optional. Without limits, the checker verifies the consistency
of the measurements and prints a comparison table.

To compare two profiles, rerun the same command with a different
`--simplex-profile` and a fresh output directory. For example, compare
a LAN run against the preceding WAN rehearsal.

```sh
python3 scripts/check_commonware_outage.py target/lab-outages-lan \
  --compare-to target/lab-outages --require-all-voters --require-rejoin
```

The checker pairs trials by stopped voter. It requires different
committees and matching validator binaries, site labels, topology, peer
delay settings and workload. Limits and `--require-rejoin` apply to
the current run. The live timeout column sums observations about online
leaders across the three survivors during the sampled outage. Repeat
with multiple leader schedules before choosing settings for a site.

### Compare peer reconnection profiles

Use `--peer-profile` with `standard`, `responsive`, `directed` or
`directed-responsive` for a single run. For a paired experiment,
`--pair-peer-profiles` runs standard and responsive.
`--pair-peer-profiles directed` runs standard and directed.
`--pair-peer-profiles directed-responsive` compares the standard
settings with one assigned dialer per pair and a faster retry schedule.
The first profile alternates between targets and between rounds. Each
trial generates a new committee. The controller verifies the effective
peer settings on all four validators before the workload and again
after recovery. Bootstrap always uses standard dial settings.

```sh
python3 scripts/commonware_outage.py --lab regional \
  --load 30 5 12 --simplex-profile lan --outage-voters 1 3 0 2 \
  --pair-peer-profiles --trace-peers --output-dir target/peer-pairs
python3 scripts/check_commonware_outage.py target/peer-pairs/responsive \
  --compare-peer-to target/peer-pairs/standard --require-all-voters \
  --require-rejoin --html target/peer-pairs.html
```

Each profile has its own plan and trial files. Both summaries require
every trial to pass verification and teardown. If the sequence stops,
inspect the last voter file for its phase and failure type. Keep the
completed trials with that attempt and use a new directory for a repeat.

The comparison labels the first directory as current and the reference
as previous, regardless of execution order. Service limits and
`--require-rejoin` apply to the current directory. Run the checker on
the reference directory as well to check both against the same limits.

For independent hosts, replace `--lab regional` with
`--inventory target/hosts.json --require-distinct-hosts`. Use a fresh
output directory. The checker requires identical validator binaries,
Simplex timers, workload, peer network and tracing mode. It rejects
comparisons with missing or identical peer profiles. The other
comparison modes hold the peer settings fixed.

With tracing enabled, the controller reads dial attempts and handshake
rate limits before traffic starts and after the databases drain. It
subtracts each surviving voter's starting counters. For the returning
voter it counts attempts since process restart, because the old process
lost its counters. `peerWork` excludes any attempts that voter made
before it stopped. IP, subnet and concurrency limits are reported
separately. A single attempt can hit multiple limits.

The checker compares time to the first connection, the first connected
peer with a recorded vote and all three connected peers with recorded
votes. A chart requires that observation in every trial. Compare these
times with the first API response. A connection may predate the first
metrics scrape or disappear before a vote arrives.
Add `--max-all-peers-ms N` to reject a missing observation
or one later than N milliseconds after restart. This check is separate
from `--max-recovery-ms`, which measures readiness through a verified
receipt height.

### Measure faster retries with one dialer per pair

The following comparison tests a fixed committee with WAN Simplex
timers, 60 events/s and 20 seconds per phase. It changes both the dial
assignment and retry schedule. Use `--peer-profile directed` as a separate
reference to isolate retry timing. Keep the binary, network, load and
tracing options identical for both sides of a peer comparison.

```sh
export VALIDATOR_BIN=target/release/ves-validator
python3 scripts/commonware_outage.py --lab regional --load 20 5 12 \
  --outage-voters 0 1 2 3 --simplex-profile wan \
  --pair-peer-profiles directed-responsive --trace-peers --trace-admission \
  --output-dir target/v11-reconnect
python3 scripts/check_commonware_outage.py target/v11-reconnect/directed-responsive \
  --binary "$VALIDATOR_BIN" \
  --compare-peer-to target/v11-reconnect/standard --require-all-voters \
  --require-rejoin --require-admission-stages --max-offline-first-gap-ms 75 \
  --max-recovery-ms 5000 --max-p95-ms 2000 --max-p99-ms 4000 \
  --max-gap-ms 3000 --min-outage-rate 55 --html target/v11-reconnect.html
```

The checker saves the comparison even if the current run misses a
performance limit. It exits with status 1 for missed limits. Repeat with
an inventory and `--require-distinct-hosts` on both commands before
choosing deployment settings.

### Test one dialer per connection

Use this [fixed committee profile](COMMONWARE.md#configure-peer-reconnection)
to isolate dialing direction from retry speed. The standard and directed
trials use the same timers. This example also exercises an immediate
PostgreSQL shutdown. The controller must be able to reach all four hosts.

```sh
python3 scripts/commonware_outage.py --inventory target/hosts.json \
  --require-distinct-hosts --load 15 5 12 --simplex-profile lan \
  --outage-voters 0 1 2 3 --rounds 2 --pair-peer-profiles directed \
  --trace-peers --crash-postgres --output-dir target/directed-hosts
python3 scripts/check_commonware_outage.py target/directed-hosts/directed \
  --compare-peer-to target/directed-hosts/standard --require-distinct-hosts \
  --require-all-voters --min-rounds 2 --require-postgres-crash \
  --require-rejoin --html target/directed-hosts.html
```

For a local rehearsal use `--lab regional` in place of the inventory and
remove both `--require-distinct-hosts` flags. New committees get new key
orders, so the same stopped voter may initiate a different set of links
on a later trial.

With tracing, `peerKeyOrder` lists voter indices in public key order.
`dialsByTarget` lists the dial attempts by destination voter index on
each process. The controller checks the direction of all six links after
the initial connections form. It checks again after drain. Only the
restarted process can have reset counters or still be missing a dial.
The offline checker repeats these checks from the saved counts and ranks.
The report shows the initial directions and the targets dialed by the
returning process. Neither the ranks nor the counts contain private keys.

### Compare validator builds

Use `--compare-build-to` when the binary changes. The checker requires
different binary digests and identical Simplex settings, including the
timeout values. It keeps the same checks for workload, topology, voter
indices, peer tracing and fresh committees as the profile comparison.
When both reports include host groups, those groups must match too.

```sh
python3 scripts/check_commonware_outage.py target/host-outages-current \
  --compare-build-to target/host-outages-previous \
  --binary "$VALIDATOR_BIN" --baseline-binary target/ves-validator-previous \
  --require-distinct-hosts --require-all-voters --require-rejoin \
  --html target/outage-builds.html
```

The table shows the median and worst value across outage targets, plus
the count of targets with a lower value. A median of trial p95 values
gives each voter equal weight. It does not describe a pooled latency
distribution. Use `--html NEW_FILE` with or without a comparison for a
standalone report with expandable voter details. A missed limit appears
in the report and still returns exit code 1. Existing files are preserved.

## Read the report

Successful runs print a final JSON line. The optional `--output` path must
be a new file in an existing directory. Status and voter arrays follow the
inventory order. Durations come from the controller's clock.

| Field | Meaning |
| --- | --- |
| `binarySha256`, `committeeSha256` | Digests of the deployed executable and the agreed public committee file |
| `startup.statusRequestMs` | One fresh TLS connection and status request per voter, including server processing |
| `phases[0]`, `phases[1]` | Measurements with four online voters and then the three survivors |
| `eventsPerSecond`, `batchLatencyMs`, `stagesMs` | Wall-clock throughput and nearest-rank p50, p95 and p99 batch and stage times, excluding warm-up |
| `warmupLatencyMs` | Time for a separate, single-batch submission before each measured phase |
| `stopToFirstVerifiedMs` | Time from sending the stop command through the first verified warm-up after the outage, including SSH and metrics sampling |
| `simplexByVoter`, `warmupSimplexByVoter` | Per-voter view, nullification and timeout changes during each interval. The offline-leader counts are a subset of the timeouts |
| `restartToAgreementMs` | Time from restart request through readiness, network and profile checks and database comparison |
| `identicalRowsPerReplica`, `eventOrderSha256` | Verified row count and SHA-256 of the ordered event IDs joined by newlines without a trailing newline |
| `executionIndexByVoter` | Each voter's [execution index](COMMONWARE.md#execution-index-memory) counts after agreement, in inventory order |

Each submission must have a verified quorum acknowledgment and accepted
receipts. The controller replays the measured proofs offline outside the
timed interval. All four databases must contain exactly the submitted IDs
including warm-ups, with contiguous sequences from one and the same order.
The outage measures a process crash with its database intact. Clients
target the surviving voters directly, so these times exclude discovery
of a failed API endpoint.

## Lifecycle and failure handling

The controller opens four SSH sessions and streams the same binary to
each host. Each worker checks the upload digest before execution, creates
a private `/tmp/ves-host-*` directory and runs PostgreSQL on a local socket
inside it. Peer and server TLS private keys stay on their host. The
controller validates signed peer records, compares the four DKG outputs,
issues one-day certificates and distributes per-host API policies. If
one worker fails during DKG, the controller closes all four input pipes
to interrupt peers still waiting for shares. Retain the failed trial
record and use a new output directory for a fresh attempt.

Keep the controller running through teardown. On SIGTERM the controller
attempts to close its SSH sessions. Closing the SSH input asks each worker
to stop its own processes and remove its directory. The local lab launcher
allows its child up to 120 seconds to finish cleanup after interruption.
A network partition can delay disconnect detection. After an abrupt
machine failure or unconfirmed teardown, inspect the test account's
processes, listeners and scratch directories before retrying. Treat
remaining files as sensitive. A failed run produces no success summary.

## Exercise the workflow locally

With the binary selected above, run as a regular user with OpenSSH client
and server tools installed. The integration tests create four temporary
SSH servers, host keys and a private known-hosts file. The second mode
also needs Linux user and network namespaces, `iproute2`, `util-linux`
and Bubblewrap.

```sh
python3 scripts/test_commonware_cluster_unit.py
python3 scripts/test_commonware_cluster.py
python3 scripts/test_commonware_cluster.py --private-net
```

Both tests first verify that the strict host check rejects the local
workers before binary upload. The loopback test then stops voter 1 and
checks 40 events per replica. The
private test uses four separate network namespaces, stops voter 3 and
checks 656 events. Both share one machine's CPU and storage. Use physical
hosts at the intended sites for regional measurements.

# Sequencer readiness checklist

The sequencer gives a tenant and store an ordered record of signed events.
For example, two agents can submit updates to version 7 of the same order.
Once one valid update advances the version to 8, the other can be rejected
as stale. The caller can use a receipt to check what happened. Payments,
compliance proofs and settlement have their own completion conditions.

The default server serializes updates in PostgreSQL. Multiple API processes
can share that database. The opt-in Commonware validator runs with a separate
database per voter. Three of four voters can finalize an order under the
[Simplex fault assumptions](COMMONWARE.md). A quorum acknowledgment means
the submission was replicated. Wait for a verified final receipt before
treating a business decision as final.

## Compare the two execution paths

Run from the repository root as an unprivileged user with the
[validator build prerequisites](COMMONWARE.md#run-four-validators).

```sh
python3 scripts/test_commonware.py --execution-parity
cargo +1.99.0 test --locked --features commonware-simulation --lib
```

The first command creates a disposable socket-only PostgreSQL cluster.
The [comparison tests](../src/consensus/tests/parity.rs) generate 125
ordered three-event traces covering two stores, reused commands and
different base versions. Each trace runs as individual SQL submissions
and one deterministic validator block. Compare acceptance, assigned
sequence, duplicate-command rejection, version conflicts and each
store's final sequence. The tests use fresh event IDs. The library tests
separately exercise faulty votes, skipped leaders and consensus agreement.

The block projection test commits interleaved updates to two stores and
checks version increments, sequence heads, receipt timestamps and command
reservations. It rejects gaps and repeated sequence numbers. A forced
reservation conflict after the event insert must leave the previous block
intact, and a retry after removing the conflict must commit exactly once.

**Retry one corrected command in a separate request.** A standalone API
batch filters out a repeated command ID before it checks versions. If the
first attempt is stale, both attempts in that batch can be rejected. A
validator executes an ordered block that can combine many requests. A
stale attempt leaves the command available to a later valid event in
that block. The batch retry test pins this distinction. After a confirmed
version conflict, read the current state, use a new event ID and sign the
corrected update. For an uncertain response, retry the original signed
event and check its receipt before issuing a replacement.

## Local failure drill

One [asymmetric SSH lab run](COMMONWARE_SSH_BENCHMARK.md#compare-all-three-timing-profiles)
used 20 batches of eight events per phase at concurrency two. Incoming
peer traffic to voter 3 had 200 ms of delay and 30 ms of jitter. Other
voters received 20 ms of delay and 5 ms of jitter. Stopping voter 0 made
the slow peer essential for quorum. After each restart all four databases
agreed on the order of 336 events including warm-ups.

| Profile | Four voters, batch p95 | Three voters, batch p95 | Stop to first verified submission | Restart to agreement |
| --- | ---: | ---: | ---: | ---: |
| Standard | 0.84 s | 7.30 s | 0.69 s | 7.64 s |
| WAN | 0.80 s | 5.36 s | 1.20 s | 2.73 s |
| LAN | 1.32 s | 3.22 s | 0.86 s | 7.37 s |

LAN had the fastest sustained three-voter p95 but also recorded timeouts
against online leaders in both phases. Standard and WAN recorded none
against online leaders. Retest all profiles with multiple leader schedules
on dedicated hosts. Each profile ran once with a new committee, and the
lab shared the machine with other test and build processes.

## Exercise sustained load and overload

On Linux, run a disposable four-voter network with mutual TLS, a separate
database per voter and one local PostgreSQL cluster. Use an unprivileged
account with access to its child processes under `/proc`. These commands
use the optimized benchmark profile without the optional STARK and
post-quantum features. Workers for settlement and compliance stay offline.

```sh
cargo +1.99.0 build --locked --profile bench --no-default-features --features commonware --bin ves-validator
export VALIDATOR_BIN=target/release/ves-validator
python3 scripts/test_commonware.py --soak 120 5 12 --simplex-profile wan \
  --soak-report target/soak-trial-1.json
python3 scripts/test_commonware.py --soak 120 10 12 --simplex-profile wan \
  --soak-report target/soak-trial-2.json
```

The three arguments are duration in seconds, scheduled batches per second
and events per batch. The first trial schedules 600 batches with 7,200
events. The second doubles the rate and schedules 14,400 events.
Use at least ten seconds, 1 to 32 batches per second, 2 to 64 events per
batch and at most 131,072 timed events. Choose a fresh report filename on
each run. The harness prints a summary and the optional private JSON file
adds the binary digest, raw resource samples and one timing row per batch.
Failed trials can leave a partial report marked `failed`. Keep the exit
status and logs with each report.

### Enforce sustained workload targets

Set the limits before generating reports. The following example schedules
120 events/s for five minutes with the standard transport. The thresholds
are illustrative. The two drain times measure different workloads.

```sh
python3 scripts/test_commonware.py --soak 300 10 12 --simplex-profile wan \
  --peer-profile standard --soak-report target/soak-300-120-standard.json
python3 scripts/check_commonware_soak.py target/soak-300-120-standard.json \
  --binary "$VALIDATOR_BIN" --min-seconds 300 --min-rate 119 \
  --max-p95-ms 2000 --max-p99-ms 4000 --max-load-drain-ms 5000 \
  --max-queue-drain-ms 10000 --max-catch-up-ms 5000
```

The checker recomputes batch latency, throughput and resource summaries.
It checks the blocked writer, progress through the last receipt height,
empty queues and expected decision counts. Add `--max-rss-mib` to limit
peak resident memory per validator. Exit code 1 means a limit was missed.
Exit code 2 means invalid arguments or incomplete or inconsistent evidence.
Use fresh reports with peer settings, receipt heights and both ledger
digests. The load generator verifies the signatures during the trial.
The saved timings, overload observations and digests cannot independently
prove the signatures or physical host placement.

The overload report's `fourthVoterRestart` field records the height at
shutdown, the signed checkpoint loaded on restart and the first height
observed via the status API. The harness counts decisions in PostgreSQL
between the checkpoint and the shutdown height. This separates local
replay from new blocks fetched after reconnection. `firstStatusMs`
includes process startup, replay and polling delay. `fourthVoterCatchUpMs`
ends when all four voters report ready with the expected event count
and empty memory and SQL queues. Older runs can lack the replay trace.

Use `--require-recovery` to require the [startup measurements](COMMONWARE.md#signed-restart-checkpoints).
The checker reconciles replay counts with the shutdown height and SQL
decision count. It also checks that the measured stages fit inside
validator startup and the observed time to first status.

The fourth voter's `observations` record its height, event count, readiness
and connected and voting committee peers. Each poll has a distinct
completion time for status, readiness and metrics. `milestones` records
the first observation of each condition. They are upper bounds on when
the conditions occurred, and several conditions can first appear in
one poll. The final catch-up time includes the scrapes and SQL checks.

### Compare acknowledgment latency

Keep a copy of the previous optimized validator before rebuilding.
Use trusted builds with compatible journals, databases and CLI flags.
Both builds run with the same disposable voter's signing key.

```sh
export VALIDATOR_BIN=target/release/ves-validator
BASELINE=target/ves-validator-before-admission
REPORT=target/soak-admission.json
python3 scripts/test_commonware.py --soak 180 10 20 --simplex-profile wan \
  --peer-profile standard --compare-admission "$BASELINE" --soak-report "$REPORT"
python3 scripts/check_commonware_soak.py "$REPORT" --binary "$VALIDATOR_BIN" \
  --admission-baseline "$BASELINE" --require-admission-stages \
  --require-receipt-stages --require-recovery --min-seconds 180 --min-rate 198 \
  --max-p95-ms 2000 --max-p99-ms 4000 --max-load-drain-ms 5000 \
  --max-queue-drain-ms 10000 --max-catch-up-ms 5000
```

The live workload uses the updated client and validators. Check
`load.clientStages.admissionStages` for [admission timings](COMMONWARE.md#inspect-client-latency).
The new TLS listener enables `TCP_NODELAY` on accepted API sockets so
small replies can be sent immediately after the handshake. Consensus
timers, quorum checks and the signed proof format are unchanged.

After overload recovery, the harness alternates voter 0 between the
baseline and updated servers, keeping its database and journal in place.
The other three voters stay online. The start order is A, B, B, A, A,
B, B, A with the baseline first. After each start and drain, the updated
client retries the first finalized batch six times against voter 0 alone.
Each attempt uses a fresh process, challenge, connection and proof
directory. It verifies the new signed acknowledgment and checks that
every receipt has its original height, index and decision. The harness
restores the updated build and compares all four databases again.

The checker verifies the binary digests, sample order and durations.
The medians cover 24 admissions per build, ending with durable local
storage of the acknowledgment. A baseline can omit the diagnostic
header. Retries exercise quorum collection for known events. Use the
live workload to measure new writes and time to verified finality.

### Compare verified receipt retrieval

Keep a copy of the previous optimized binary in
`target/ves-validator-before-receipts` before rebuilding. Use a trusted
baseline because both clients receive disposable API and TLS credentials.

```sh
export VALIDATOR_BIN=target/release/ves-validator
BASELINE=target/ves-validator-before-receipts
REPORT=target/soak-receipts.json
python3 scripts/test_commonware.py --soak 180 10 20 --simplex-profile wan \
  --peer-profile standard --compare-receipts "$BASELINE" --soak-report "$REPORT"
python3 scripts/check_commonware_soak.py "$REPORT" --binary "$VALIDATOR_BIN" \
  --receipt-baseline "$BASELINE" --require-receipt-stages --require-recovery \
  --min-seconds 180 --min-rate 198 --max-p95-ms 2000 --max-p99-ms 4000 \
  --max-load-drain-ms 5000 --max-queue-drain-ms 10000 --max-catch-up-ms 5000
```

Each timed submission now includes [client stages](COMMONWARE.md#inspect-client-latency).
The checker reconciles their durations with the CLI total and checks
publication counts against batch size. After live traffic and recovery,
the optional comparison uses the first batch and fresh proof directories
for 24 GET-only runs. It alternates which binary runs first in each pair,
checks the original decisions and requires identical saved proof bytes.
The medians include process launch, TLS, retrieval, verification and
durable publication. Admission and waiting for new blocks are excluded.

### Compare local restart times

Keep a copy of the earlier optimized validator before rebuilding. Use
two trusted executables with compatible state, journal and CLI formats.
Both will have access to the disposable test voter's private key.

```sh
export VALIDATOR_BIN=target/release/ves-validator
BASELINE=target/ves-validator-before
REPORT=target/soak-restart-index.json
python3 scripts/test_commonware.py --soak 180 10 20 --simplex-profile wan \
  --peer-profile standard --compare-restart "$BASELINE" --soak-report "$REPORT"
python3 scripts/check_commonware_soak.py "$REPORT" --binary "$VALIDATOR_BIN" \
  --baseline "$BASELINE" --require-recovery --min-seconds 180 --min-rate 198 \
  --max-p95-ms 2000 --max-p99-ms 4000 --max-load-drain-ms 5000 \
  --max-queue-drain-ms 10000 --max-catch-up-ms 5000
```

After measuring live catch-up, the harness stops the other three voters.
It retains the latest signed checkpoint and replay tail. If a checkpoint
is missing or due for replacement, it requests one at the tip and records
`forcedCheckpoint`. The harness starts the same isolated voter eight
times in the order A, B, B, A, A, B, B, A. A is the baseline. Each start
uses the original journal in place. The voter must return authenticated
status and remain unready. The harness compares the checkpoint digest,
SQL tip, ordered decisions, accepted effects and empty queue after every
stop, then brings back all four voters on the current build and checks
an old retry and replica agreement.

The checker reports median process launch to first status for each
binary. Polling sleeps 20 ms between attempts. These repeated starts
share filesystem and PostgreSQL caches. They isolate local recovery
from peer synchronization. The five-second target still applies to
the separate live catch-up measurement.

### Interpret the load phase

- The generator signs fresh events before timing starts. Four out of
  every five batches go to one store. Each ten batches include one pair
  racing the same entity version and one pair reusing a command ID.
  Each final decision counts toward event throughput, including rejections.
- Up to 16 concurrent clients submit on a fixed schedule. Each batch
  starts a new CLI process, obtains a verified quorum acknowledgment,
  collects the final receipts and verifies them against the committee.
  `clientMs` includes process and TLS setup. `startDelayMs` captures client
  backlog. Use `scheduledToVerifiedMs` for end-to-end p95 and p99.
  A dispatch delay over 30 seconds aborts the trial.
- Compare `startedWithinWindow` and `verifiedWithinWindow` with the event
  count. `verifiedPerSecond` divides the total event count by the longer
  of the scheduled window and the time until the last client finishes.
  Late batches remain in the latency distribution. `drainAfterWindowMs` ends
  when the harness has verified the receipts and observed all four voters
  ready with empty memory and SQL queues. It includes polling time.
- One third of the way through, a four-second PostgreSQL lock holds up
  writes to voter 0's block table. The harness checks that it observed
  a waiting writer and projection lag. This simulates delayed writes.
  Test real storage latency and full volumes separately.
- Resource samples cover the load and drain interval. They record voter
  CPU time, process peak RSS, allocated blocks in each state directory
  and open unlinked files including the execution index, database size,
  pending events and projection lag. PostgreSQL WAL bytes are measured
  once for the shared cluster. CPU and RSS exclude the clients and
  PostgreSQL. Short spikes between samples can be missed. Sampling and
  client processes compete for CPU on the same host.

### Check the full inbox and recovery

After the timed phase, the harness stops two voters and queues 511
events on voter 0. A two-event batch must return HTTP 429 with neither
event inserted. The remaining slot is filled, a pending event is retried
and voter 0 restarts. All 512 queued IDs must survive in order. No new
decision can finalize with two voters. Restoring a third voter lets the
queue drain. The original rejected batch must then succeed. The fourth
voter rejoins and a client retrieves all 514 receipts without resubmission.

The report separates quorum restoration, retry and fourth-voter catch-up
times. The harness also resubmits the first timed batch using a fresh proof
directory. It reconstructs command and version decisions from the verified
block order, checks contiguous accepted sequences per store and compares
every outcome and accepted event with all four databases.

A passing run establishes correctness for this workload. Set deployment
budgets for latency, resource growth and recovery separately. Repeat at and
above expected peak on dedicated hardware before making capacity claims.

### Local results on 13 December 2026

One 120-second run at each rate used the same optimized binary, twelve
events per batch and the WAN timing profile on loopback. The four voters,
clients and PostgreSQL 12.22 shared one Linux host. The table gives
scheduled-to-verified batch latency, the largest voter peak RSS and the
time from starting the third voter to draining all 512 queued events.

| Offered events/s | Verified in 120 s | Verified/s | p95 | p99 | Peak RSS | Queue drain |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 60 | 7,200 of 7,200 | 60.00 | 145 ms | 543 ms | 63.6 MiB | 4.81 s |
| 120 | 14,388 of 14,400 | 119.97 | 183 ms | 350 ms | 98.7 MiB | 6.63 s |

At 120 events/s, the final batch finished after the scheduled window.
All receipts verified and all voters reported empty queues within 93 ms
of the end of the window. The paused voter reached a sampled lag of 23
blocks. Each database grew by 49.3 to 51.2 MiB during load and drain.
The shared cluster produced 290.7 MiB of WAL.

Across both runs, including 514 extra events per recovery drill, all
four replicas matched 22,268 acceptances, 180 version conflicts and 180
duplicate commands. These single runs do not establish a trend in tail
latency or a limit on long-term storage growth.

### Longer histories on 14 December 2026

Two fresh fixed committees processed 36,000 scheduled events apiece on a
single Linux host. Both used the optimized Commonware build, WAN timers,
standard peer dialing, mutual TLS over loopback and ten batches/s. The
first ran for 300 seconds with twelve events per batch. The second ran
for 180 seconds with twenty. They used the same latency and recovery
limits [shown above](#enforce-sustained-workload-targets), with minimum
rates of 119 and 198 verified events/s respectively.

| Offered events/s | Verified in window | Verified/s including late completions | Batch p95 | Batch p99 | Load drain | Full queue drain | Fourth voter catch-up |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 120 | 35,976 | 119.93 | 546 ms | 953 ms | 0.51 s | 5.16 s | 5.93 s |
| 200 | 35,900 | 199.44 | 1,949 ms | 3,730 ms | 1.16 s | 7.97 s | 6.53 s |

Both trials exceeded the five-second catch-up target. Both met the other
illustrative limits. The higher rate left little headroom under the
two-second p95 target. Client scheduling delay alone reached 504 ms at
p95. The peak validator RSS was 239.7 MiB in the longer trial and
171.3 MiB in the shorter one. The shared PostgreSQL cluster wrote
738.1 MiB and 721.8 MiB of WAL respectively.

The second trial added a restart trace. Voter 3 loaded the checkpoint at
height 1,046 and replayed 2,480 decisions across 75 blocks through height
1,121. The first successful status poll arrived after 5.28 seconds.
The remaining 1.25 seconds included synchronization, readiness polling
and confirmation that all SQL queues had drained. Neither trial separated
the time spent rebuilding the index from local block replay.

In each overload test all 512 pending events survived restart. The
two events refused during overload succeeded on retry. Including those
tests, all four replicas matched the 73,028 verified receipts across
the two trials. These comprised 72,068 acceptances, 480 version conflicts
and 480 duplicate commands. These trials changed batch size and duration
together and used different committees. They do not establish production
capacity or recovery time on independent hosts.

### Checkpoint import and voter recovery on 14 December 2026

The [restart comparison](#compare-local-restart-times) used the original
validator (`5d8f7328bb4d`) and the validator with batched checkpoint
import (`4ceadff8e4c6`). Both were optimized builds. Each live run used
a new four-voter committee on a shared Linux host with ten batches of
twenty events per second for 180 seconds, WAN timers, standard peer
dialing and mutual TLS over loopback.

| Run | Verified/s | Batch p95 | Batch p99 | Load drain | Full queue drain | First status | Fourth voter catch-up |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| First | 199.44 | 671 ms | 1,239 ms | 0.60 s | 4.51 s | 1.48 s | 4.84 s |
| Repeat | 192.88 | 830 ms | 3,159 ms | 6.74 s | 5.91 s | 1.57 s | 2.13 s |

All four databases matched 36,514 verified receipts per run, including
36,154 acceptances, 180 version conflicts and 180 duplicate commands.
Both runs met the five-second catch-up limit. Only the first met every
limit. The repeat missed the minimum of 198 verified events/s and the
five-second load drain limit.

In the first run the voter started from height 1,572 and replayed
1,760 decisions in 67 blocks. Database setup took 176 ms. Reading the
checkpoint took 6 ms, verifying its signature took 38 ms, rebuilding
the ledger took 500 ms and SQL replay took 229 ms. Validator startup
took 1,389 ms in total. The first authenticated status arrived at
1,480 ms. Another 3,355 ms elapsed before all voters were ready with
identical event counts and empty queues.

The isolated comparison then used the same 14,223,189-byte checkpoint
and a fixed SQL tip at height 1,651. Both builds replayed 2,274 decisions
in 79 blocks. Median time to first status fell from 1,531 ms to 1,371 ms
across four restarts per build, a 10.4% reduction. The individual times
overlapped. Only the isolated trials held the checkpoint and SQL tail
fixed. Different leader schedules, checkpoint ages and host load also
affect live catch-up.

The repeat isolated comparison used a checkpoint at height 1,576 and
2,574 decisions through height 1,684. The median fell from 2,623 ms to
1,157 ms. Baseline starts ranged from 1,221 to 4,629 ms and the updated
build ranged from 955 to 1,940 ms. These small samples on a busy host
do not establish a repeatable percentage improvement.

In the repeat, all four final batches started within 2 ms of schedule.
All replicas had reached the last receipt height and reported empty SQL
and memory queues by 183.69 s. Clients finished verifying those 80
decisions between 186.32 and 186.64 s. That run lacked client stage
timings, so it cannot identify what delayed those four batches.

### Receipt publication and client timing on 14 December 2026

The [receipt comparison](#compare-verified-receipt-retrieval) used the
previous optimized client (`4ceadff8e4c6`) and the client with grouped
publication (`a687f72082db`). Each run used the same 180-second traffic
schedule as the restart comparison on a shared Linux host. The old and
new clients retrieved the same finalized batch from the updated voters.
The timed live submissions all used the updated client.

| Run | Verified/s | Batch p95 | Batch p99 | Load drain | Full queue drain | Catch-up | Median GET-only time, previous → updated |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| First | 199.96 | 427 ms | 2,460 ms | 144 ms | 4.66 s | 3.30 s | 90.77 → 62.58 ms |
| Repeat | 199.93 | 408 ms | 841 ms | 174 ms | 7.77 s | 2.12 s | 53.28 → 37.39 ms |

Both runs passed the stated limits. Each verified 35,980 of 36,000 timed
events within 180 seconds. Including overload and retries, all four
replicas matched 36,154 acceptances, 180 version conflicts and 180
duplicate commands in each run. The two GET-only medians improved by
31.1% and 29.8%. These comparisons cover retrieval and durable local
storage of already-finalized receipts on loopback. They cannot establish
the same improvement in end-to-end finality on independent hosts.

In each run the saved proof bytes matched across all 24 reads of the
same 20 events. During live traffic the client synced 36,000 receipt
files and issued 1,802 directory syncs per run. Each file retained its
own data sync. The first run returned 218 empty groups and scheduled two
individual lookups. The repeat returned 253 empty groups and scheduled
three individual lookups. Neither run reported a pending certificate.

The slowest batch took 3.77 s from schedule to completion. It spent
2.82 s in admission, which includes connection setup, replication and
saving the signed acknowledgment. Another batch took 1.88 s to publish
its receipts. Across all batches the longest receipt verification took
12.68 ms. On this host, several slow operations coincided around
120 seconds into the run. These timings cannot distinguish storage
contention from time spent waiting on other processes.

On restart the first status response arrived at 1.50 s, the first
connected peer was observed at 2.53 s and the first observation of a
new block already contained every expected decision at 3.05 s.
Readiness was observed at 3.22 s. The harness confirmed empty SQL
queues on all four voters by 3.30 s.

The repeat's slowest batch took 2.05 s, including 1.19 s in preparation
and 304 ms in admission. No receipt verification exceeded 19 ms in
either run. The [admission comparison](#compare-acknowledgment-latency)
separates proof directory creation and acknowledgment sync from TLS
setup and quorum collection.
The repeat observed the first connected peer at 1.70 s and all decisions
at 2.04 s. The returning voter reported ready, but no metrics poll had
yet observed a voting peer when sampling ended. Readiness measures
recent durable progress.

### Admission and finality on 14 December 2026

The [acknowledgment comparison](#compare-acknowledgment-latency) used
optimized validators `a687f72082db` and `ee2bf6536c18` on a shared Linux
host. During the 180-second live run, the four updated validators
verified 35,920 of 36,000 timed events within the window. The rate
including late completions was 199.64 events/s. Batch p95 was 874 ms
and p99 was 1,136 ms from schedule to verified receipts. The load
drained in 467 ms. The full inbox drained 7.14 s after quorum returned.
The fourth voter caught up in 2.50 s. All limits passed and all four
replicas agreed on 36,154 acceptances, 180 version conflicts and
180 duplicate commands.

| Live client or validator interval | Median | p95 |
| --- | ---: | ---: |
| Preparation | 15.17 ms | 52.43 ms |
| Admission through saved acknowledgment | 83.95 ms | 255.20 ms |
| Receipt collection and publication | 320.54 ms | 598.20 ms |
| Connection including TLS | 7.02 ms | 26.61 ms |
| Validator checks | 4.31 ms | 16.39 ms |
| Serialized writer | 13.51 ms | 117.72 ms |
| Quorum collection | 26.31 ms | 98.05 ms |

Each of the 1,800 batches obtained a proof in one admission round. The
last four rows are timings within the winning request. Percentiles
come from separate distributions and cannot be added. The host reported
little idle CPU during the workload. The live median admission time was
higher than the earlier receipt trials, which ran under different load.

After the live run, the median acknowledgment time across 24 finalized
retries per build fell from 41.75 to 11.19 ms. The median HTTP request
fell from 36.43 to 7.92 ms while the median connection time changed from
1.81 to 1.60 ms. Start-by-start admission medians ranged from 25.88
to 50.45 ms on the baseline and 6.46 to 23.48 ms on the updated build.
These samples compare both server changes together, including the new
timing header. They do not isolate the socket option or establish an
improvement in finality under sustained load.

The [release-profile validator](RELEASING.md) with faster endpoint
failover (`a0441e04549c`) repeated the 180-second trial against the
same baseline. All four databases agreed on the same decision counts.
This run verified 35,960 timed events within the window and 199.82
events/s including late completions. Batch p95 was 1.13 s and p99 was
3.41 s. The load drained in 254 ms, the full inbox drained in 4.96 s
and the fourth voter caught up in 2.74 s. All sustained-load limits
passed. The slowest batch took 4.80 s, including 4.78 s collecting
receipts during startup.

Median live admission was 26.31 ms. On already-finalized retries,
the baseline median was 47.78 ms and the updated median was 6.92 ms.
Each build had one retry that needed two rounds and took over 3 s.
Both observations count toward the comparison. Reported medians do
not bound retry latency during a voter restart.

## Compare voter outages under continuous traffic

The [continuous outage drill](COMMONWARE_SSH_BENCHMARK.md#keep-traffic-running-through-a-voter-outage)
uses three equal phases. Clients continue to try all four endpoints
throughout. On 13 December 2026 the local SSH lab scheduled 60 events/s
for 90 seconds per trial, with one voter stopped for the middle 30
seconds. Each voter ran in a separate Linux network namespace with its
own PostgreSQL server. Simulated one-way peer delay was 20 ms with 5 ms
jitter. Clients and voters shared one machine.

Eight trials verified 43,200 receipts. Of those, 14,184 were for
requests started and verified entirely within a confirmed outage, including
3,552 that tried the stopped endpoint first. Every such request carried
the three survivors' admission signatures. Each returning voter reached
the highest receipt block verified before restart while new batches were
still starting and signed fresh admissions. All four databases matched
the final decisions and accepted events in every trial.

| Stopped voter | Profile | Healthy p95 | Outage p95 | Recovery p95 | Longest gap during outage | Catch-up |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 0 | WAN | 307 ms | 2,397 ms | 4,660 ms | 2,513 ms | 5,183 ms |
| 0 | LAN | 1,900 ms | 880 ms | 4,789 ms | 1,198 ms | 9,982 ms |
| 1 | WAN | 312 ms | 2,295 ms | 654 ms | 2,260 ms | 3,816 ms |
| 1 | LAN | 309 ms | 663 ms | 835 ms | 1,102 ms | 4,517 ms |
| 2 | WAN | 319 ms | 2,419 ms | 1,319 ms | 2,487 ms | 5,290 ms |
| 2 | LAN | 399 ms | 698 ms | 2,337 ms | 991 ms | 6,282 ms |
| 3 | WAN | 340 ms | 2,438 ms | 1,521 ms | 2,259 ms | 4,445 ms |
| 3 | LAN | 366 ms | 2,016 ms | 3,739 ms | 1,117 ms | 16,282 ms |

LAN had lower outage p95 and longer catch-up times in every pair.
The surviving voters recorded no timeouts against online leaders during
the sampled outage intervals. WAN ran first, and every trial used a new
committee. The leader schedules and host load varied. Repeat with
independent hosts and alternate which profile runs first before changing
deployment settings. The [offline checker](COMMONWARE_SSH_BENCHMARK.md#check-a-completed-run-against-service-targets)
compares matching runs and checks limits for each phase separately.

### Compare endpoint failover

The client gives the first validator up to 150 ms to answer. The
updated client starts one more probe as soon as the previous admission
attempt fails. A slow validator still gets its head start. The client
checks the winning proof and keeps at most two requests in flight.
To measure the effect, use the same workload and tracing options for
both builds. Preserve the baseline before rebuilding.

```sh
run_endpoint_outages() {
  python3 scripts/commonware_outage.py --binary "$1" --lab regional --load 20 5 12 \
    --outage-voters 0 1 2 3 --simplex-profile wan --peer-profile standard \
    --trace-peers --trace-admission --output-dir "$2"
}
run_endpoint_outages target/ves-validator-before-failover target/outages-before-failover
run_endpoint_outages target/release/ves-validator target/outages-current
python3 scripts/check_commonware_outage.py target/outages-current \
  --compare-build-to target/outages-before-failover --require-all-voters \
  --require-rejoin --require-admission-stages --max-offline-first-gap-ms 75 \
  --html target/outages-comparison.html
```

The example limits the extra median admission time to 75 ms per voter.
Only clients that started and finished during the confirmed outage
count. The [SSH drill](COMMONWARE_SSH_BENCHMARK.md#keep-traffic-running-through-a-voter-outage)
explains the two endpoint groups and the independent-host controls.
An unreachable host can silently drop packets. A stopped process on a
reachable host can refuse the connection immediately. Only the latter
produces a prompt failure signal.

### Endpoint failover results on 14 December 2026

The [endpoint comparison](#compare-endpoint-failover) ran once per
voter per build. Each trial used 60 events/s for 60 seconds on a fresh
four-voter committee, with the named validator stopped for the middle
20 seconds. All voters shared one Linux host. Network namespaces added
20 ms of one-way peer delay with 5 ms of jitter. The baseline
(`ee2bf6536c18`) ran first. On the updated client (`a0441e04549c`),
the additional median delay from trying an offline endpoint first
was below 1 ms in every trial.

| Stopped voter | Baseline extra median | Updated extra median | Updated outage p95 | Updated recovery p95 | Updated catch-up |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 136.47 ms | −0.67 ms | 2.41 s | 5.59 s | 4.85 s |
| 1 | 146.10 ms | −0.21 ms | 5.74 s | 3.65 s | 11.06 s |
| 2 | 139.21 ms | −0.09 ms | 1.99 s | 3.60 s | 2.85 s |
| 3 | 150.63 ms | 0.63 ms | 1.43 s | 3.83 s | 7.37 s |

The extra median is offline-first admission p50 minus online-first p50.
The other latency columns include receipt verification. The two groups
use different submissions, so small negative differences are possible.
Host contention and leader schedules varied. Each build verified 14,400
receipts and all four databases agreed in every trial. The updated client
submitted and verified 4,716 events entirely during outages, including
1,176 that tried the stopped validator first. Every voter rejoined and
signed fresh acknowledgments while traffic continued.

The updated build passed the 75 ms admission check. All four trials
exceeded the [illustrative 2 s recovery p95](COMMONWARE_SSH_BENCHMARK.md#check-a-completed-run-against-service-targets).
Two exceeded the 5 s catch-up target. The longest verification gap was
6.65 s with voter 1 down. In the slowest batch, admission took 61 ms
and the receipt phase took 6.94 s, including 4.26 s of polling backoff.
On restart, voter 1 had a connection at 0.29 s, knew the target height
at 9.50 s and first observed a voting peer at 10.04 s. Measure certificate
availability and peer progress across repeated outages before changing
consensus or polling timers.

## Measure batched PostgreSQL writes

For a single store with 12 accepted events that each carry a command ID,
the writer now issues eight statements for outcomes, counters, events,
reservations, receipts and versions. The previous writer issued 96. This
count excludes transaction control, the block row, inbox cleanup and the
store commitment. Consensus still acknowledges one committed block at a
time.

On 13 December 2026 the [certified restore comparison](COMMONWARE.md#compare-finalized-block-writes)
used one 121-block archive with 1,040 events and PostgreSQL 12.22 on a
shared Linux host. Six pairs alternated which optimized binary ran first.
All 12 restores reproduced the certified tip and matched the live replica
across eight tables. The batched writer took less time in every pair.

| Restore command | Median | Fastest | Slowest |
| --- | ---: | ---: | ---: |
| Previous writer | 2,389 ms | 2,067 ms | 2,731 ms |
| Batched writer | 1,399 ms | 1,262 ms | 1,499 ms |

The 41% reduction in median time applies to rebuilding a database from
that archive. A live restart with an intact database also depends on peer
connections, missing blocks and how fast new blocks finalize.

For a separate live check, the regional SSH lab repeated the 90-second
LAN workload above with voter 3 offline for the middle 30 seconds. The
[readiness observations](COMMONWARE_SSH_BENCHMARK.md#interpret-the-outage-measurements)
include polling delay. The target was the highest receipt height verified
before the restart request.

| Time since restart request | Previous writer | Batched writer |
| --- | ---: | ---: |
| First readiness response, including HTTP 503 | 1,071 ms | 671 ms |
| Target height known | 1,627 ms | 1,224 ms |
| First local advance observed | 1,627 ms | 1,224 ms |
| Target height committed | 4,387 ms | 2,871 ms |
| Ready at or above target | 4,936 ms | 3,439 ms |

In each run all four replicas agreed on 5,400 decisions, including 1,764
submitted and verified entirely during the outage. The returning voter
signed fresh admissions in both runs. Outage p95 was 591 ms before and
622 ms after the change. Recovery p95 was 2,160 ms before and 1,291 ms
after. The runs used different committees on a shared host. Repeat
across voters and independent hosts before estimating live latency gains.

### Repeat the outage for each voter

The [build comparison](COMMONWARE_SSH_BENCHMARK.md#compare-validator-builds)
paired a new set of four 90-second LAN trials with the four earlier LAN
trials from the timing profile comparison. Each new trial used a fresh
committee, 60 scheduled events/s and the regional peer delay. One earlier
attempt failed during distributed key generation before the load started.
It produced a failed deployment record and no latency measurements.

All four replicas agreed on 21,600 receipts across the completed trials.
Clients submitted and verified 7,104 events entirely during the outages.
Each returning voter signed fresh admissions and caught up during the load.

| Stopped voter | Earlier catch-up | Batched catch-up | Batched outage p95 | Batched recovery p95 |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 9,982 ms | 1,743 ms | 584 ms | 265 ms |
| 1 | 4,517 ms | 10,693 ms | 572 ms | 2,073 ms |
| 2 | 6,282 ms | 7,481 ms | 652 ms | 1,564 ms |
| 3 | 16,282 ms | 5,145 ms | 643 ms | 1,375 ms |

Median catch-up across the four targets fell from 8.13 s to 6.31 s.
Voters 1 and 2 took longer. Only voter 0 met the illustrative five-second
catch-up limit. Voter 1 also missed the two-second recovery p95 limit.
Its API responded after 248 ms. The first observation at which it knew
the target height was 7,941 ms after restart. It committed through that
height by 9,049 ms. These samples alone cannot explain the early delay.

A separate diagnostic run stopped voter 1 again and recorded 54 peer
samples after restart. The first observed connection was at 2.98 s, the
first local advance at 3.53 s and readiness at the target height at
6.95 s. The first observation with all three peers connected and votes
from all three came at 10.32 s. The voter reached the verified height
before the controller observed full connectivity. All four replicas
agreed on 5,400 receipts in this run. The extra metrics requests and
new committee make this a separate observation from the build comparison.

The Linux host check grouped all four voters together in every trial.
They shared CPU and storage, and the older build ran first. Run the
[distinct-host preflight](COMMONWARE_SSH_BENCHMARK.md#check-for-shared-linux-hosts)
and verify placement before treating any results as evidence of independent
host failures. Alternate build order across repeated trials. Keep
[peer tracing](COMMONWARE_SSH_BENCHMARK.md#diagnose-a-slow-rejoin) consistent
across builds.

## Compare peer reconnection profiles

Keep `standard` as the default. In the [paired outage drill](COMMONWARE_SSH_BENCHMARK.md#compare-peer-reconnection-profiles),
`responsive` shortened catch-up for two voters and lengthened it for two.
All four targets had higher batch p95 latency while the voter was offline
with `responsive`. The same trials showed lower recovery p95 on three targets.

The eight 90-second trials used the same optimized validator binary, LAN
Simplex timers, regional peer delay and 60 scheduled events/s. Each used
a new committee on one Linux host. The controller stopped voters in the
order 1, 3, 0, 2 and alternated which profile ran first at each target.
All four databases agreed on all 43,200 receipts across the trials,
including 14,196 events submitted and verified entirely on three voters.
Every returning voter caught up and signed fresh admissions under load.

| Stopped voter | Standard catch-up | Responsive catch-up | Standard all voting peers | Responsive all voting peers |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 3.55 s | 6.36 s | 3.00 s | 18.12 s |
| 1 | 3.02 s | 3.61 s | 16.88 s | 6.94 s |
| 2 | 6.46 s | 3.11 s | 11.58 s | 13.13 s |
| 3 | 4.68 s | 3.03 s | 11.35 s | 16.91 s |
| Median | 4.11 s | 3.36 s | 11.46 s | 15.02 s |

Catch-up ends when the returning voter reports ready at or above the
highest receipt height verified before restart. The last two columns
measure the first observation of all three peers connected with recorded
votes. Both times include polling delay from the restart request.

| Measurement across four trials per profile | Standard | Responsive |
| --- | ---: | ---: |
| Median time to first connection | 1.37 s | 1.14 s |
| Median of outage batch p95 values | 711 ms | 955 ms |
| Median of recovery batch p95 values | 1,510 ms | 554 ms |
| Worst gap between verifications during outage | 1.16 s | 2.03 s |
| Observed dial attempts | 74 | 329 |
| Handshakes limited by IP | 0 | 55 |

Dial and handshake counts cover the survivors during the workload and
the returning process from restart through drain. Neither profile reached
the subnet or concurrency limits. Voter 2 on standard and voter 0 on
responsive exceeded the illustrative five-second catch-up limit.
Standard also exceeded the two-second recovery p95 limit on voters 1
and 3 and the four-second recovery p99 limit on voter 3.

One trial per voter and profile on shared hardware cannot establish how
often these delays recur or whether throttling caused them. Repeat the
pairs across independent hosts and leader schedules before changing the
default. Check both client latency during the outage and voter recovery.

### Directed retries and receipt polling on 14 December 2026

The [paired WAN trial](COMMONWARE_SSH_BENCHMARK.md#measure-faster-retries-with-one-dialer-per-pair)
ran eight fresh committees with regional peer delay and 60 events/s.
Each trial ran for 20 seconds before, during and after the outage.
The executable digest began with `5dd3369c342a`. It predates the
dependency and TLS provider updates for 0.11.0. Builds and tests ran on
the same host during the experiment. Repeat on separate hosts with the
final binary before making a deployment decision.

| Stopped voter | Standard catch-up | Directed-responsive catch-up | Standard recovery p95 | Directed-responsive recovery p95 |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 2.44 s | 1.97 s | 4.32 s | 0.24 s |
| 1 | 4.71 s | 3.36 s | 3.67 s | 1.04 s |
| 2 | 8.51 s | 1.69 s | 4.09 s | 3.49 s |
| 3 | 9.09 s | 5.71 s | 7.83 s | 4.38 s |
| Median | 6.61 s | 2.67 s | 4.20 s | 2.26 s |

All four replicas agreed on 28,800 receipts. Each profile verified
4,716 fresh events entirely during outages, including 1,176 that tried
the offline endpoint first. Every returning voter caught up and signed
new admissions under load. Each trial exceeded 55 fresh events/s and
the extra median admission delay stayed below 4 ms.

With `directed-responsive`, all voting peers were observed in four of
four trials, up from two. The median outage p95 rose from 2.03 to
2.87 seconds. Two trials exceeded the three-second gap limit, up from
one. Each profile missed the five-second catch-up target at least once.
Keep `standard` as the default.

On standard voter 2 the first status response took 4.38 seconds,
the first observed connection took 5.42 seconds and the target was
committed at 6.96 seconds. Readiness followed at 8.51 seconds. Review
startup time separately from peer discovery and database catch-up.
Across the 1,200 standard batches, the longest client receipt backoff
fell from 4.27 seconds on `a0441e04549c` to zero with grouped long
polls. The slowest batch still took 8.83 seconds, including 8.52 seconds
in receipt lookups. Client sleep alone cannot measure finality.

## Repeat an unclean database restart

On 14 December 2026 the [database crash drill](COMMONWARE_SSH_BENCHMARK.md#repeat-a-validator-and-postgresql-crash)
ran twice per voter in the single-host regional lab. Each trial used a
fresh committee, standard peer settings, LAN Simplex timers and three
15-second phases at 60 scheduled events/s. The worker killed the
validator, recorded its database state and immediately stopped its
PostgreSQL server. Both processes restarted from their original files.

All eight recovered database snapshots matched before validator replay.
Together they contained 7,128 decisions and 72 pending events. Six of
the eight inboxes contained 12 events each. By the end of each trial
all four replicas agreed with the client receipts. The eight trials
covered 21,600 receipts, including 6,780 events submitted and verified
entirely during confirmed outages. Every voter caught up and signed
fresh admissions under load in both rounds.

| Stopped voter | Round 1 catch-up | Round 2 catch-up | Round 1 recovery p95 | Round 2 recovery p95 |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 4.24 s | 4.14 s | 3.60 s | 2.23 s |
| 1 | 2.02 s | 8.62 s | 0.57 s | 3.81 s |
| 2 | 3.43 s | 9.40 s | 2.17 s | 2.24 s |
| 3 | 3.70 s | 5.99 s | 3.94 s | 0.74 s |

Only one trial met all the [illustrative limits](COMMONWARE_SSH_BENCHMARK.md#check-a-completed-run-against-service-targets).
Median catch-up was 4.19 s, but three trials exceeded five seconds.
Recovery p95 exceeded two seconds in six trials. Median time to a
successful SQL query was 790 ms. On the slowest restart the database
answered in 705 ms and the snapshot check took another 289 ms. The
first connection appeared at 7.14 s, the target was committed by
8.83 s and the voter reported ready at 9.40 s. Polls include sampling
delay. Shared CPU and storage make the source of the variation uncertain.

The same snapshot and final agreement checks ran in both rounds. The
drill gained two additional checks between rounds, matching the pre-crash
ledger to the verified receipt history and following pending IDs through
to new decisions. Repeat the full drill on independent hosts with the
same checker throughout. An immediate database shutdown leaves the
host, its filesystem and the voting journal intact.

A separate [nonempty inbox drill](COMMONWARE_SSH_BENCHMARK.md#require-a-nonempty-inbox)
used loopback SSH, WAN timers and eight scheduled events/s. The recovered
database had 120 decisions and four pending events. Each pending ID
appeared in a new decision after restart. All replicas agreed on 360
receipts. This drill deliberately pauses block writes, so its latency
measurements are separate from the two regional rounds.

## Compare directed dialing during database recovery

The [directed dialing drill](COMMONWARE_SSH_BENCHMARK.md#test-one-dialer-per-connection)
ran on 14 December 2026 in the single-host regional lab. Each profile
ran twice per stopped voter. The order of the two profiles reversed
for each voter in round two. All 16 fresh committees used one optimized
binary, LAN Simplex timers, peer tracing and a separate PostgreSQL server
per voter. Traffic continued at 60 scheduled events/s for 15 seconds
each before, during and after the outage.

All 16 database snapshots matched before validator replay. All 120
pending events in those snapshots received decisions after recovery.
Across the 43,200 verified receipts the four replicas agreed on 42,480
accepted events, 368 version conflicts and 352 duplicate commands.
Clients submitted and verified 13,632 of those events entirely during
confirmed outages. Every returning voter caught up and signed fresh
admissions under load.

| Measurement across eight trials per profile | Standard | Directed |
| --- | ---: | ---: |
| Median time to first successful SQL query | 873 ms | 615 ms |
| Median time to first API response | 1.98 s | 1.47 s |
| Median time to first observed connection | 2.41 s | 1.68 s |
| Median time to first connected peer with a recorded vote | 3.42 s | 1.82 s |
| Median interval from first API response to ready | 2.81 s | 1.68 s |
| Median catch-up | 5.31 s | 2.88 s |
| Slowest catch-up | 9.86 s | 6.35 s |
| Median of healthy batch p95 values | 345 ms | 327 ms |
| Median of outage batch p95 values | 1,015 ms | 1,027 ms |
| Median of recovery batch p95 values | 2,805 ms | 1,366 ms |
| Worst batch p99 across all phases | 6.20 s | 4.84 s |
| Worst gap between verifications during outage | 3.53 s | 1.79 s |
| Observed dial attempts | 104 | 49 |
| Trials observing all three connected peers with recorded votes | 6 of 8 | 8 of 8 |
| Trials exceeding five seconds to catch up | 4 of 8 | 2 of 8 |
| Trials exceeding two seconds for recovery p95 | 7 of 8 | 3 of 8 |
| Trials meeting all [illustrative limits](COMMONWARE_SSH_BENCHMARK.md#check-a-completed-run-against-service-targets) | 0 of 8 | 5 of 8 |

Catch-up ends when the voter reports ready through the highest receipt
height verified before restart. Times from restart include polling delay.
The first API response can report that the voter is still catching up.
Peer observations start when the API responds. In round two, standard
voter 3 had a peer at 0.96 s, none on the next poll and a connected peer
with a recorded vote at 3.78 s. Two standard trials ended without an
observation of all three voting peers, so there is no paired median for
that milestone. Neither profile hit a handshake limit.

Directed dialing shortened catch-up in six pairs but reduced outage p95
in only three. In both directed trials that took over five seconds,
the first API response alone took over 3.5 seconds. PostgreSQL startup
and pre-outage latency also varied. Shared CPU and storage, fresh key
orders and two rounds per voter limit what we can attribute to dialing.
Keep `standard` as the default. Repeat the comparison on independent
hosts and verify that every assigned dial direction is reachable before
considering `directed` for a fixed committee.

In a separate [partition test](COMMONWARE.md#test-network-partitions),
the directed voters retried every disconnected link in its assigned
direction. Neither pair finalized in a 2–2 split. In a 3–1 split the
three connected voters finalized while the fourth retained its event.
After healing and a validator restart, all four replicas agreed on five
outcomes and every block through height 25. A separate short overload
test recovered all 512 queued events after a restart and verified 554
receipts across all four databases.

## Recover from permanent voter loss

On 14 December 2026 the [governed replacement drill](COMMONWARE.md#replace-a-voter-after-losing-its-state)
ran once per initial key rank with the final harness. Each run used
an independent committee, four voting seats, a standby, LAN timers and
32 blocks per epoch. Two trials ran concurrently on the same Linux host.
These tests simulated loss by stopping the voter and isolating its database,
identity, external keys and full state directory before nomination.

All times start at the request to stop the lost process. The survivor
column ends at the next verified receipt. Admission ends when the
controller verifies the approved epoch boundary. The new signer column
measures the first observation of the signing role. The last receipt
requires the replacement to restart and help finalize with one other
signer deliberately offline.

| Lost rank | Survivor receipt | Admission | New signer | Last receipt | First signing epoch | Restored through height |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 0.91 s | 12.87 s | 52.80 s | 56.00 s | 4 | 138 |
| 1 | 0.42 s | 12.07 s | 54.59 s | 58.63 s | 4 | 140 |
| 2 | 0.43 s | 9.30 s | 51.46 s | 53.24 s | 4 | 136 |
| 3 | 0.27 s | 12.68 s | 65.69 s | 67.68 s | 5 | 169 |

All four replacements started from a certified archive at height 34.
All five live replicas and a separate database restored from the final
archive matched the verified order, three accepted effects and every
block digest through the exported height. A retry of the first event
after replacement produced no additional effect. The original signer
remained unavailable. The cryptographic checks continued to use the
original group public key.

Three earlier attempts exposed test setup problems. The late joiner
encountered a busy port, the controller lost its committee file with
node 0 and one replacement tried to replicate before it had reconnected.
The launcher now selects ports below the usual ephemeral range, retains
an independent copy of the agreed committee, checks connectivity and
retries the same signed submission on transient unavailability. The
table excludes those partial trials. These local timings cannot establish
how quickly an operator can fence a lost machine or provision a new one.

## Check the 0.11.0 dependency audit

The 14 December 2026 audit still blocks release. Against RustSec database
revision `65a1036c9`, `cargo audit` reported 20 findings on the parent
commit `aad317a`, 19 on the initial validator build and three after the
compatible dependency updates. These counts exclude separate warnings.
The remaining entries also appear in the parent lockfile.

| Locked package | Audit ID | Direct dependency paths to review |
| --- | --- | --- |
| `crypto-bigint 0.5.5` | RUSTSEC-2026-0387 | Alloy, HPKE and JWT signing dependencies through `elliptic-curve 0.13` |
| `curve25519-dalek 4.1.3` | RUSTSEC-2026-0620 | `ed25519-dalek 2` and `x25519-dalek 2`, including JWT and HPKE |
| `libsqlite3-sys 0.30.1` | RUSTSEC-2026-0459 | `sqlx-sqlite 0.8.6` and SQLx macros |

Recheck the current lockfile and inspect both versions of any crate
with multiple major versions before changing signing or storage code.

```sh
cargo audit
for crate in crypto-bigint@0.5.5 curve25519-dalek@4.1.3 libsqlite3-sys@0.30.1
do
  cargo +1.99.0 tree --locked --features commonware -i "$crate"
done
```

When updating these paths, run the existing signing and encryption
vectors, SQLite outbox tests, PostgreSQL parity checks and minimum Rust
version build. Repeat the release smoke test against the rebuilt binary.

## Collect release evidence

The following are proposed checks for a production decision. Set latency,
throughput, backlog and recovery limits for the target workload before
running the trials. Keep the binary digest, topology, workload, failed
trials and raw reports together.

| Priority | Exercise | Evidence to require |
| --- | --- | --- |
| 1. Correctness | Replay requests, race updates to one entity and submit conflicting commands across tenants and stores. Run the execution comparison and [Byzantine simulations](COMMONWARE.md#simulate-byzantine-votes). | No divergent finalized decisions, duplicate effects or gaps in accepted sequences. Every accepted receipt verifies and altered proofs fail. |
| 2. Availability | [Compare timing profiles](COMMONWARE_SSH_BENCHMARK.md#compare-all-three-timing-profiles) across four independent hosts. [Keep traffic running through each outage](COMMONWARE_SSH_BENCHMARK.md#keep-traffic-running-through-a-voter-outage) at peak load. Test a two-voter partition separately. | [Check the agreed limits](COMMONWARE_SSH_BENCHMARK.md#check-a-completed-run-against-service-targets) for p95, p99, gaps in verification, throughput and restart time for every outage target. Two isolated voters cannot finalize new work. |
| 3. Recovery | Rehearse [database restore](COMMONWARE.md#recover-a-lost-postgresql-database) from a certified archive. With a lost voting journal, exercise [validator replacement](COMMONWARE.md#replace-a-voter-after-losing-its-state) on a governed network. | Every previously finalized event and receipt remains verifiable. All replicas agree on order after recovery. No competing copy of a signer is active. |
| 4. Capacity | Run a sustained mixed workload at expected peak and above it. Include a hot store, slow storage, offline clients and a growing history. Record memory, disk, pending work and catch-up time. | Overload returns a retriable response, queues drain after load subsides and measured growth fits the retention and recovery budget. |
| 5. Operations | Have a second operator rotate credentials, restore from backup, respond to a quorum alert and roll back a release. Review signing, custody, network isolation and admission controls independently. | Record timings, alerts, rollback results and the resolution of critical review findings. |

The SSH benchmark keeps the original data directory on restart, including
when testing PostgreSQL crash recovery. Run the [index recovery drill](COMMONWARE.md#execution-index-memory)
to check a replacement database with the original voting journal. The
drill reports logical block bytes under `historyMaintenance`, checks a
failed [pruning transaction](COMMONWARE.md#prune-archived-block-bodies),
exports a complete snapshot from a pruned voter and compares block hashes
after rehydration. Measure physical disk and WAL use separately. Local
emulation delays peer traffic only. It cannot
establish regional client latency, independent failure domains, long-run
resource use or recovery after permanent storage loss. Review the current
[execution and trust boundaries](COMMONWARE.md#execution-and-trust-boundaries)
before using development results for a release decision.

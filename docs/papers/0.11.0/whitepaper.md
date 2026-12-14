# StateSet Sequencer

**Technical whitepaper · 0.11.0 candidate · 14 December 2026**

Verifiable event ordering for autonomous commerce

Two agents can each hold a valid key, read the same order and independently produce a valid update. Which update took effect? StateSet gives the participants a common order for evaluating their requests and evidence of the resulting decisions.

This paper follows six signed events from submission to verification. It compares the PostgreSQL service with the permissioned Commonware Simplex validator, explains what a client can infer from each proof, and examines a recovery experiment in which a voter caught up several seconds before the network resumed producing blocks.

Implementation snapshot `3fbee4b` · Companion [protocol yellow paper](yellowpaper.md)

## 01 The race for an order

An agent requests a change to a delivery address. A warehouse agent, working from the same order version, asks to release the shipment. If each acts as though its local view were authoritative, a package can be sent before the address change is resolved. Sorting by client timestamps leaves both clock error and deliberate backdating in the decision.

A useful interface lets each agent say **apply this update only against the version I read**. The sequencer evaluates that condition against the ordered history. Suppose both requests cite version 7. The first accepted update advances the version to 8. The second receives a conflict identifying version 8. The second agent must read the revised order and decide whether its original intent still makes sense.

### Three identifiers answer different questions

| Identifier | Question | Scope |
| --- | --- | --- |
| Event ID | Have I seen this signed attempt? | An event UUID |
| Command ID | Has this intended action succeeded already? | A tenant and store |
| Base version | Is the entity still at the revision I read? | A stream, entity type and entity ID |

The optional command ID lets a caller preserve its intent across revised attempts. A confirmed conflict leaves that command available. A timeout leaves its status unknown. Retrying the identical signed request first avoids inventing a second attempt before the client knows what happened.

### Order has a scope

A stream is the pair of tenant and store identifiers. Accepted events receive consecutive sequence numbers within that stream. Two stores may each have an event numbered 42. In validator mode, the block height and position within that block also identify the order of decisions across streams. Neither order determines when the underlying real-world action occurred.

> A receipt can show that a warehouse update was accepted. A carrier scan, payment confirmation or inventory count requires its own evidence.

## 02 Two ways to establish order

StateSet implements Verifiable Event Sync (VES) in two deployment models. The choice determines who can establish an order and what evidence a consumer can retain.

<!-- figure:paths -->

### The default service

The standard server accepts authenticated requests and uses PostgreSQL transactions. Multiple API processes can share the same database. They serialize assignments to one stream by locking its counter row. A version check uses a locked entity row, and a unique command reservation prevents two transactions from consuming one intent. A rollback discards the attempted changes together.

An operator can sign receipts and publish Merkle commitments for later inspection. The production server requires a receipt signing key. A client that trusts this key can attribute an assignment to the operator. Detecting two inconsistent histories also requires comparing evidence across observers or against a trusted external commitment.

### The permissioned validator network

The optional `ves-validator` executable runs Commonware Simplex. Each validator operates its own database, voting journal and signing share. Validators re-execute a proposed block from its parent. A client can verify a final decision using public committee information and the original event, even when the validator that served the proof is untrusted.

| Design choice | PostgreSQL service | Simplex validator |
| --- | --- | --- |
| Ordering authority | Database transaction | Certified block history |
| Stream position | Assigned at ingestion | Derived by ordered execution |
| Authorization | Service policies and registry | Grants pinned in genesis |
| Independent evidence | Signed assignment, batch proof | Certified decision and inclusion path |

These modes have separate write authorities. The standard server must never assign sequences in a validator projection. The validator is a development deployment in this candidate.

## 03 What happens to a submission

An agent signs a VES v2 event after choosing the payload, command ID and base version. Version 2 binds both optional controls to the signature. A validator checks the signature, payload commitments and the agent's grant for the tenant and store. The client keeps the original signed event, a fresh challenge and the committee file obtained through a trusted channel.

### First, establish durable admission

The receiving voter coordinates replication. For a four-voter committee, a proof carries signatures from three distinct voting identities over the same request digest. The digest binds the network, epoch, challenge and ordered event hashes. Under the one-fault assumption, at least two signers are honest. They have durably admitted the events or recognized them as already finalized.

Admission gives the client evidence that it can resume its request. Events can still wait in an inbox, be combined with other submissions or land in different blocks. The acknowledgment assigns no sequence number.

### Next, decide the outcome

A leader selects events from its local queue. Each validator evaluates the candidate against the same parent. Invalid input can invalidate the proposal. A valid but stale command instead produces a decision that the client can prove. A threshold certificate authenticates a finalized block, directly or through a certified descendant. Each node applies the resulting updates to its database in order.

### Finally, verify before acting

| Client observation | Appropriate next step |
| --- | --- |
| Submission timed out | Recover receipts by event ID or resume the saved request. |
| Quorum acknowledgment | Keep the proof and wait for each final decision. |
| Accepted at sequence *k* | Record the proof and apply the effect once, using an idempotent consumer. |
| Version conflict | Read current state and sign a fresh event if a retry is warranted. |
| Duplicate command | Reconcile with the earlier accepted command before acting. |

The client can report a completely verified submission even when some events were rejected. Consumers must inspect each decision.

## 04 Six events, four stream positions

We submitted six signed updates to `order-123` on a fresh four-voter network. They came from one authorized test agent and shared one empty stream. All six appeared in block 1. The table follows the certified block positions. Letters abbreviate command UUIDs.

| Index | Command | Base | Certified decision | Version after |
| ---: | --- | ---: | --- | ---: |
| 0 | A | 0 | Accepted, sequence 1 | 1 |
| 1 | B | 0 | Conflict, actual 1 | 1 |
| 2 | C | 1 | Accepted, sequence 2 | 2 |
| 3 | A | 2 | Duplicate command | 2 |
| 4 | D | 2 | Accepted, sequence 3 | 3 |
| 5 | E | 3 | Accepted, sequence 4 | 4 |

The submission at index 3 has a fresh event ID and the correct base version. It reuses command A, so it cannot apply the same intent twice. The event at index 4 can still use version 2. Had every decision consumed a sequence number, a consumer reading the accepted stream would find unexplained gaps.

### Two records of the same block

The **decision tree** has six real leaves, padded to eight. An agent can prove a conflict without obtaining a position in the accepted stream. The **stream tree** has four leaves and commits to accepted events in sequence order. A verifier must choose the tree that answers its question.

### A batch boundary matters

The standalone API filters repeated command IDs within one batch before it tests base versions. A validator block evaluates commands in order and reserves an ID only on acceptance. If a stale attempt and a corrected attempt share a command, the latter can succeed within that block. Send a corrected attempt in a separate request after resolving the earlier decision.

The [worked example](example/request.json) includes a public committee, the signed request, an acknowledgment and six receipt proofs. The yellow paper reproduces the committed hashes.

## 05 Who must be trusted?

Consider a merchant, a fulfillment partner, a marketplace and an independent operator running one voter each. This is an illustrative governance arrangement. Each controls a different machine, identity, database and voting share. Each knows how the original committee was authorized. A single administrator holding every credential would undermine this separation.

### The fault budget

The [Simplex protocol](https://eprint.iacr.org/2023/463.pdf) provides the consensus model. The StateSet integration uses [Commonware Simplex](https://docs.rs/commonware-consensus/latest/commonware_consensus/simplex/index.html) and a threshold BLS group key. With four voters and at most one Byzantine voter, a three-vote quorum includes at least two honest voters. Two such quorums overlap in at least two identities, including an honest identity. The protocol's voting rules and durable vote records determine what that identity may sign across views.

| Connected voters | Expected behavior under the fault assumptions |
| --- | --- |
| Four | A quorum can form despite one faulty participant. |
| Three | Progress is possible when all three participate and communication stabilizes. |
| Two plus two | Neither side can gather three votes for new finality. |

A timeout can cause a change of leader. It never permits a smaller quorum. A network can preserve agreement while failing to make useful progress. No fixed completion time follows from the fault bound.

### Identity, membership and recovery

Genesis fixes the initial roster and agent grants. A distributed ceremony establishes the group key. In rotating networks, certified transitions can move voting seats and refresh shares while preserving that key. Verifiers need the actual certified roster to check admission signatures for a later epoch. An unsuccessful reshare can leave the previous voters in place.

The database records what the node applied. The voting journal records what it signed. A certified archive can help restore the former. Losing the latter requires a separate signer recovery decision. If the journal is permanently lost, retire the identity and use the governed replacement process where available.

## 06 What the evidence can establish

An auditor starts with an authenticated trust root and the exact signed event. A convenient rule is to write down the claim before selecting the artifact.

| Claim | Evidence and remaining dependency |
| --- | --- |
| An agent authorized the signed fields | Verify the payload commitment and agent signature against the applicable grant. Key custody and grant issuance still matter. |
| An operator assigned position *k* | Check the standalone receipt signature with the correct operator key and version. Detecting other histories requires another observation. |
| The committee decided an outcome | Recompute the event digest and decision leaf, check its Merkle path and verify the linked headers and finality certificate. |
| A stream advanced through a range | Recompute accepted leaves, sequence bounds and the chained stream root. Authenticate the update in the finalized history. |
| A commitment reached a registry | Check the intended chain, contract, stored value and confirmation policy. A local transaction record alone is insufficient. |

### Confidential events

An encrypted envelope exposes routing and event metadata. Validators can check that ciphertext, recipients and signed fields agree without reading the business payload. A recipient with decryption material can check the opening against the signed plaintext commitment. A verifier who cannot decrypt the payload cannot infer that its contents satisfy a business policy.

### Optional downstream proofs

The optional STARK worker handles supported accepted plaintext events with an amount. A verifier checks the chosen policy, amount opening and proof against the accepted event. A failing policy leaves the original sequencing decision intact. Protect exported openings because they can reveal information about predictable amounts.

A separate relay checks the committee proof before sending a batch to SetRegistry. The contract relies on the authorized submitter. Independent chain checks remain necessary. No event receipt by itself proves that a payment settled, that all submitted events were included, or that the sender described reality accurately.

## 07 When a ready voter is still waiting

A rejoining voter can reach the last verified height while the whole committee has stopped advancing. In a local experiment on the candidate, voter 3 reported ready after **3.09 seconds** with standard peer settings. The 95th percentile of recovery batch latency was **15.63 seconds**. These clocks measure different things.

<!-- figure:latency -->

| Measurement | Standard | Directed-responsive |
| --- | ---: | ---: |
| Verified receipts across all replicas per run | 3,600 | 3,600 |
| Fresh events verified during the outage | 1,176 | 1,176 |
| Restart to readiness at the target height | 3.09 s | 2.01 s |
| Outage batch p95 | 3.93 s | 3.55 s |
| Recovery batch p95 | 15.63 s | 0.33 s |
| Longest outage verification gap | 4.64 s | 4.41 s |

On standard settings the replicas remained at height 225 while the pending count reached 192. The slowest batch spent 16.31 seconds looking up receipts. The eventual agreement of all four replicas would have hidden that stall if the experiment had measured only final database contents.

The two runs used the same executable and WAN timers, fresh committees, one Linux host and emulated regional peer delay. Directed-responsive assigns one dialer per pair and retries sooner. Each run scheduled five batches of twelve events per second for three 20-second phases. Latency runs from scheduled submission to verified completion. The outage count includes only work started and verified during the outage.

Both runs missed illustrative targets of two seconds for outage p95 and three seconds between verifications. One trial per setting cannot isolate the effect of dialing policy, leadership or host load. Keep standard settings as the baseline and repeat across independent hosts.

## 08 Deployment decisions and evidence

Use the standard service when one administrative domain can operate the ordering database and clients can trust its receipt key. Evaluate the validator deployment when participants need to verify a shared decision without relying on one database operator. That benefit requires independent administration, a credible genesis ceremony and a plan for losing a signer.

### Before production use

1. **Define a client completion rule.** Distinguish acceptance, conflict, duplicate intent and unknown status. Persist proofs beside the business record. Make downstream effects idempotent.
2. **Measure availability at the client.** Monitor verified latency, gaps in finality, queue growth and height advancement. Test each voter outage, both sides of a partition and repeated recovery under expected peak traffic.
3. **Rehearse restoration.** Restore a replacement database from certified history. Separately demonstrate safe voter replacement after permanent journal loss. Test independent administrators and failure domains.
4. **Resolve release blockers.** The 14 December 2026 dependency audit still flagged `crypto-bigint`, `curve25519-dalek` and `libsqlite3-sys`. Review the dependency paths, rerun the audit and qualify the resulting binaries.

### How to reproduce the evidence

The [yellow paper](yellowpaper.md) specifies the byte conventions and transition rules. Its [offline example](example/check_example.py) replays the six decisions. The accompanying [measurement notes](measurements/README.md) identify the executable and include the original trial reports. The trial uses synthetic orders and simulated links. It establishes behavior in this experiment and supplies no production throughput guarantee.

The implementation basis is the StateSet Sequencer repository at commit `3fbee4b8892f4cf76100c7eb7819fd1ac10d9bab`. Consult [the validator guide](../../COMMONWARE.md) for operating procedures, [the readiness checklist](../../SEQUENCER_READINESS.md) for limitations and [the benchmark guide](../../COMMONWARE_SSH_BENCHMARK.md) for experimental controls.

> For an integration, the decisive question is which evidence the next actor needs before releasing goods, changing a balance or issuing another command.

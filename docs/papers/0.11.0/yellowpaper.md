# StateSet Sequencer

**Protocol yellow paper · 0.11.0 candidate · 14 December 2026**

Execution, commitments and receipt verification

This document specifies the Verifiable Event Sync (VES) sequencing rules implemented at `3fbee4b`. It defines a deterministic validator transition, describes the separate PostgreSQL ingestion path and gives acceptance predicates for replication proofs, certified event receipts and stream updates. A complete synthetic block and its proofs accompany the specification.

The scope ends at the Commonware consensus and cryptographic interfaces. Implementations must use compatible codecs and signature verification. The safety arguments state their assumptions and cover the application transition. They do not constitute a proof of the consensus engine or the Rust implementation.

Implementation profile · Commonware 2026.11.0 · Companion [technical whitepaper](whitepaper.md)

## 01 Domains and notation

A **stream** is `s = (tenant_id, store_id)`. An **entity** is `x = (s, entity_type, entity_id)`. A **command** is `(s, command_id)` when the optional command is present. An event ID is a UUID. In the validator ledger, its replay scope spans all streams on the network.

A validator block has height *h* and an ordered vector of events. Positions *i* start at zero. The ordered pair *(h, i)* identifies a decision. Accepted events also have a sequence *k* in their stream, starting at one. A consensus view may be skipped. No conversion from view number to block height is assumed.

### Byte notation

| Symbol | Definition |
| --- | --- |
| `H(X)` | SHA-256 of the bytes X, yielding 32 raw bytes |
| `D("tag", X, Y)` | `H(ASCII(tag) ‖ X ‖ Y)`, with no implicit separator or tag length |
| `‖`, `Z` | Byte concatenation and 32 zero bytes |
| `U8, U32, U64` | Unsigned fixed-width big-endian integers |
| `I64` | Signed big-endian two's-complement integer |
| `id(a)` | UUID as 16 bytes in network order, without textual punctuation |
| `B(b)`, `S(t)` | `U32(len(b)) ‖ b` and `B(UTF8(t))`. Lengths count bytes. |
| `opt(f, a)` | Absent yields `00`. Present yields `01 ‖ f(a)`. Tags are single bytes. |
| `J(x)` | UTF-8 JSON using [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html) canonicalization |
| `R(x)` | Compact `serde_json::to_vec` on the pinned Rust type and build |

Hex in the paper is a display convention. Hashes consume the decoded bytes. The implementation uses JCS for JSON payload hashing and typed serialization for genesis and block events. Reordering object keys while rebuilding a typed document can change its bytes. Preserve field order, omitted optional values and map ordering.

A failed precondition rejects the operation being checked. A **decision** is a successful transition result, including a business rejection. This distinction applies throughout.

## 02 Signed event identity

Let `t, s, e, a` denote the raw UUID bytes of tenant, store, event and source agent respectively. In the following formulas `s` denotes the store UUID alone. Let `K` be the agent key number, `v` the VES envelope version and `P, C` the two payload commitments.

```text
ids  = t ‖ s ‖ e ‖ a
desc = S(entity_type) ‖ S(entity_id)
       ‖ S(event_type) ‖ S(created_at)
F(v) = D("VES_EVENTSIG_V1", U32(v), ids, U32(K), desc,
         U32(payload_kind), P, C)

E1 = F(1)
E2 = D("VES_EVENTSIG_V2", F(2), opt(id, command_id),
       opt(U64, base_version))
```

The inner v2 digest includes the numeric version **2** under the original domain. A present base version of zero has nine bytes. An absent base version has one. The agent signs the 32 digest bytes. A verifier preserves the exact RFC 3339 timestamp string. Converting it to a different offset or fractional precision changes the preimage.

### Validator validity predicate

1. Require VES v2, no assigned sequence or sequencing timestamp, no signature bundle and an absent signature scheme or scheme 0 or 1. Require an Ed25519 signature that passes strict verification under the granted public key.
2. Check nonempty entity type, entity ID and event type with upper bounds of 128, 512 and 256 UTF-8 bytes. Parse the creation time and check the payload rules in §03.
3. Require `K ≤ 2³¹ − 1` and any present base version at most `2⁶³ − 1`. The serialized event plus array brackets must fit 524,288 bytes. The validator also rejects a serialized NUL escape.
4. Select the unique grant by tenant, store, agent and key ID. Enforce the enabled policy, event and entity restrictions, base-version requirement and payload size limit.

The event digest contains no network ID. Use distinct keys or nonoverlapping grants for different networks. A signed event can otherwise satisfy more than one network's policy. A signature establishes authority over the signed fields under the selected key.

## 03 Payload commitments

A valid envelope has one payload representation. Its kind determines which fields a validator can recompute. The legacy encryption format below is the one used by the validator envelope checks. A production implementation must also enforce the scheme and encoding checks in `validate_payload_encrypted`.

### Plaintext, kind 0

Require a JSON payload, no encrypted structure and `C = Z`. Compute `P = D("VES_PAYLOAD_PLAIN_V1", J(payload))`. Reject a mismatched commitment. The integer-only example in §13 uses an ASCII subset for which the accompanying Python serialization matches JCS.

### Encrypted, kind 1

Require the encrypted structure and omit the plaintext payload. For the salted VES construction, the authorized recipient checks the 16-byte salt and plaintext after decryption. Use the exact identifiers, key ID and description from §02.

```text
P    = D("VES_PAYLOAD_PLAIN_V1", salt, J(payload))
AAD  = D("VES_PAYLOAD_AAD_V1", ids, U32(K), desc, P)
r[j] = U32(recipient_kid[j]) ‖ B(enc[j]) ‖ B(ct[j])
RH   = D("VES_RECIPIENTS_V1", r[0], ..., r[m−1])
C    = D("VES_PAYLOAD_CIPHER_V1", U32(1), nonce, AAD,
         B(ciphertext), tag, RH)
```

The nonce has 12 bytes and the authentication tag has 16. Use decoded binary values for the encapsulation, wrapped key material, ciphertext, nonce and tag. Strict validation requires a nonempty recipient array in increasing key-ID order with no duplicates. Hash that array in the supplied order. `ct[j]` is the recipient's wrapped material. `ciphertext` is the encrypted event payload.

Validators check the encrypted structure and recompute `C` using the supplied `P`. They cannot recompute the originating plaintext without an opening. The enclosing v2 signature also binds command and version controls. These controls are absent from the AAD formula.

The implementation references are `src/crypto/encrypt.rs`, `src/domain/ves_event.rs` and the envelope checks in `src/infra/postgres/ves_sequencer.rs`. See [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html) for HPKE and [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html) for Ed25519.

## 04 Genesis and durable admission

Let `G` be the authenticated, post-bootstrap committee document, with its public polynomial. Define network ID `N = D("STATESET_VES_GENESIS_V1", R(G))`. The Simplex namespace is the ASCII bytes of `STATESET_VES_SIMPLEX_V1` followed by `N`. Pin the trust root independently of the server supplying a proof.

The roster has `n = 3f + 1` voters with `4 ≤ n ≤ 64`. The quorum is `q = 2f + 1`. Validate unique voter identities and addresses, the public material, the nonempty chain ID, grants and any rotation schedule. A fixed network uses epoch zero. A rotating network resolves its actual voting set as specified in §10.

### Request digest

An admission request carries the lowercase hexadecimal network ID, expected epoch `j`, a nonzero UUID challenge `c` and an ordered array `A`. Require 1 to 256 valid events from the same tenant, store and source agent with distinct event IDs. Require `len(R(A)) ≤ 524288`. The replication service also bounds the encoded request at 524,544 bytes.

```text
Q = H(N ‖ U64(j) ‖ id(c) ‖ U32(len(A))
      ‖ E2(A[0]) ‖ ... ‖ E2(A[len(A)−1]))
```

The voter checks its role for the next block, stages the request and rechecks the voting epoch after the durable write. Matching finalized or pending IDs are idempotent. An ID with a different signing digest conflicts. Count only new events against the 512-event inbox. A voter must not partially stage an over-capacity batch.

### Admission proof predicate

Recompute `Q` from caller-owned inputs. Require an equal request hash and exactly `q` distinct authorized signers. Verify each Ed25519 acknowledgment using Commonware's namespace `STATESET_VES_DURABLE_ADMISSION_V1` and message `Q`. For this 33-byte namespace the framed message is byte `0x21`, the namespace bytes and then `Q`.

At most *f* faulty signers imply at least *f + 1* honest acknowledgments. The proof binds the order in the request. Execution can span blocks and follow a different order.

## 05 Deterministic block execution

The logical ledger consists of committee history and four maps. Physical indexes and caches must preserve all lookup results. The proposer can combine submissions across streams. Replicas derive validity from the exact parent, proposed time, body and authenticated configuration.

| State | Meaning | Initially |
| --- | --- | --- |
| `head[s] = (k, r)` | Last accepted sequence and stream root | `(0, Z)` |
| `version[x]` | Accepted updates to entity x | 0 |
| `seen[event_id]` | Signing digest of a decided event | Absent |
| `used[s, command]` | Command already accepted in s | False |

### Transition on a private copy of the parent

```text
for event in body order
    require valid(event) and event.id absent from seen
    seen[event.id] ← E2(event)
    s, x ← stream(event), entity(event)
    v ← version[x]
    if command present and used[s, command]
        emit DuplicateCommand
    else if base present and base ≠ v
        emit VersionConflict(actual = v)
    else
        require head[s].k < 2⁶³ − 1
        head[s].k ← head[s].k + 1
        version[x] ← v + 1
        if command present, set used[s, command] ← true
        append accepted leaf to leaves[s]
        emit Accepted(sequence = head[s].k)
```

Each emitted outcome includes tenant, store, event ID and signing digest. Finalize all touched stream roots as in §07. Recompute the header and require equality with the proposed header. On failure discard the entire candidate transition, including any earlier inserts into `seen`.

**Precedence is observable.** A reused accepted command with a stale base yields a duplicate decision. A version conflict consumes its event ID but leaves an unused command free. An event ID seen in a previous block or earlier in this candidate invalidates the proposal. Inbox replay of an identical signed attempt is handled separately in §04.

## 06 The PostgreSQL ingestion boundary

The default API has its own transaction semantics. This section describes the VES ingestion path in `src/infra/postgres/ves_sequencer.rs`. It does not authorize a second writer to a consensus database.

### Transaction algorithm

1. Scope the submission to the stream and check event identities. For an existing stored event, compare the signed contents. Return the existing receipt on an exact replay when available. Reject conflicting contents or a missing receipt.
2. Validate new candidates against the configured envelope rules, registry keys and applicable agent policies. A deployment requiring signed execution controls restricts submissions to v2. A v1 event signature does not authenticate an optional command ID or base version.
3. Filter repeated command IDs within the request. Acquire unique command reservations in sorted UUID order using the stream-scoped uniqueness constraint. Classify existing reservations and any now-visible exact replay.
4. Lock the stream counter for pending assignments. For a supplied base version, read the entity version under the transaction's locking discipline. On mismatch, release a newly acquired reservation for that attempt and record rejection.
5. Advance only for accepted events. Persist assignments, entity-version effects, command consumption and receipts within the transaction. On database failure roll back the transaction. A successful response can contain several distinct per-event results.

The common serialization point for competing stream writers is the counter row. PostgreSQL holds the relevant [row locks](https://www.postgresql.org/docs/current/explicit-locking.html) through the transaction. This argument assumes every writer uses the same database and follows the protocol.

### Counterexample to batch equivalence

Start at version 1 with command C unused. Submit two valid fresh events with C in order, the first against version 0 and the second against version 1. Within a single API batch, early filtering removes the second candidate. The first conflicts. Neither is accepted. Within a single validator block, the first conflicts and the second succeeds.

The repository's parity tests compare 125 ordered three-event traces, using separate SQL submissions against a validator block. A distinct test exercises the counterexample above. Equivalence across arbitrary batch boundaries would be a stronger and false claim.

## 07 Commitments at two scopes

Here `t`, `s` and `e` are raw tenant, store and event UUID bytes. Let `E` denote the event signing digest and `σ` the 64-byte Ed25519 agent signature. The following tree rules use fixed-width digests.

```text
Pad       = H(ASCII("VES_PAD_LEAF_V1"))
Node(l,r) = D("VES_NODE_V1", l, r)
L(k)      = D("VES_LEAF_V1", t, s, U64(k), E, σ)
R(v)      = D("VES_RECEIPT_V1", t, s, e, U64(v), E)
O(d,v)    = D("STATESET_VES_OUTCOME_V1", U8(d), R(v))
```

For a nonempty vector of length *m*, append `Pad` leaves on the right to the smallest power of two at least *m*. Pair adjacent nodes left to right until one digest remains. A singleton is its own root. The root of the empty vector is `Z`.

| Decision | Tag d | Value v | Accepted leaf |
| --- | ---: | --- | --- |
| Accepted | 0 | Assigned sequence | `L(v)` |
| Duplicate command | 1 | Zero | None |
| Version conflict | 2 | Actual entity version | None |

The block's `receipts_root` is the tree over all `O(d,v)` in body order. A standalone signed receipt uses the receipt digest for an assignment under its configured receipt scheme. An outcome proof uses the tagged leaf plus certified inclusion.

### Per-stream progression

For each stream with *m* acceptances, let `M` be its tree of accepted leaves in order, `b` its new head and `a = b − m + 1`. Apply exactly one update for this block.

```text
I  = D("VES_STREAM_V1", t, s)
r′ = D("VES_STATE_ROOT_V1", I, r, M, U64(a), U64(b), U32(m))
```

The prior root `r` comes from the parent stream head. A stream with zero acceptances keeps both its head and root. A conflict therefore contributes to the block's decision commitment without modifying the stream chain.

## 08 Block and history encoding

Let `A` be a typed vector of at most 256 events, possibly empty. Require the event bytes `b` to satisfy `R(parse(b)) = b` and `len(b) ≤ 524288`. A fixed-committee block has body `b` and body commitment `Bₕ = H(b)`. A rotating block adds a bounded metadata prefix as described in §10.

Let `Oₕ` be the decision root and `r′₁ ... r′ᵤ` the new roots for streams with acceptances. Sort by the pair of tenant and store UUIDs in ascending byte order. Commit the ordered roots without an extra count field.

```text
Tₕ = D("STATESET_VES_HISTORY_V1", Tₕ₋₁, Bₕ, Oₕ, r′₁, ..., r′ᵤ)
ID(header) = D("STATESET_VES_BLOCK_V1", encode(header))
```

### Fixed 180-byte header

| Offset | Length | Field | Encoding |
| ---: | ---: | --- | --- |
| 0 | 32 | network | N |
| 32 | 8 | height | U64 |
| 40 | 32 | parent | ID of parent header |
| 72 | 8 | time_ms | I64, Unix milliseconds |
| 80 | 32 | body_hash | Bₕ |
| 112 | 4 | count | U32, number of decisions |
| 116 | 32 | receipts_root | Oₕ |
| 148 | 32 | state_root | Tₕ |

Concatenate fields without padding. The transported block appends a Commonware-encoded byte vector after the header. The header hash excludes that length framing.

Fixed genesis uses height and time zero, parent and receipts root `Z`, count zero, body bytes `[]` and initial history root `N`. A rotating genesis wraps the empty event array with its initial epoch metadata. Every child increments height exactly once and has a strictly increasing, representable time. An empty child has no stream updates but still advances history.

## 09 Consensus and ordered delivery

The validator integrates [Commonware Simplex](https://docs.rs/commonware-consensus/latest/commonware_consensus/simplex/index.html), using the locked 2026.11.0 crates, a threshold BLS12-381 MinSig certificate scheme and Ed25519 peer identities. Fixed networks use randomized leadership. Rotating networks use round-robin leadership. The following describes the integration boundary. Use the locked engine's view rules and codec when implementing a peer.

### From proposal to certificate

1. A proposer resolves the parent ledger, including any speculative ancestors. It selects pending events while respecting the block bounds and excluding IDs already present on that branch. The queue gives no global first-arrival guarantee.
2. A verifier obtains the exact parent, checks consensus context and replays the proposed transition. It delays verification of a proposed time more than two seconds ahead of its local clock. Time disagreement may therefore affect progress.
3. Simplex distinguishes notarization, certification and finalization. A quorum of notarize votes enables the certification step. Honest participants apply the engine's view and signing rules before sending finalize votes. Nullification can advance past a failed view. A timeout by itself authorizes no final decision.
4. A valid finalization authenticates a proposal digest and finalizes its ancestors. A client may need a short header chain to connect the decision block to a later certified tip.

### Ordered application

Marshal delivers finalized blocks in order. For an already applied height, require the stored block to equal the redelivery. Otherwise replay against the applied tip and commit the block, decisions, accepted events, deduplication records, counters, versions, stream updates and inbox removals together. A failed write cannot publish half of the transition. Acknowledge delivery only after durable commit.

A notarized branch may be available to a proposer before local application. It must remain isolated from the committed index. A local application backlog can delay receipt service even when the consensus network advances. Observe committed height, known height and pending work separately.

## 10 Epochs and membership

In fixed mode `epoch(h) = 0`. For a rotating committee with `L` blocks per epoch, require `4n ≤ L ≤ 1,000,000`. Set `epoch(h) = floor(h / L)`. For a requested epoch `j > 0`, the boundary that authorizes it is at height `jL − 1`, certified under the preceding epoch's rules.

### Body format

```text
metadata = U8(change_present) ‖ codec(proposal_context)
           ‖ codec(optional_reshare_payload)
           ‖ [codec(byte_vector(R(change)))]
body     = metadata ‖ b
Bₕ       = D("STATESET_VES_EPOCH_BODY_V1", H(metadata), H(b))
```

Use the pinned Commonware codecs. Brackets above indicate bytes present only for flag 1. Metadata is limited to 131,072 bytes and the encoded JSON change to 16,384 bytes. Validate the proposal's epoch and parent digest. Boundary metadata must announce the next epoch at the last position of the current one. Other nonempty resharing payloads are confined to the allowed second-half window.

### Resolve the voting set

For epoch zero, require the initial roster and no epoch proof in the admission proof. For a positive epoch, verify the boundary header chain and finalization (§11), require its exact expected height and recompute its body commitment from the supplied metadata and event hash. Validate the encoded epoch record against the original group key, threshold and roster size. Use the participants of the actual resharing output to verify admission signatures. An unsuccessful handoff can retain the previous committee.

Scheduled rotation uses a standby. Governed changes additionally require protected storage, candidate consent and quorum approval for the applicable network and epoch. Ordering a nomination and obtaining a voting share are distinct stages. A later standalone governed proof authenticates the certified epoch artifact. Reconstructing every eligibility decision requires replay of the intervening changes.

For a same-epoch retry keep the original request. To advance to epoch `j`, verify a certified tip, compute the voting epoch for its next height and enforce the caller's ceiling. Keep the signed events. Derive the new challenge from the first 16 bytes of `D("STATESET_VES_ADMISSION_RETRY_V1", Q_original, U64(j))` with the UUID variant set to RFC 4122 and version to 8. Recompute the request digest. The ceiling applies to admission. Finalization may occur later.

## 11 Receipt and batch verification

A receipt contains an outcome, a Merkle inclusion proof, a nonempty list of headers and a hex-encoded Commonware finalization. Inputs supplied independently by the caller are the trusted committee and the original signed event. Reject any failed check.

### Shared finality predicate

```text
require first.network = N and first.height > 0
for each adjacent pair (p, c) in headers
    require c.network = N
    require c.height = checked_add(p.height, 1)
    require c.parent = ID(p)
tip ← last header
F ← decode Finalization<Scheme, Digest>(unhex(certificate))
require F.proposal.round.epoch = epoch(tip.height)
require F.proposal.payload = ID(tip)
require F.verify(namespace, original_group_public_key)
```

The last line abbreviates the pinned scheme's certificate verifier. Passing the digest alone to a generic signature verifier would omit the signed proposal context.

### Event predicate

Revalidate the signed event (§02–03). Match tenant, store, event ID and signing digest to the outcome. Recompute `O(d,v)` from the supplied decision. For count *m* in the **first** header, require `0 ≤ i < m ≤ 256` and exactly `ceil(log₂ m)` siblings. Require the advertised leaf hash and directions to agree with the recomputed leaf and index.

Starting at that leaf, combine siblings from bottom to top. At level *j*, bit *j* of *i* equals zero when the running value is the left child. The corresponding stored direction is true. Compare the final digest with the first header's receipts root. Only then return the decision.

### Stream-update predicate

Verify the same finality predicate and link the previous header to the first. Require a positive inclusive range of exactly the reported leaf count, bounded by block count. Recompute the stream root, check the batch UUID bytes equal its first 16 bytes and require it in the supplied root list. Bound the list by block count. Recompute §08's history digest using the previous header and ordered list. Event membership in that stream still requires an accepted-leaf path.

## 12 Safety claims and limits

Assume authentic genesis and committee material, collision-resistant hashing, valid signature implementations, at most *f* faulty voters per active committee, correct share custody and the Commonware safety and reconfiguration assumptions. The following are local arguments about the integration. The underlying consensus argument is separate. See [Chan and Pass, Simplex Consensus](https://eprint.iacr.org/2023/463.pdf).

### Transition invariants

**Determinism.** Fix a valid parent and a candidate. Each check uses the fixed grants and materialized parent state. By induction on the event index, the current maps determine the same branch, outcome and subsequent maps. The event and outcome order is explicit. Sorting stream updates removes local map iteration order from the history hash. Local time affects when a voter verifies the candidate.

**Contiguity.** If a stream starts at *k* and exactly *m* events for it are accepted, the resulting sequence interval is *k + 1* through *k + m*. Each acceptance increments exactly once. All other branches leave the counter unchanged. An invalid candidate never applies its private increments.

**Uniqueness.** A decided event ID enters the replay map before any later event executes. A successful command sets the stream-scoped reservation before later checks. A second use cannot enter the acceptance branch on that history. This guarantees neither an exactly-once external side effect nor a particular processing deadline.

**Quorum intersection.** In one committee, two quorums overlap in at least `2q − n = f + 1` voters. At least one is honest. Exclusion of conflicting finalizations across views also depends on the engine's voting rules, durable records and verification of ancestry. The overlap calculation alone cannot prove reconfiguration safety.

### Availability and cost

Progress requires eventual communication, a participating quorum, working storage and leaders able to propose valid blocks. Local scheduling does not establish censorship resistance. With *m* decisions the receipt path has *ceil(log₂ m)* siblings, at most eight. A proof spanning *d* headers additionally carries *180d* raw header bytes and a certificate, before JSON expansion. A stream-update proof can carry one new root per accepting stream.

## 13 Worked block and verification vectors

The supplied [example](example/request.json) uses one empty stream, one entity and six signed attempts. All appear in the same order as submitted in this particular block. Command A is repeated at index 3. The other commands are distinct. The outcomes, written as *(tag, value)*, are `(0,1), (2,1), (0,2), (1,0), (0,3), (0,4)`.

<!-- figure:trees -->

The decision tree pads six leaves to eight. For index 3, the three path directions are false, false, true, from the leaf upward. The accepted tree uses event indices 0, 2, 4 and 5 with sequences 1 through 4. Its depth is two. The stream starts with prior root `Z`. Its first history parent is the network ID.

### SHA-256 results in hexadecimal

```text
First event signing digest
dd8f772f14d2a2cc7dbec830ee77e5de4ba9adfa530e9bbf20f9f6c06eafd742
Decision root
4887c8837d22dd1f10abd7373619f4de758e8421696658e695a258f4cf116426
Accepted stream Merkle root
c9023b7a3332ccaf15065fc918cc1f42105d6c9ae6196da509864a27fbbb52d7
New stream root
8b56a83b7c58d264c74b08bd6cea95062af7f1755b2b7032bc42f99d13b01019
History root
373a09302700c3313e77b306d0be78e70a95dc4585b2824e1735151f39b01569
Block ID at height 1
98c810ad82bfd22b1aab1150fc0b49bf3c203808d3361bd0d8593303ed837783
```

The remaining [vectors](example/vectors.json) include the network ID, admission digest, body hash and both first leaves. The block time is `1797280038287` milliseconds. Treat the bundled committee as the trust root for this synthetic exercise only.

## 14 Recovery and conformance

### Local recovery contract

A signed restart checkpoint caches a consistent ledger view. Verify the local signature, network and stored header before replaying later blocks. A missing or unusable cache normally requires replay. A signed checkpoint that conflicts with a stored block stops startup. Rebuild a lost database from verified history with the original vote journal. A replacement database cannot reconstruct the signer's record of earlier votes. Permanently losing that record calls for retiring the signer and using an authorized replacement where supported.

Monitor committed height, time since its last advance, pending count, known height, peer participation and client completion. A voter can report no lag relative to a stalled network. The [measurement records](measurements/README.md) give a concrete example.

### Verify the bundled proof

From the repository root, use the pinned Rust toolchain and the prerequisites in the [validator guide](../../COMMONWARE.md). Building requires dependencies. Verification itself needs no database, network or private keys.

```sh
cargo +1.99.0 build --release --locked --no-default-features \
  --features commonware --bin ves-validator
P=docs/papers/0.11.0/example
python3 "$P/check_example.py" --validator target/release/ves-validator
```

The Python replay recomputes the hashes and decisions for this one fixture. The validator verifies the admission and finality signatures. Expect `replicationVerified = true` and six decisions. For negative tests, use a fresh copy for each change. Alter one base version, one direction bit, the request challenge or one certificate byte. Each altered submission must fail verification.

### Implementation index

At commit `3fbee4b8892f4cf76100c7eb7819fd1ac10d9bab`, use `src/crypto/hash.rs` for byte encodings and `src/infra/ves_commitment.rs` for tree construction. Under `src/consensus/`, refer to `inbox.rs` and `replication.rs` for admission, `execution.rs` and `application.rs` for transition and delivery, `epoch.rs` and `submission/epochs.rs` for membership and retries, and `block.rs` and `anchoring.rs` for proof predicates. The regression suites include `tests/parity.rs` and `tests/simulation.rs` under the same directory.

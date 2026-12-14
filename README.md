# StateSet Sequencer

[![CI](https://github.com/stateset/stateset-sequencer/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/stateset/stateset-sequencer/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/rust-1.90%2B-orange.svg)
![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)

StateSet Sequencer puts signed commerce events in order and gives callers
receipts they can verify. Each tenant and store has its own sequence. Agents
can retry a request, check which update succeeded and rebuild state from the
event history using Verifiable Event Sync (VES).

Suppose an address change and a shipment request both require order version 7.
The first accepted update advances the order to version 8. The other caller
gets a version conflict and can read the new state before trying again.

[Run the server](#run-the-postgresql-server) · [Try four validators](#run-four-commonware-validators) · [Verify a receipt](#check-the-six-event-example) · [Use an SDK](#ai-agent-sdks-and-mcp) · [API reference](docs/openapi.yaml)

## Choose a sequencing mode

| Consideration | PostgreSQL server (default) | Commonware Simplex (opt-in development network) |
| --- | --- | --- |
| When to use it | One operator runs the service, possibly with several API replicas | Several operators need to agree on the same history |
| Binary | `stateset-sequencer` | `ves-validator` |
| Interface | REST and gRPC, including VES ingestion | Signed VES v2 events through the [validator client](docs/COMMONWARE.md#submit-and-resume-with-the-client) or HTTP |
| Who establishes order | A transaction in one shared PostgreSQL database | A permissioned committee finalizes linked blocks. Each voter has its own journal and database |
| Evidence | A stream sequence, an operator signature when configured and a Merkle proof once batched | A decision and inclusion proof under the committee's threshold BLS key |
| Toolchain | Rust 1.90 minimum | CI uses Rust 1.99.0 for Commonware |

The default server works without a blockchain. The validator network uses
a permissioned chain of blocks. In a four-voter committee, three votes can
finalize a block under the [Simplex assumptions](docs/COMMONWARE.md). A 2–2
split stops finalization until a quorum can communicate again. Keep the two
modes' databases separate. Only the validator may write its projection.

**A quorum acknowledgment means the committee replicated a request.**
Wait for a verified final receipt and inspect its decision before acting.
An event can be finalized with a rejection. Compliance proofs, payments
and optional Ethereum L2 anchoring each have separate confirmation steps.

### Read the 0.11.0 papers

- The [technical whitepaper](docs/papers/0.11.0/whitepaper.md) ([PDF](docs/papers/0.11.0/whitepaper.pdf)) covers trust, client behavior and recovery measurements.
- The [protocol yellow paper](docs/papers/0.11.0/yellowpaper.md) ([PDF](docs/papers/0.11.0/yellowpaper.pdf)) specifies encodings, decision rules and proof verification.
- The [measurement archive](docs/papers/0.11.0/measurements/README.md) records two single-host trials. Each produced 3,600 receipts with agreement across all four replicas. Both exceeded the example outage latency target. See the [readiness checklist](docs/SEQUENCER_READINESS.md) for deployment checks and the dependency audit.

## Quick start

Run the commands from the repository root. The local examples use disposable
credentials and data.

### Check the six-event example

With Python 3.8 or newer, replay a saved block without starting a database
or downloading dependencies.

```sh
python3 docs/papers/0.11.0/example/check_example.py
```

The script recomputes the decisions and hashes against the published
[vectors](docs/papers/0.11.0/example/vectors.json). Expect four acceptances,
one version conflict and one duplicate command. To check the signatures
and finality certificate too, use the validator command below.

### Run the PostgreSQL server

For a local installation with Docker Compose, keep the checkout directory
named `stateset-sequencer` so the Docker build context resolves correctly.
Compose binds both services to loopback and uses public development keys.
Use a fresh local database for this example.

```sh
docker compose up -d --build --wait
curl -fsS http://localhost:8080/health
curl -fsS http://localhost:8080/ready
curl -fsS -H 'Authorization: ApiKey ss_dev_admin_key' \
  'http://localhost:8080/api/v1/ves/head?tenant_id=00000000-0000-0000-0000-000000000001&store_id=00000000-0000-0000-0000-000000000002'
```

On an empty stream the last command returns `{"head_sequence":0}`.

To run the server from source instead, install Rust, OpenSSL and `protoc`.
Start only PostgreSQL with Compose or use a local database you control.
Migrations run at startup. Generate these keys once per disposable database.
Keep the same encryption and signing keys when restarting.

```sh
docker compose up -d --wait postgres
export DATABASE_URL="postgres://sequencer:sequencer@127.0.0.1:5433/stateset_sequencer"
export HOST=127.0.0.1 ALLOW_INSECURE_LOCAL_DB=true
export BOOTSTRAP_ADMIN_API_KEY="ss_$(openssl rand -hex 32)"
export PAYLOAD_ENCRYPTION_KEY="0x$(openssl rand -hex 32)"
export VES_SEQUENCER_SIGNING_KEY="0x$(openssl rand -hex 32)"
cargo run --locked --bin stateset-sequencer
```

Use a second terminal to check `/health` and `/ready`. For authenticated
calls use the generated key in place of the Compose key. The server saves
its hash in PostgreSQL, so removing the bootstrap variable alone leaves
the key active. The [configuration guide](docs/CONFIGURATION.md) covers
secret files, production receipt signing,
database TLS and authentication. See the [admin CLI](#admin-cli) for migrations
and state-root backfills.

### Run four Commonware validators

Install Rust 1.99.0, `protoc`, Python 3 and the PostgreSQL server and client
tools. Run as a non-root user with `pg_config` on your path. The launcher
creates a temporary cluster with a separate database for each voter.

```sh
cargo +1.99.0 build --locked --features commonware --bin ves-validator
python3 docs/papers/0.11.0/example/check_example.py --validator target/debug/ves-validator
python3 scripts/test_commonware.py --serve
```

The second command verifies the saved example using its test committee.
The last starts a fresh network and prints commands to submit a signed
event and verify its receipt in another terminal. Press Ctrl+C to discard
the network. Use the public committee file from your own genesis when
verifying live events.

### Validator guides

| Task | Where to start |
| --- | --- |
| Submit events | [Submit and resume](docs/COMMONWARE.md#submit-and-resume-with-the-client), [pipeline independent requests](docs/COMMONWARE.md#pipeline-independent-submissions), [retry across epochs](docs/COMMONWARE.md#retry-across-committee-changes) |
| Secure a deployment | [Private hosts and mutual TLS](docs/COMMONWARE_PRIVATE_NETWORK.md), [API roles](docs/COMMONWARE.md#restrict-the-local-api), [epoch secrets](docs/COMMONWARE.md#protect-and-retire-epoch-secrets) |
| Change membership | [Committee rotation](docs/COMMONWARE.md#live-committee-rotation), [validator replacement](docs/COMMONWARE.md#replace-a-validator-after-genesis), [permanent loss drill](docs/COMMONWARE.md#replace-a-voter-after-losing-its-state) |
| Recover state | [Share backups](docs/COMMONWARE.md#back-up-and-recover-a-validator-share), [restart and database recovery](docs/COMMONWARE.md#restart-and-database-recovery), [certified archive](docs/COMMONWARE.md#start-an-observer-from-a-certified-archive), [pruning](docs/COMMONWARE.md#prune-archived-block-bodies) |
| Measure fault tolerance | [Monitoring](docs/COMMONWARE.md#monitor-finality), [Byzantine simulations](docs/COMMONWARE.md#simulate-byzantine-votes), [partitions](docs/COMMONWARE.md#test-network-partitions), [timing profiles](docs/COMMONWARE.md#choose-simplex-timeouts) |
| Test under load | [Sustained load](docs/SEQUENCER_READINESS.md#exercise-sustained-load-and-overload), [network emulation](docs/COMMONWARE_PRIVATE_NETWORK.md#emulate-peer-delay-and-packet-loss), [four-host benchmark](docs/COMMONWARE_SSH_BENCHMARK.md), [outage tests](docs/COMMONWARE_SSH_BENCHMARK.md#keep-traffic-running-through-a-voter-outage) |

## Server architecture

The default server authenticates each agent and checks its permissions,
signature and payload. A PostgreSQL transaction serializes writes to the
stream and records accepted events. A retried event ID identifies the same
attempt. An optional command ID prevents a successful intent from being
applied twice. Consumers can resume reads from durable cursors.

Multiple API replicas can share one database. PostgreSQL advisory locks
select a single worker for tasks such as batching and settlement. Optional
workers can anchor commitments on an L2 or settle x402 payment batches.
Local agents can buffer outgoing events in a SQLite outbox.

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              API Layer (Axum)                               │
│  POST /api/v1/ves/events/ingest  │  GET /api/v1/ves/commitments            │
│  POST /api/v1/ves/validity-proofs │  POST /api/v1/ves/compliance-proofs    │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
┌─────────────────────────────────────────────────────────────────────────────┐
│                             Service Layer                                   │
│  Sequencer │ EventStore │ CommitmentEngine │ Projector │ AgentKeyRegistry  │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
┌─────────────────────────────────────────────────────────────────────────────┐
│                      PostgreSQL (Source of Truth)                           │
│  events │ ves_events │ sequence_counters │ batch_commitments │ api_keys    │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
                    ┌───────────────┴───────────────┐
                    ▼                               ▼
           ┌───────────────┐               ┌───────────────┐
           │ STARK Prover  │               │ Ethereum L2   │
           │ (ZK Proofs)   │               │ (Anchoring)   │
           └───────────────┘               └───────────────┘
```

## Cargo features

The default `full` feature enables `pqc` and `stark`. Building the validator
requires an explicit feature selection. See the [release guide](docs/RELEASING.md)
for the standalone validator build, which omits both default features.

| Feature | Enables |
| --- | --- |
| `pqc` | ML-DSA-65 signatures and ML-KEM-768 key encapsulation |
| `stark` | STARK validity and compliance proof verification |
| `commonware` | Simplex consensus and the `ves-validator` binary for signed VES v2 events |
| `commonware-simulation` | Commonware and the mock actors for Byzantine vote tests |
| `integration` | Test modules that need a database or another service |

The server always includes gRPC, OpenTelemetry, L2 anchoring, JSON Schema
validation and the SQLite outbox. To build the server with PQC and omit
the STARK proof endpoints, run

```sh
cargo build --locked --no-default-features --features pqc --bin stateset-sequencer
```

### Upgrading the STARK dependency

The `ves-stark-*` crates are **pinned git dependencies** on the separate
[`stateset-starks`](https://github.com/stateset/stateset-starks) repository
(note the trailing `s`). CI records the same commit in the `STARK_REF`
variable in `.github/workflows/ci.yml`, and `tests/source_invariants_test.rs`
asserts the two pins match.

Tracking its default branch instead would mean every upstream commit silently
invalidated `Cargo.lock` and turned every `--locked` CI job red, with no change
in this repository. Update all three references in a single commit.

```bash
# 1. Move the `rev` pins in Cargo.toml to the commit you want
# 2. Re-resolve the ves-stark-* crates onto the new pin
cargo update -p ves-stark-prover -p ves-stark-verifier \
             -p ves-stark-primitives -p ves-stark-batch

# 3. Move STARK_REF in .github/workflows/ci.yml to the same commit

# 4. Verify, then commit Cargo.toml, Cargo.lock and the new STARK_REF together
cargo test --locked --all-targets
```

Cargo fetches the pinned public dependency directly. The core lint, test
and coverage jobs compile with `pqc`, and the STARK job tests the full server.

## AI Agent SDKs and MCP

The Node.js and Python SDKs sign VES events, retry submissions idempotently,
read entity history, follow sequence cursors and retrieve inclusion proofs.
See [AI agent integration](docs/AGENT_INTEGRATION.md)
and the [Node SDK guide](cli/README.md) or [Python SDK guide](sdk/python/README.md).
Maintainers should complete the one-time trusted-publisher setup in the
[release guide](docs/RELEASING.md) before the first registry release.

Private signing keys remain inside the tool host and are never exposed to model
context. Local validation hooks run before signing, while authoritative
per-agent allowlists, optimistic-concurrency requirements, and payload limits
are enforced again by the sequencer.

## API endpoints

The routes below belong to the default server. For the validator API,
see [Submit and verify](docs/COMMONWARE.md#submit-and-verify).

### VES Event Ingestion

```bash
POST /api/v1/ves/events/ingest
Authorization: ApiKey <key>
Content-Type: application/json

{
  "agentId": "uuid",
  "events": [
    {
      "ves_version": 1,
      "event_id": "uuid",
      "tenant_id": "uuid",
      "store_id": "uuid",
      "source_agent_id": "uuid",
      "agent_key_id": 1,
      "entity_type": "order",
      "entity_id": "order-123",
      "event_type": "order.created",
      "created_at": "2026-09-04T12:00:00.000Z",
      "payload_kind": 0,
      "payload": { "customer_id": "cust-456", "total": 99.99 },
      "payload_plain_hash": "0x<32-byte-hash>",
      "payload_cipher_hash": "0x<32-zero-bytes>",
      "agent_signature": "0x<64-byte-ed25519-signature>",
      "command_id": "uuid",
      "base_version": 0
    }
  ]
}
```
`events` must contain at least one event. With receipt signing enabled,
a successful response includes the sequencer signature.

```json
{
  "eventsAccepted": 1,
  "eventsRejected": 0,
  "headSequence": 42,
  "receipts": [
    {
      "eventId": "uuid",
      "sequenceNumber": 42,
      "receiptHash": "0x<32-byte-hash>",
      "sequencerSignature": "0x<64-byte-ed25519-signature>"
    }
  ]
}
```

### VES Reads

```bash
# Canonical stream head and bounded range
GET /api/v1/ves/head?tenant_id=<uuid>&store_id=<uuid>
GET /api/v1/ves/events?tenant_id=<uuid>&store_id=<uuid>&from=1&limit=100

# Paged history for one entity
GET /api/v1/ves/entities/{entity_type}/{entity_id}?tenant_id=<uuid>&store_id=<uuid>&from=0&limit=100

# Read and monotonically acknowledge this agent's durable consumer cursor
GET /api/v1/ves/cursors/{agent_id}?tenant_id=<uuid>&store_id=<uuid>
PUT /api/v1/ves/cursors/{agent_id}
{
  "tenantId": "uuid",
  "storeId": "uuid",
  "sequenceNumber": 42
}
```

### VES Commitments

```bash
# List commitments
GET /api/v1/ves/commitments?tenant_id=<uuid>&store_id=<uuid>

# Create commitment for sequence range
POST /api/v1/ves/commitments
{
  "tenant_id": "uuid",
  "store_id": "uuid",
  "sequence_start": 1,
  "sequence_end": 100
}

# Anchor a commitment on-chain
POST /api/v1/ves/anchor
```

### VES Proofs

```bash
# Submit validity proof (batch ZK proof)
POST /api/v1/ves/validity-proofs
{
  "batch_id": "uuid",
  "proof_type": "stark",
  "proof_data": "base64-encoded-proof",
  "public_inputs": { ... }
}

# Submit compliance proof (per-event encrypted proof)
POST /api/v1/ves/compliance-proofs
{
  "event_id": "uuid",
  "proof_type": "stark",
  "encrypted_payload": "base64-encoded",
  "public_inputs": { ... }
}

# Get and verify a sequence inclusion proof
GET /api/v1/ves/proofs/{sequence_number}?tenant_id=<uuid>&store_id=<uuid>
POST /api/v1/ves/proofs/verify
```

### Agent Key Management

```bash
# Register agent public key
POST /api/v1/agents/keys
{
  "tenantId": "uuid",
  "agentId": "uuid",
  "keyId": 1,
  "publicKey": "0x<32-byte-ed25519-public-key>",
  "validFrom": "2026-01-01T00:00:00Z",
  "validTo": "2027-01-01T00:00:00Z"
}

# Read agent registration and manage its API credentials
GET /api/v1/agents/{agent_id}
GET /api/v1/agents/{agent_id}/api-keys
DELETE /api/v1/agents/{agent_id}/api-keys/{key_prefix}

# Admin: enforce the actions this agent may append
PUT /api/v1/agents/{agent_id}/policy
{
  "tenantId": "uuid",
  "allowedEventTypes": ["order.*", "inventory.reserved"],
  "allowedEntityTypes": ["order", "inventory_item"],
  "requireBaseVersion": true,
  "maxPayloadBytes": 65536,
  "enabled": true
}
GET /api/v1/agents/{agent_id}/policy?tenant_id=<uuid>
```

### Read APIs

```bash
# Get events (legacy format)
GET /api/v1/events?tenant_id=<uuid>&store_id=<uuid>&from=0&limit=100

# Get head sequence
GET /api/v1/head?tenant_id=<uuid>&store_id=<uuid>

# Get entity history
GET /api/v1/entities/{entity_type}/{entity_id}?tenant_id=<uuid>&store_id=<uuid>

# Get the latest durable materialized VES state (use source=legacy for the legacy ledger)
GET /api/v1/projections/{entity_type}/{entity_id}?tenant_id=<uuid>&store_id=<uuid>&source=ves
```

### x402 Payments

```bash
# Submit a payment intent (sequenced atomically with its nonce reservation)
POST /api/v1/x402/payments
curl -X POST http://localhost:8080/api/v1/x402/payments \
  -H "x-api-key: $API_KEY" -H "Content-Type: application/json" \
  -d @intent.json

# List / fetch intents
GET  /api/v1/x402/payments
GET  /api/v1/x402/payments/:intent_id
GET  /api/v1/x402/payments/:intent_id/receipt   # Merkle inclusion receipt

# Batches
POST /api/v1/x402/batches                       # create a batch
GET  /api/v1/x402/batches/:batch_id
POST /api/v1/x402/batches/settle                # settle a committed batch
```

A batch is committed atomically: its intents are claimed (`sequenced` →
`batched`), read back in sequence order, hashed into a Merkle root, and the
batch marked committed in one transaction — so a crash cannot strand intents
under an uncommitted batch.

### Metered Routes (HTTP 402)

Routes can be gated behind payment. The bundled example returns
`402 Payment Required` with the payment requirements until a valid intent is
presented:

```bash
GET /api/v1/x402/premium/insights
```

Configure via the `X402_PREMIUM_ROUTE_*` variables below.

### Health & Metrics

```bash
GET /health     # Basic health check
GET /ready      # Readiness check (database connectivity)
GET /metrics    # Prometheus metrics
```

## Supported Event Types

| Domain | Event Types |
|--------|-------------|
| **Orders** | `order.created`, `order.confirmed`, `order.shipped`, `order.delivered`, `order.cancelled` |
| **Inventory** | `inventory.initialized`, `inventory.adjusted`, `inventory.reserved`, `inventory.released` |
| **Products** | `product.created`, `product.updated`, `product.deactivated` |
| **Customers** | `customer.created`, `customer.updated`, `customer.address_added` |
| **Returns** | `return.requested`, `return.approved`, `return.received`, `return.refunded` |

## Configuration

The server reads these settings at startup.

| Variable | Default | Description |
|----------|---------|-------------|
| `DATABASE_URL` | (required) | PostgreSQL connection string |
| `PORT` | `8080` | HTTP listen port |
| `BOOTSTRAP_ADMIN_API_KEY` | (unset) | Initial admin API key with the `ss_` prefix |
| `AUTH_MODE` | `required` | `required` or `disabled` (needs `ALLOW_AUTH_DISABLED=true`) |
| `PAYLOAD_ENCRYPTION_MODE` | `required` | `disabled`, `optional`, or `required` |
| `PAYLOAD_ENCRYPTION_KEY` | (unset) | 32-byte key for single-key encryption at rest |
| `VES_SEQUENCER_SIGNING_KEY` | (unset) | Ed25519 receipt signing key, required in production |
| `RUST_LOG` | `info` | Log level filter |

Everything else — database pool tuning, caching, authentication, client-IP /
proxy trust, rate limiting, payload encryption, anchoring, x402 payments,
autonomous settlement, durable projections, HA / leader election, STARK
verification and automated proof generation, and observability — is documented per-variable in
**[docs/CONFIGURATION.md](docs/CONFIGURATION.md)**.

## Project Structure

```
stateset-sequencer/
├── src/
│   ├── main.rs                 # Binary entry point
│   ├── lib.rs                  # Library exports
│   ├── server/                 # HTTP server bootstrap and configuration
│   ├── bin/validator.rs        # Opt-in ves-validator executable
│   ├── consensus/              # Simplex, execution, receipts and recovery
│   ├── anchor.rs               # On-chain anchoring service
│   ├── settlement.rs           # On-chain x402 batch settlement
│   ├── migrations.rs           # Migration runner
│   ├── api/                    # REST API layer
│   │   ├── mod.rs              # Router configuration
│   │   ├── types.rs            # Request/response types
│   │   ├── auth_helpers.rs     # Auth extraction helpers
│   │   └── handlers/           # Endpoint handlers
│   │       ├── ingest.rs       # Event ingestion
│   │       ├── events.rs       # Event queries
│   │       ├── commitments.rs  # Batch commitments
│   │       ├── agent_keys.rs   # Agent key management
│   │       ├── agent_policies.rs # Server-enforced agent capabilities
│   │       ├── schemas.rs      # Schema registry
│   │       ├── x402.rs         # x402 payment intents & batches
│   │       └── ves/            # VES v1.0 endpoints
│   │   └── middleware/
│   │       └── payment_required.rs  # HTTP 402 gating for metered routes
│   ├── auth/                   # Authentication
│   │   ├── api_key.rs          # API key validation & storage
│   │   ├── jwt.rs              # JWT validation
│   │   ├── middleware.rs       # Auth middleware & rate limiting
│   │   └── agent_keys.rs       # Agent key types
│   ├── crypto/                 # Cryptographic utilities
│   │   ├── hash.rs             # Domain-separated SHA-256
│   │   ├── signing.rs          # Ed25519 signatures
│   │   └── encrypt.rs          # HPKE encryption
│   ├── domain/                 # Core domain types
│   │   ├── types.rs            # TenantId, StoreId, AgentId, Hash256
│   │   ├── event.rs            # EventEnvelope, SequencedEvent
│   │   ├── ves_event.rs        # VES v1.0 event types
│   │   ├── commitment.rs       # BatchCommitment, MerkleProof
│   │   ├── ves_commitment.rs   # VES commitment types
│   │   ├── ves_validity.rs     # Validity proof types
│   │   ├── ves_compliance.rs   # Compliance proof types
│   │   └── schema.rs           # Schema definitions
│   ├── infra/                  # Infrastructure implementations
│   │   ├── traits.rs           # Service trait definitions
│   │   ├── error.rs            # Error types
│   │   ├── net.rs              # Trusted-proxy client IP resolution
│   │   ├── x402_batch_worker.rs     # Payment batching worker
│   │   ├── settlement_worker.rs     # On-chain settlement worker
│   │   ├── postgres/           # PostgreSQL implementations
│   │   │   ├── sequencer.rs    # Atomic sequence assignment
│   │   │   ├── ves_sequencer.rs # VES v1.0 sequencer
│   │   │   ├── event_store.rs  # Event storage
│   │   │   ├── agent_keys.rs   # Agent key registry
│   │   │   ├── agent_policy.rs # Agent capability policies
│   │   │   ├── agent_cursor.rs # Durable consumer cursors
│   │   │   └── schema_store.rs # Schema storage
│   │   ├── sqlite/             # SQLite implementations
│   │   │   └── outbox.rs       # Local agent outbox
│   │   ├── commitment.rs       # Merkle tree engine
│   │   ├── ves_commitment.rs   # VES commitment engine
│   │   ├── ves_validity.rs     # Validity proof storage
│   │   ├── ves_compliance.rs   # Compliance proof storage
│   │   ├── payload_encryption.rs # AES-GCM encryption
│   │   └── schema_validation.rs  # JSON Schema validation
│   ├── projection/             # Event projection
│   │   ├── runner.rs           # Projection runner
│   │   └── handlers.rs         # Domain-specific handlers
│   ├── grpc/                   # gRPC service
│   ├── proto/                  # Protocol buffer definitions
│   └── metrics/                # Observability
├── migrations/
│   ├── postgres/               # Versioned PostgreSQL schema migrations
│   └── sqlite/                 # SQLite migrations (local agents)
├── tests/                      # Integration tests
├── benches/                    # Performance benchmarks
├── contracts/                  # Smart contracts (Ethereum L2)
├── schemas/                    # Event schema definitions
├── formal/                     # Lean proofs and TLA+ models
├── scripts/                    # Validator harnesses and release checks
├── docs/                       # Operator guides, papers and reproducible examples
├── Dockerfile
├── docker-compose.yml
└── Cargo.toml
```

## Security Features

| Feature | Implementation |
|---------|----------------|
| **API Key Hashing** | SHA-256 (never stored in plaintext) |
| **Agent Signatures** | Ed25519 with key rotation support |
| **Payload Encryption** | AES-256-GCM with per-tenant keyrings |
| **Rate Limiting** | Per-tenant with bounded memory (LRU eviction) |
| **Request Limits** | Configurable body size and batch limits |
| **Agent Capabilities** | Server-enforced event/entity allowlists, concurrency requirements, and payload limits |
| **Durable Consumption** | Monotonic per-agent cursors shared by REST and gRPC |
| **STARK Proofs** | Zero-knowledge compliance verification |
| **Amount Binding** | Compliance proofs are rejected unless the committed amount matches the amount re-derived from the stored payload |
| **Client IP Resolution** | Forwarded headers honoured only from trusted proxies, and read from the right of the chain (see [Client IP and Proxies](docs/CONFIGURATION.md#client-ip-and-proxies)) |
| **Admin IP Allowlist** | Optional IP/CIDR restriction on admin and metrics routes, layered on top of admin authentication |
| **Replay Protection** | Event/command ID deduplication and x402 nonce reservation, both inside the sequencing transaction |

## Ordering and verification

PostgreSQL locks the stream counter during ingestion. Accepted events in an
ingest-only stream get consecutive sequence numbers. Calling the separate
`sequence()` range-reservation API can advance the same counter without
inserting events. The [formal models](formal/README.md) document the scope
of the ordering proof and how to run it.

An agent signature covers the submitted event. A server signature binds the
operator to a receipt. A Merkle path proves inclusion relative to a trusted
commitment. In validator mode, verify the certified history and decision
against the original request and the trusted committee. The
[protocol yellow paper](docs/papers/0.11.0/yellowpaper.md) walks through
each verification step.

## Testing

```sh
# Default server
cargo test --locked

# Integration tests using a disposable database
export DATABASE_URL=postgres://user:pass@localhost:5432/stateset_sequencer
SEQUENCER_REQUIRE_DB_TESTS=1 cargo test --locked --features integration --tests -- --include-ignored --test-threads=1

# Simulate Byzantine votes and compare the two execution paths
cargo +1.99.0 test --locked --features commonware-simulation --lib
python3 scripts/test_commonware.py --execution-parity

# Benchmarks
cargo bench --locked
```

Database-backed tests **skip** when `DATABASE_URL` is unset, and **fail** when
it is set but the database cannot be reached — a test is never allowed to pass
merely because its database was missing. Set `SEQUENCER_REQUIRE_DB_TESTS=1` (as
CI does) to turn a missing `DATABASE_URL` into a failure too, so a
misconfigured environment cannot be mistaken for a green run.

| Variable | Default | Description |
|----------|---------|-------------|
| `DATABASE_URL` | (unset) | Database for the database-backed tests; unset skips them |
| `SEQUENCER_REQUIRE_DB_TESTS` | `false` | Fail rather than skip when `DATABASE_URL` is absent |

## Kubernetes

Two production-oriented deployment paths are maintained and validated in CI:

- `kubectl apply -k k8s` for the GKE/Cloud SQL Proxy deployment.
- `helm upgrade --install sequencer ./charts/stateset-sequencer` for portable
  Kubernetes deployments. See
  [`charts/stateset-sequencer/README.md`](charts/stateset-sequencer/README.md)
  for its required Secret and feature flags.

Both paths run the sequencer as a non-root user with privilege escalation
disabled, Linux capabilities dropped, health probes, and resource limits.

## Admin CLI

`stateset-sequencer-admin` handles server operations. Every
command takes `--database-url` (defaulting to `DATABASE_URL`).

```bash
cargo run --bin stateset-sequencer-admin -- <command> [options]
cargo run --bin stateset-sequencer-admin -- help <command>   # per-command help
```

| Command | Purpose |
|---------|---------|
| `migrate` | Run database migrations |
| `verify-proof` | Verify a Merkle inclusion proof |
| `export-events` | Export events to a JSON/NDJSON file |
| `rotate-keys` | Rotate agent signing keys |
| `list-agent-keys` | List agent keys for a tenant |
| `reencrypt-events` | Re-encrypt event payloads under a new key |
| `reencrypt-ves-validity-proofs` | Re-encrypt stored validity proofs |
| `reencrypt-ves-compliance-proofs` | Re-encrypt stored compliance proofs |
| `verify-key-retirement` | Fail if any stored event or VES proof needs an old at-rest key |
| `backfill-ves-state-roots` | Backfill VES state roots (upgrades from older versions) |
| `ves-commit-and-anchor` | Create a VES commitment and anchor it on-chain |
| `commands` | List available commands |

```bash
# Run migrations
cargo run --bin stateset-sequencer-admin -- migrate

# Backfill VES state roots
cargo run --bin stateset-sequencer-admin -- backfill-ves-state-roots

# Preview changes without writing
cargo run --bin stateset-sequencer-admin -- backfill-ves-state-roots --dry-run
```

## License

MIT

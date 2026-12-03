# Post-quantum security profiles

The sequencer verifies agent signatures, checks key registrations and signs
receipts according to one security profile, set with
`VES_SEQUENCER_SECURITY_PROFILE`. The default is `legacy`.

| Profile | Agent signatures accepted | Key algorithms accepted | Receipt signature |
|---------|---------------------------|-------------------------|-------------------|
| `legacy` | any supported scheme | any supported algorithm | Ed25519 |
| `hybrid` | any scheme with an ML-DSA component | any algorithm with an ML-DSA or ML-KEM component | Ed25519 + ML-DSA-65 |
| `pqc-strict` | ML-DSA-65 or ML-DSA-87, no classical component | ML-DSA or ML-KEM only | ML-DSA-65 |
| `cnsa-2.0` | ML-DSA-87 only | ML-DSA-87 or ML-KEM-1024 only | ML-DSA-87 |

`cnsa-2.0` admits only the parameter sets NSA's Commercial National Security
Algorithm Suite 2.0 names: ML-DSA-87 (FIPS 204) for signatures and ML-KEM-1024
(FIPS 203) for key establishment. ML-DSA-65 and ML-KEM-768 are refused under
it, and so are the Ed25519 + ML-DSA-87 and X25519 + ML-KEM-1024 hybrids: NSA's
advisory *Immediate Actions to Push Toward Post-Quantum* (December 2026) lists
EdDSA and elliptic curves other than P-384 and P-521 among the algorithms to
replace, and says to use the approved profile exclusively. Agents that need a
classical half while they migrate belong on the `hybrid` profile.

## Configuration

| Variable | Required when | Description |
|----------|---------------|-------------|
| `VES_SEQUENCER_SECURITY_PROFILE` | optional | `legacy`, `hybrid`, `pqc-strict` or `cnsa-2.0` |
| `VES_SEQUENCER_ML_DSA_SEED` | profile is not `legacy` | 32-byte ML-DSA seed, hex. The profile selects the parameter set |
| `VES_SEQUENCER_SIGNING_KEY` | always in production | Ed25519 receipt key. Still required under `cnsa-2.0`, where it is not used for receipts |

At startup the sequencer logs the length and SHA-256 fingerprint of the ML-DSA
public key it signs receipts with. Clients pin that key to verify receipts
(`mlDsa87PublicKey` in the client's sequencer public key bundle under
`cnsa-2.0`). The same seed gives a different key at each parameter set, so
moving a deployment from `pqc-strict` to `cnsa-2.0` changes the receipt key
and clients must pin the new one.

A build without the `pqc` feature refuses to start under any profile other
than `legacy`.

## Wire identifiers

| Kind | Identifier | Value |
|------|-----------|-------|
| Signature scheme | `ML_DSA_87` | 4 |
| Signature scheme | `ED25519_ML_DSA_87` | 5 |
| Key algorithm | `ML_DSA_87` | 7 |
| Key algorithm | `ML_KEM_1024` | 8 |
| Key algorithm | `ED25519_ML_DSA_87` | 9 |
| Key algorithm | `X25519_ML_KEM_1024` | 10 |
| Key wrap scheme | `ML_KEM_1024` | 4 |
| Key wrap scheme | `X25519_ML_KEM_1024` | 5 |

ML-DSA-87 material travels in the generic fields: `pq_signature` in a
signature bundle, `pq_signing_public_key` and `pq_encryption_public_key` in a
public key bundle, and `pq_pop` in a proof-of-possession bundle. REST requests
may send signature bundle fields as hex strings or byte arrays.

A proof of possession for an ML-DSA-87 key signs
`SHA-256("VES_POP_V2" || algorithm || 0x00 || [ed25519_pk] || ml_dsa_87_pk)`,
where `algorithm` is `mldsa87` or `ed25519+mldsa87`.

An identifier the sequencer does not implement, including the SLH-DSA values
reserved in the protocol, is rejected. It is never treated as legacy Ed25519.

## Transport

Outbound TLS connections offer a post-quantum key exchange first:
X25519MLKEM768 by default, with the library's other groups as fallbacks.

Under `cnsa-2.0` the sequencer offers ML-KEM-1024, then ECDH on P-384 (CNSA
1.0) for servers with no post-quantum support, and nothing else. Cipher suites
are limited to AES-256-GCM with SHA-384. A server that supports neither group,
or only AES-128 or ChaCha20 suites, fails the handshake; check the JWKS,
anchoring RPC and webhook endpoints before enabling the profile. rustls has no
P-384 + ML-KEM-1024 hybrid group yet, so none is offered.

Inbound TLS is terminated by whatever fronts the sequencer. Its key exchange
is configured there, not in this process, and the security profile does not
change it.

### Inbound TLS under `cnsa-2.0`

The manifests in `k8s/ingress.yaml` and the Helm chart leave the ingress
controller's TLS settings at their defaults, which negotiate X25519 or P-256
and issue a P-256 or RSA-2048 certificate. None of that is CNSA. To match the
profile at the edge:

- **Key exchange.** Restrict the controller to ML-KEM-1024 and P-384. With
  ingress-nginx this is the controller ConfigMap, not an Ingress annotation:
  `ssl-protocols: "TLSv1.3"` and
  `ssl-ecdh-curve: "MLKEM1024:SecP384r1MLKEM1024:secp384r1"`. The ML-KEM
  groups need a controller built against OpenSSL 3.5 or later; on an older
  build, use `secp384r1` alone (CNSA 1.0) until it is upgraded.
- **Cipher suite.** Allow only `TLS_AES_256_GCM_SHA384`.
- **Certificate.** Request a P-384 key from cert-manager with
  `cert-manager.io/private-key-algorithm: ECDSA` and
  `cert-manager.io/private-key-size: "384"` on the Ingress. The issuing CA's
  chain must be P-384 or RSA-3072 as well; a public CA may not offer that.
- **Clients.** The sequencer's own outbound profile offers only ML-KEM-1024
  and P-384, and so does a `cnsa-2.0` client, so an edge left at its defaults
  that does not enable P-384 will refuse them.

Verify the result with
`openssl s_client -connect HOST:443 -groups MLKEM1024` (OpenSSL 3.5+) and
confirm that `-groups X25519` fails.

## Encrypted payloads

The sequencer never decrypts a payload. It checks the structure, checks that
the key wrap satisfies the profile, and recomputes `payload_cipher_hash`, which
the agent signed.

| `enc_version` | `hpke.mode` | `hpke.kem` | `hpke.kdf` | Admitted by |
|---|---|---|---|---|
| 1 | `base` | `X25519-HKDF-SHA256` | `HKDF-SHA256` | `legacy` |
| 2 | `hybrid-base` | `x25519+mlkem768` | `HKDF-SHA256` | `legacy`, `hybrid` |
| 3 | `pqc-base` | `mlkem768` | `HKDF-SHA256` | `legacy`, `hybrid`, `pqc-strict` |
| 4 | `hybrid-agile` | `x25519+mlkem1024` | `HKDF-SHA256` | `legacy`, `hybrid` |
| 4 | `pqc-agile` | `mlkem1024` | `HKDF-SHA256` | `legacy`, `hybrid`, `pqc-strict` |
| 4 | `hybrid-cnsa2` | `x25519+mlkem1024` | `HKDF-SHA384` | `legacy`, `hybrid` |
| 4 | `pqc-cnsa2` | `mlkem1024` | `HKDF-SHA384` | all, and the only one under `cnsa-2.0` |

Any other combination is rejected. Version 1 is VES-ENC-1 as specified in
`VES_ENC_1_SPECIFICATION.md`. Versions 2 to 4 are the format the
stateset-icommerce clients emit:

- Each recipient entry carries `recipient_kid`, `wrap_alg` (the KEM and KDF,
  for example `mlkem1024+hkdf-sha384`), `mlkem_ct_b64u` (1088 bytes for
  ML-KEM-768, 1568 for ML-KEM-1024), `wrap_nonce_b64u` (12 bytes) and
  `ct_b64u` (48 bytes), plus `x25519_enc_b64u` (32 bytes) in a hybrid. Every
  entry must carry the wrap the envelope declares, and unknown fields are
  rejected.
- `recipients_hash = SHA256("VES_RECIPIENTS_V1" || JCS(recipients))`, over the
  recipient array as JSON in RFC 8785 form, sorted by `recipient_kid`.
- `payload_cipher_hash = SHA256("VES_PAYLOAD_CIPHER_V1" || nonce ||
  payload_aad || ciphertext || tag || recipients_hash)`.
- `payload_aad` is the VES-ENC-1 value, including `U32_BE(ves_version)`.

`enc_version` and `hpke` are not inputs to the hash for versions 2 to 4. They
are checked against each recipient's `wrap_alg`, which is.

Over gRPC the recipients travel in `recipient_wraps`; the sequencer rebuilds
the same entries from them. `tests/vectors/ves_enc_kem_client_vectors.json`
holds payloads produced by the client and pins both paths to it.

The client's X25519-only payloads (version 1) are not accepted: its wrapped
key is 60 bytes and its recipients hash is the JSON form, neither of which is
VES-ENC-1. Only the `legacy` profile would admit them in any case.

## What the `cnsa-2.0` profile does not cover

- **Hashing.** Event signing hashes, receipt hashes, Merkle trees and the
  proof-of-possession challenge use SHA-256. CNSA 2.0 requires SHA-384 or
  SHA-512. ML-DSA-87 signs a SHA-256 digest of the event, so the signature is
  only as collision-resistant as that digest.
- **Encrypted payloads from the CLI.** The sequencer accepts ML-KEM-1024
  payloads wrapped with HKDF-SHA384 (see below), and the Rust client produces
  them, but the stateset-icommerce CLI cannot yet: its `cnsa-2.0` profile
  refuses to encrypt until that wrap is exposed through the Node binding.
- **Anchoring.** On-chain anchoring signs with secp256k1, as the chain
  requires.
- **Database transport.** The outbound TLS settings do not apply to
  PostgreSQL. The `sqlx` dependency is built without a TLS feature, so the
  sequencer cannot open a TLS connection to the database itself: a
  `sslmode=require` URL fails at connect. Production reaches the database
  through a local proxy or sidecar, and that component negotiates the key
  exchange. Check it separately; every ingested event crosses that link.
- **Server certificates.** Outbound connections restrict the key exchange and
  cipher suite, not the certificate. A server that presents an ECDSA P-256 or
  RSA-2048 certificate is still accepted under `cnsa-2.0`.
- **API authentication.** JWTs are verified with classical algorithms.
- **Validation status.** The ML-DSA implementation is the RustCrypto `ml-dsa`
  crate. It is not a CMVP-validated module.

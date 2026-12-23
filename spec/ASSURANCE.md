# OSG Module 04: Verification and Assurance (v0.1)

Status: v0.1. Keywords `MUST`, `MUST NOT`, `SHOULD`, and `MAY` follow RFC 2119.

Module 04 specifies deterministic attestation, AI weight provenance, and tech notarization for OSG records. It imports `envelope`, `envelope-jev`, and `cem-core` directly rather than re-implementing them, binding canonical JSON, domain-separated SHA-256 digests, strict Ed25519, RFC 6962 witnessed logs, chain-agnostic anchor receipts, AWS Nitro COSE_Sign1, TypeSafe Jev silicon certificates, and `cem-unit/1` Matched GPU-Seconds.

## 1. Scope and Proof Boundary

A notarization binds one content-addressed OSG subject to cryptographic evidence. The verifier evaluates that evidence against one pinned assurance policy (`osg.assurance-policy/1`).

Each report emits six independent properties and a derived trust level (`0` to `4`, or `null` when invalid). Every report MUST include these four mandatory limitations verbatim:

1. `A signature shows which key produced these bytes. It does not show that the content is true.`
2. `An anchor shows that an identifier existed by the anchor's time bound. It does not show that the record is true or complete, and records produced after the last anchor can still be withheld.`
3. `An attestation shows what measured software reported inside vendor hardware. It does not exclude physical attacks on that hardware or a compromised vendor.`
4. `A co-signature shows that its signer also signed. It does not show that the signers are independent of each other.`

## 2. Encoding, Digests, and Signatures

- **Strict JSON:** Reject UTF-8 BOM, nesting deeper than 64 levels, duplicate keys, floats, exponents, `-0`, non-ASCII keys, and integers outside `-(2^53 - 1)` to `2^53 - 1`.
- **Canonical JSON:** Encode compact UTF-8 JSON with object keys sorted by raw ASCII byte order.
- **Domain Digest:** Compute `"sha256:" || lowercase_hex(SHA-256(ns || "/v1/" || kind || 0x00 || canonical(value)))`. OSG records use `ns = "osg"`. Sidecar proofs over Envelope records use `ns = "envelope"`.
- **Timestamps:** Use whole-second UTC strings in `YYYY-MM-DDTHH:MM:SSZ` format.
- **Strict Ed25519:** Reject small-order public keys and non-canonical point encodings. Require canonical RFC 4648 base64, 64-byte length, canonical `R`, and `S < L`.
- **Key ID:** Compute `"ed25519:" || lowercase_hex(SHA-256(raw_32_byte_pubkey))`.
- **Signature Message:** Sign `ns || "/v1/" || sig_domain || 0x00 || ascii(subject_id)`. Valid domains are `sig`, `cosignature`, and `enclave-sig`.

## 3. All-the-Way-Down Attestation Stack

An `osg.notarization/1` record verifies five layers from hardware to co-signers:

1. **Hardware Root (`attestations`):**
   - `aws-nitro/1`: Verify COSE_Sign1 ES384 with protected header `{1: -35}` and CBOR document digest `"SHA384"`. Anchor the P-384 X.509 chain to a pinned root (default: AWS Nitro G1 SHA-256 `641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b`). Reject zero PCR0 (debug enclaves). Match `nitro:sha384:<pcr0>:<pcr1>:<pcr2>` against the policy allowlist. For `enclave-key`, verify that the enclave key signed the subject and that an anchor bounds the time within `floor(timestamp_ms / 1000) + max_age_seconds`.
   - `hardwired-asic/1`: Verify a canonical DER `SEQUENCE` of Ed25519 X.509 v3 certificates against a pinned root at evaluation time. Reject CA flags or `pathLenConstraint` on the leaf. Require unique OIDs `1.3.6.1.3.20261.1` (32-byte photomask digest), `1.3.6.1.3.20261.2` (non-empty serial), and `1.3.6.1.3.20261.3` (1-byte fuse mask with bits `0x07` set). Match `asic:sha256:<mask_digest>` against the policy allowlist and verify leaf `enclave_sig`.
   - Reserved types (`amd-sev-snp/1`, `intel-tdx/1`, `nvidia-gpu/1`) MUST return `unsupported` and MUST NOT count toward any trust level.
2. **Runtime Pinning (`stack`):**
   - When the policy lists `allowed_engine_digests`, `allowed_bundle_digests`, or `allowed_model_digests`, `stack` MUST provide matching digests. Missing or unallowlisted digests fail the policy.
3. **Input Provenance (`stack.input_refs`):**
   - Each `InputRef` names `fact_id`, `portal_id`, and `policy_digest`. The verifier sets `inputs_attested` to `true` only after independent verification of all inputs. Caller claims alone never set `inputs_attested`. When no attested inputs apply, report `not_applicable`.
4. **Transparency Anchoring (`anchors`):**
   - Verify C2SP Signed Note checkpoints (`envelope-log`) with one pinned Ed25519 log key and `witness_threshold` distinct `cosignature/v1` witnesses. Verify the RFC 6962 Merkle inclusion proof for `leaf_hash(ascii(subject_id))`.
   - Set `anchored` to `true` when at least `log_threshold` distinct logs confirm the subject.
5. **Independent Co-Signatures (`cosignatures`):**
   - Verify distinct pinned cosigner keys over the `cosignature` domain up to `cosigners.threshold`. Reject any cosigner key that also signed the subject or repeats in `cosignatures`.

## 4. Trust Properties and Ladder

Properties hold only when subject structure and signatures verify:

| Level | Required Properties |
| :--- | :--- |
| `0` | `signed` |
| `1` | Level `0` and `anchored` |
| `2` | Level `1` and `attested` |
| `3` | Level `2` and `inputs_attested` |
| `4` | Level `3` and `cosigned` |

A `not_applicable` property does not hold. Verifiers never round a trust level up. A policy (`osg.assurance-policy/1`) passes only when all four conditions hold:

- Subject checks pass.
- `trust_level >= min_level` when `min_level` is set.
- Every property listed in `require` holds.
- Every configured stack digest allowlist matches.

## 5. Schemas

- `https://doverlabs.xyz/schema/osg/assurance_policy.schema.json` (`osg.assurance-policy/1`)
- `https://doverlabs.xyz/schema/osg/notarization.schema.json` (`osg.notarization/1`)

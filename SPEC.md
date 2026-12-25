# Cardo Ledger and Verifiable Bundle Specification (v1.0)

This document is the normative specification for Cardo's hash-chained ledger, RFC 6962 Merkle
inclusion proofs, and offline-verifiable ZIP bundles. Independent implementations MUST pass every
test vector in `vectors.json`.

## 1. Pinned Signing Key

All Ed25519 signatures are verified against Cardo's published public key (32 bytes, lowercase hex):

```
a00a28c9274438788a5f701278a13a72d932f6da6b980936009d79ece64b71dc
```

A verifier MUST NEVER trust a public key read from inside an archive or bundle.

## 2. Canonical JSON

`canonical(obj)` encodes a JSON value as UTF-8 bytes with:
- Object keys sorted lexicographically by Unicode code point (`sort_keys=True`).
- No insignificant whitespace (`separators=(",", ":")`).
- All non-ASCII characters escaped as `\uXXXX` (`ensure_ascii=True`).
- `NaN`, `Infinity`, and `-Infinity` MUST be rejected.

## 3. Domain-Separated Ed25519 Signing Contexts

Every Ed25519 signature object has the shape:

```json
{"algorithm": "ed25519", "public_key": "<64-hex>", "signature": "<128-hex>"}
```

Each artifact type signs a distinct prefix (context) concatenated with the payload bytes:

| Artifact | Signed bytes |
|---|---|
| Ledger entry | `entry_hash` as 64 ASCII hex bytes (no prefix) |
| Company archive (`MANIFEST.sha256.sig`) | `b"cardo-archive-manifest-v1\n" + MANIFEST.sha256` |
| Signed export (`manifest.json.sig`) | `b"cardo-export-manifest-v1\n" + manifest.json` |
| Trust Pack v2 (`manifest.json.sig`) | `b"cardo-trust-pack-v1\n" + manifest.json` |
| Daily Merkle root (`signed_root`) | `b"cardo-merkle-root-v1\n" + canonical({"day_file", "engine", "merkle_root", "tree_size"})` |
| Accountant closing report (`MANIFEST.sha256.sig`) | `b"cardo-engagement-close-v1\n" + MANIFEST.sha256` |
| Accountant working papers (`MANIFEST.sha256.sig`) | `b"cardo-working-papers-v1\n" + MANIFEST.sha256` |

## 4. Ledger Entry Format (NDJSON)

Daily files live at `ledger/YYYY/MM/YYYYMMDD.ndjson`, one compact JSON object per line (UTC).
See `schemas/ledger-entry.schema.json`.

- `hash = sha256(canonical(data))` (legacy pre-escape entries allowed only when matching
  `ensure_ascii=False` canonical JSON and reported separately).
- `entry_hash = sha256(canonical(record without entry_hash, signature, signature_status))`.
- First entry MUST have `prev_hash == "genesis"` and `prev_entry_hash == "genesis"` (if present).
- Every subsequent entry MUST have `prev_hash == prev.hash`, and if `prev_entry_hash` is present,
  `prev_entry_hash == prev.entry_hash`.

## 5. RFC 6962 Binary Merkle Tree (Daily Ledger Roots)

For a day file with `n >= 1` complete lines, the ordered leaf list is:
`leaves[i] = entry[i]["entry_hash"].encode("ascii")` (64 ASCII bytes).

- Leaf hash: `H_leaf(d) = SHA-256(0x00 || d)`
- Internal node hash: `H_node(L, R) = SHA-256(0x01 || L || R)` where `len(L) == len(R) == 32`
- Root `MTH(leaves)`:
  - If `n == 1`: `H_leaf(leaves[0])`
  - If `n > 1`: let `k = 2^floor(log2(n - 1))` (largest power of two `< n`);
    return `H_node(MTH(leaves[0:k]), MTH(leaves[k:n]))`.
- Inclusion proof for `leaves[i]` is a bottom-up array of `{"side": "left" | "right", "hash": "<64-hex>"}`.
  Starting at `cur = H_leaf(leaves[i])`, for each step:
  - `side == "left"`: `cur = H_node(bytes.fromhex(hash), cur)`
  - `side == "right"`: `cur = H_node(cur, bytes.fromhex(hash))`
  The proof is valid iff `cur.hex() == expected_root`.

## 6. Trust Pack v2 (`cardo.trust.pack/2`)

ZIP contents: `manifest.json`, `manifest.json.sig`, `exhibit.pdf`, `VERIFY.md`, and optional
`ots/merkle-<root[:16]>.ots` files. See `schemas/trust-pack.schema.json`.
Each entry in `entries` MUST pass hash verification, signature verification, RFC 6962 Merkle
inclusion proof verification against `merkle_root`, and `signed_root` Ed25519 verification.

## 7. OpenTimestamps (OTS) Commitment Format

- Whole day file proof `ledger/ots/<file_sha256[:16]>.ots`: commits to
  `SHA-256((file_sha256 + "\n").encode("ascii"))`.
- Daily Merkle root proof `ots/merkle-<merkle_root[:16]>.ots`: commits to
  `SHA-256((merkle_root + "\n").encode("ascii"))`.
- The `.ots` header MUST begin with the 33-byte prefix
  `004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e892940108` followed by the 32-byte
  commitment digest.

## 8. ZIP Safety Rules

Every verifier MUST reject symbolic links, duplicate member names, absolute paths, backslashes,
empty path segments, `.` or `..` segments, and non-printable characters in member names.

# sovereign-attest

> **ซื้อเวอร์ชันพร้อมใช้ / ให้ติดตั้งให้:** โค้ดในเรพนี้เปิดให้อ่านและรันเองได้ฟรี ·
> เวอร์ชันพร้อมใช้ + ไลเซนส์ออฟไลน์ + บริการติดตั้ง/ย้ายข้อมูล อยู่ที่หน้าเดียว:
> **[sovereignoriginshop.dpdns.org/buy.html](https://sovereignoriginshop.dpdns.org/buy.html)** — Home $59 · Business $199 · Pro $599
> (จ่ายครั้งเดียว ไม่มีรายเดือน · คืนเงิน 7 วัน) · ขอใบเสนอราคา/ให้ติดตั้งให้: เปิด issue ด้วยแม่แบบ
> "ขอใบเสนอราคา / ให้ติดตั้งให้" หรืออ่าน [SUPPORT.md](SUPPORT.md)

Signed receipts and artifact provenance for Sovereign OS. Every claim about an artifact — built, signed off, shipped, revoked — becomes an Ed25519-signed receipt, chained to the previous claim for that artifact. The signing key lives inside [`sovereign-vault`](https://github.com/krisakornutama/sovereign-vault): encrypted at rest, covered by the vault root, and never deleted by garbage collection.

No cloud, no account, no network. An auditor verifies offline from the receipts alone.

## Install

```bash
npm install sovereign-attest sovereign-vault
```

Sovereign OS ships it as plain ESM for Node 20+.

## Use

```ts
import { MemoryBlobStore, Vault } from 'sovereign-vault';
import { Attest } from 'sovereign-attest';

const vault = await Vault.open({ store: new MemoryBlobStore(), masterKey });
const attest = await Attest.open({ vault, keyId: 'release' });

const built = await attest.record({
  action: 'artifact.built',
  actor: 'ci',
  artifact: { name: 'sovereign-os-1.3.10.exe', bytes },
  meta: { pipeline: 'release' },
  storeArtifact: true,
});

const shipped = await attest.record({
  action: 'artifact.shipped',
  actor: 'release-bot',
  artifact: { name: 'sovereign-os-1.3.10.exe', bytes },
  meta: { tag: 'v1.3.10' },
});

shipped.body.prev; // built.id — the claim chain for this artifact
await attest.provenance(shipped.body.artifact.sha256); // oldest first, verified
```

Verify anywhere, without the vault or the writer:

```ts
import { openReceipt } from 'sovereign-attest';

const body = openReceipt(receiptFromARegistry, { publicKey: pinnedReleaseKey });
```

## What a receipt is

```json
{
  "v": 1,
  "id": "<sha256 of the canonical body>",
  "keyId": "release",
  "publicKey": "-----BEGIN PUBLIC KEY-----…",
  "body": {
    "v": 1,
    "action": "artifact.shipped",
    "actor": "release-bot",
    "artifact": { "name": "sovereign-os-1.3.10.exe", "sha256": "…", "size": 188327298 },
    "at": 1731400000000,
    "prev": "<id of the previous receipt for this artifact>",
    "meta": { "tag": "v1.3.10" }
  },
  "sig": "<base64 Ed25519 signature over canonical body>"
}
```

- **Canonical body.** Keys sorted, no whitespace, numbers normalised. Signer and verifier hash identical bytes on any platform, so `id` is stable and doubles as the vault path.
- **Chain.** `prev` points at the previous receipt for the same artifact digest. Rewriting history means breaking a signature you do not have the key for.
- **Self-contained.** The receipt carries the public key, so verification needs no vault, no registry and no network — trust comes from pinning that key, not from where the file was found.

## API

| Export                                                                 | What it does                                                                                                 |
| ---------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `Attest.open({ vault, keyId?, now? })`                                 | Loads the signing key from the vault or creates and stores it; validates an existing key before use          |
| `attest.record({ action, actor, artifact, meta?, storeArtifact? })`    | Signs a claim, chains it to the artifact's previous receipt and stores both receipt and head in the vault    |
| `attest.provenance(sha256, { trustedKeys? })`                          | Walks and verifies the chain, oldest first                                                                   |
| `attest.verify(receipt)`                                               | Verifies one receipt against this writer's key                                                               |
| `attest.rotate(nextKeyId)`                                             | Creates the next key and signs a statement in which the current key endorses it                              |
| `attest.rotationTo(keyId, endorser?)`                                  | Loads and checks a stored rotation statement, optionally pinning the endorser                                |
| `expandTrust(trustedKeys, rotations)` / `openRotation(stmt, endorser)` | Prove a key change offline before trusting receipts signed by the new key                                    |
| `attest.anchor(log)` / `attest.checkAnchor(log, expectedRoot?)`        | Anchors the vault root (which covers keys, receipts and heads) into an append-only log, and detects rollback |
| `openReceipt(receipt, trust)`                                          | Standalone verification with `{ publicKey }` or `{ trustedKeys }`                                            |
| `sealReceipt(key, body)` / `receiptId(body)`                           | Sign and predict ids without a vault                                                                         |
| `createSigningKey(keyId)`                                              | Ed25519 pair for cases where the vault is not in the loop                                                    |

## Key rotation

```ts
const statement = await attest.rotate('release-2027'); // old key endorses the new one
// publish `statement` next to your receipts

await attest.provenance(digest, {
  trustedKeys: { release: oldPublicKey },
  rotations: [statement],
});
```

A verifier that pins only the old key still accepts receipts signed by the new key — but only
when the chain of endorsements starts at a key it pinned. A rogue key cannot bootstrap itself:
`expandTrust` refuses any statement not endorsed by an already-trusted key.

## Why the key lives in the vault

| Property          | How the vault gives it                                                                                                                 |
| ----------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| Confidentiality   | Key blobs are sealed with AES-256-GCM; a stolen store directory yields no private key                                                  |
| Tamper evidence   | The vault root hashes every entry, so swapping the key blob changes the root the anchor log already recorded                           |
| Durability        | Keys, receipts and heads are index entries: `pruneOrphans()` only removes blobs no entry references, so attest data is never collected |
| Disaster recovery | The key travels with the data it vouches for; restoring the vault restores the ability to keep signing                                 |

Crash safety: a receipt is written before the head pointer. A crash in between leaves an unreferenced receipt — harmless and still verifiable — never a head that points at nothing.

## Limitations (deliberate, milestone 1)

- **One writer per vault.** The vault assumes a single writer; concurrent writers can interleave heads. Multi-writer sequencing is not solved yet.
- **Revocation is a claim, not an enforcement.** A revocation can also name an effective date (`revokedAt`) so it covers only receipts at or before it — but this is the same kind of claim. `revoke`/`restore` are signed, chained and covered by the anchor, and `attest.revocation()` derives the current state — but every consumer (the release verifier, an installer, a module loader) must actually refuse revoked artifacts. There is no shared revocation feed across devices yet.
- **No transparency log.** Anchoring covers _a_ vault root; publishing that anchor to a witness the attacker cannot rewrite is an operator task (the vault anchor log can already point anywhere).
- **Artifacts are optional payload.** `storeArtifact` keeps bytes in the vault for small artifacts; larger ones stay outside and are referenced by digest.
- **Rotation must be published.** `attest.rotate()` writes a statement signed by the old key, but a verifier only honours it if you hand the statement over (`provenance(..., { rotations })`, `expandTrust`). Without it, receipts from the new key are rejected as untrusted — that is the intended failure, not a bug.

## Scripts

```bash
npm run lint && npm run typecheck && npm run format:check
npm run test:coverage   # gate: 90 statements / 80 branches / 90 functions / 90 lines
npm run build
npm run example         # end-to-end demo against the real vault
```

MIT.

# Newsatoshi (`LOVE`) Public Security Bug Bounty Program

**Verify the math. Break the code. Collect `LOVE`.**

*Canonical Mainnet v2 (`nsM2`) · Genesis `00000000ba1cdad4aa8e82d6613b4df536394c41008fc3a0914a47a44604b9c8` (Bitcoin Block `#977,738`)*

---

## 1. Philosophy

Newsatoshi's security model is simple: every consensus rule, every STARK constraint, and every Lean 4 proof is open source for anyone on Earth to inspect, attack, and verify. Rather than asking anyone to trust credentials or closed reviews, we reward real cryptographic and consensus findings directly in native **`LOVE`** mined on Mainnet v2 (`nsM2`).

---

## 2. Public Bug Bounty Treasury (Mainnet v2 — Live Funded & Verifiable)

All bounty payouts come from real, fair-mined `LOVE` accumulated in the public Bug Bounty wallet (zero premine — funded purely by live Proof-of-Work mining and voluntary community contributions):

- **Verified On-Chain Funded Balance:** **`2,500.00000000 LOVE`** (`26` shielded Mainnet v2 notes) + **`99.00000000 LOVE`** locked in an active L1 `PriorLock` Cryptographic Integrity Bond — confirmed in Bitcoin AuxPoW Block **`#978`** (`e5d15fecc70497d2fc58baf206c4d1acdf53e0c2983b15016a369e9babd5a243`)
- **Mainnet v2 Shielded Mining / Bounty Address (`ns1...`):**  
  `ns1af734b0e0b0c1c6a54e206ba7a23f586daee77ede5e7c51b6ec6b133c51f572a99d8cb66`
- **Funding `BatchSpend` STARK Transactions (Pure FIPS SHA-2/384 Quartic):**
  - Tranche 1 (`K=16 BatchSpend`, `1,584 LOVE`, `809,910 bytes`): `161ab68ba6a4db3d12447521971550601ad61f2c77c1decddb39a80f460c452a`
  - Tranche 2 (`K=10 BatchSpend`, `916 LOVE`, `759,759 bytes`): `35a9211a0a2bc2d4be61f003e76f1d083e6429246f5c2922081f262b70f6c525`
- **Zero-Trust Public Proof of Reserve:**
  - **1-Click Browser Verification (`99 LOVE` sample note):** https://newsatoshi.org/wallet/#show=nsnote1af734b0e0b0c1c6a54e206ba7a23f586daee77ede5e7c51b6ec6b133c51f572a0003164e02000000cb454418d85e65fd273331b4a11f2fa9ecdf8df2&main
  - **Read-Only Selective-Audit Viewing Key (`nsvk1...`, zero spend capability):** https://newsatoshi.org/bounty/bounty-viewing-key.txt (decrypts all 26 incoming `nsd1...` envelopes from `https://newsatoshi.org/mainnet/api/envelopes?from=977` to sum `2,500.00000000 LOVE`)
  - **Active L1 `PriorLock` Integrity Bond (`99 LOVE`, `50%` automatic L1 challenger bounty + `50%` burn on disconfirmation):** `90cb0c4e2369fd13243961df144a609189b0674d0daa21425d47ef37927c0f89` (`tx b886c27db70830d9a12da90f7be78e34f32520872b30ed17b52e43fc37b5ba84`, live API: `https://newsatoshi.org/mainnet/api/prior?id=90cb0c4e2369fd13243961df144a609189b0674d0daa21425d47ef37927c0f89`)
- **Mine Directly to Support the Bounty Treasury (0% Fee Solo Pool):**  
  `stratum+tcp://pool.newsatoshi.org:3333`  
  Worker username: `ns1af734b0e0b0c1c6a54e206ba7a23f586daee77ede5e7c51b6ec6b133c51f572a99d8cb66.bounty`
- **Live On-Chain Status & Balance:** Funded directly by live Mainnet v2 blocks and fair-mined transfers; payout awards scale up to the verified available treasury balance and are disbursed transparently via shielded Mainnet v2 transactions (with optional public payment proof).

---

## 3. Target Scope & Reward Tiers (Denominated in `LOVE`)

Full cryptographic scope and exact SHA-256 module hashes live in [`docs/AUDIT_SCOPE_V2.md`](https://github.com/theguysaccount/newsatoshi-rfc0021/blob/main/docs/AUDIT_SCOPE_V2.md).

| Severity | Scope & Impact | Target Reward (in `LOVE`) |
|---|---|---|
| **Critical** | Shielded spend soundness / counterfeit `LOVE` creation, double-spend bypass, Winterfell segment-masking / `f64` field exploit, `SpendCircuitFull.lean` / `SpendBalance.lean` proof-to-Rust mismatch, consensus chain split, or AuxPoW forgery | **Up to 50% of Bounty Treasury** (target **1,000–10,000+ LOVE** as mined pool grows) |
| **High** | Remote node crash / consensus DoS, `BatchSpend` fee/prover-fee conservation break, `PriorLock` SCGS-I3 bypass, `RFC-0022` PayWord channel theft, FlyClient MMR work forgery, or `NSPQ2` `SLH-DSA` authentication bypass | **Up to 25% of Bounty Treasury** (target **250–1,000 LOVE**) |
| **Medium** | P2P resource exhaustion / slowloris bypass, mempool griefing, `wallet.wasm` key/proof bug, or independent JS verifier divergence (`verifier-ts`) | **50–250 LOVE** |
| **Low / Hardening** | Non-consensus bugs, edge-case RPC issues, or verifiable cryptographic hardening improvements | **10–50 LOVE** |

---

## 4. How to Verify & Report Responsibly

1. **Test Locally First:** Never exploit live mainnet users. Reproduce any finding against `--net regtest` or a local `mainnet-v2` node.
2. **Independent Tools Ready Today:**
   - Live browser 192-bit classical / 104-bit QROM STARK verifier: https://newsatoshi.org/
   - Zero-Rust-code live JS/OpenSSL verifier: `node verifier-ts/newsatoshi_verifier.mjs --live https://newsatoshi.org/mainnet`
   - Lean 4 mechanized proofs (`0 sorry`): `node/proof/SpendCircuitFull.lean` & `node/proof/SpendBalance.lean`
3. **Submit a Responsible Disclosure:** Open a private GitHub Security Advisory at https://github.com/theguysaccount/newsatoshi-rfc0021/security/advisories or email `contributors@newsatoshi.org` with a minimal proof-of-concept test and your `ns1...` or `nsd1...` Mainnet v2 payout address.

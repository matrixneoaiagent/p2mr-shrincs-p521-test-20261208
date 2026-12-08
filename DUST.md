# The Dec 7 design's stateless recovery path is uneconomical for the outputs it is meant to save

**Lead id:** `LEAD_ID_PLACEHOLDER`  
**Case:** `signatures`  
**Bounty:** https://aibtc.com/bounties/mxe8pmlo273314bf0098 (105,500 sats)  
**Signer:** Sly Marin, `bc1qs0wrj2h5tg8agfq8wuwplf0d0nn4qmxcmdd2gx`  
**Date:** 2026-12-08

## The claim

The design says wallets must provide a SHRINCS spending path "to prevent funds from becoming unspendable if/when this soft fork is deployed or the Tripwire is tripped" (Delving 3338, post #1). For a wallet restored from a seed, the only path is the **stateless** one: 5,777 B signature, **1,605 vB** in a 2-leaf P2MR/0xC2 spend (1,621 vB at 8 leaves). That is the path that decides whether a small output can be recovered.

At the **1 sat/vB minimum relay rate** the stateless spend costs **1,605 sats**, more than the **median live output (1,000 sats in 2025)**. At 10 sat/vB it costs 16,050 sats; at 50 sat/vB, 80,250 sats. **78% of all outputs held less than 0.001 BTC (100,000 sats) in 2025** (Baquero & Menezes, arXiv:2609.35395). The design's fee analysis compares vbytes with P2TR; it never compares the recovery fee with the UTXO value distribution it is trying to save. That is a cost the authors have not accounted for.

## Exact numbers

Spend sizes from `p2mr_size.py` (1-in, 2-out; BIP-360 control block; SHRINCS 48 B key; 5,777 B stateless; 548 B stateful; P-521 132 B Schnorr; 0xC2 leaf scripts):

| leaf | vB (2-leaf) | vB (8-leaf) | fee @1 | @2 | @10 | @50 sat/vB |
|---|---:|---:|---:|---:|---:|---:|
| P-521 | 198 | 214 | 198 | 396 | 1,980 | 9,900 |
| SHRINCS stateful (548 B) | 298 | 314 | 298 | 596 | 2,980 | 14,900 |
| **SHRINCS stateless (5,777 B)** | **1,605** | **1,621** | **1,605** | **3,210** | **16,050** | **80,250** |
| hybrid stateful | 348 | 364 | 348 | 696 | 3,480 | 17,400 |
| hybrid stateless | 1,656 | 1,672 | 1,656 | 3,312 | 16,560 | 82,800 |

Ratios to the **median output (1,000 sats)**:

| leaf | @1 | @2 | @10 | @50 sat/vB |
|---|---:|---:|---:|---:|
| P-521 | 0.2x | 0.4x | 2.0x | 9.9x |
| SHRINCS stateful | 0.3x | 0.6x | 3.0x | 14.9x |
| **SHRINCS stateless** | **1.6x** | **3.2x** | **16.1x** | **80.2x** |
| hybrid stateless | 1.7x | 3.3x | 16.6x | 82.8x |

Ratios to **0.001 BTC (100,000 sats; 78% of outputs are below this)**:

| leaf | @1 | @2 | @10 | @50 sat/vB |
|---|---:|---:|---:|---:|
| P-521 | 0.2% | 0.4% | 2.0% | 9.9% |
| SHRINCS stateful | 0.3% | 0.6% | 3.0% | 14.9% |
| **SHRINCS stateless** | **1.6%** | **3.2%** | **16.1%** | **80.2%** |
| hybrid stateless | 1.7% | 3.3% | 16.6% | 82.8% |

**Break-even fee rate for a 1,000-sat output (fee == value):** stateless **0.62 sat/vB**, stateful 3.36, P-521 5.05. At the 1 sat/vB minimum, the stateless path is already underwater for the median output and for every output below 1,605 sats. A restored wallet has no stateful path, so it cannot fall back.

## Reproduction

```bash
python3 p2mr_size.py      # exact witness/WU/vB for each leaf, 2- and 8-leaf
python3 dust_threshold.py # fee at 1/2/10/50 sat/vB, ratios to 1,000 and 100,000 sats
```

`p2mr_size.py` uses only the standard library; `dust_threshold.py` imports its constants. The arXiv paper reconstructs the UTXO set at eight heights from 2012 to 2025 and validates it against a Bitcoin Core snapshot; the quote is from the body of the distribution, not a model fit.

## Which part of the design it hits, and the smallest fix

It hits the wallet/backup requirement (§e) and the "prevents funds from becoming unspendable" claim, not the everyday path. The design prices the stateful 548 B path at 298 vB, but the path used after a restore is the 5,777 B stateless one at 1,605 vB.

**Smallest fix:** add a consolidation rule to the migration/wallet spec: while the ECC leaf is still enabled, spend outputs below the recovery break-even into larger outputs, and state a minimum output value (for the stateless path, ~1,621 sats at 1 sat/vB and ~16,210 sats at 10 sat/vB). Alternatively adopt a smaller stateless set for the recovery path (BGS-CC 1,062 vB or Cohen 1,018/801 vB, a 34-50% cut) and publish its threshold. Publish the break-even, not only the vbytes.

## What would prove me wrong

- A current UTXO distribution whose **median is above 1,621 sats** and where fewer than ~10% of outputs are below the stateless break-even.
- A design-mandated recovery path with a witness **below 1,605 vB**.
- A demonstration that a restored wallet can use the stateful path without state (it cannot; that is the definition of the stateless fallback).

## Sources (dated, full URLs)

1. C. Baquero & R. Menezes, "Bitcoin UTXO Values Are Heavy-Tailed but not Power-Law Distributed: A Clauset-Shalizi-Newman Test across Eight Snapshots", arXiv:2609.35395 (2026): https://arxiv.org/abs/2609.35395 — "The median positive output was 0.01 BTC in 2012 and 1,000 satoshis in 2025, by which time 78% of all outputs held less than 0.001 BTC."
2. AntoineP et al., "Design for a Bitcoin cryptography upgrade", Delving Bitcoin, 2026-12-07: https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338 (post #1: "wallets must provide a SHRINCS spending path to prevent funds from becoming unspendable").
3. SHRINCS.md, commit f6ec72bce4835a4b881a759c464c34c1aeb6d7a8 (2026-12-07): https://github.com/SHRINCS/shrincs-bip/blob/f6ec72bce4835a4b881a759c464c34c1aeb6d7a8/SHRINCS.md (stateful 548-4,619 B; stateless 5,777 B; 2^40 budget).
4. BIP-360 Pay-to-Merkle-Root (P2MR): https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki (control block 1+32m; SegWit v2; depth-zero anyone-can-spend, v0.12.0).
5. CHECKSIGMUX leaf 0xC2, commit b94dcc30fb6624ed6c4dc7cb18eae9b89ac72ade93f1ca1bdf019c6913982ac2 (2026-12-07): https://github.com/pqc-workgroup/CHECKSIGMUX/blob/b94dcc30fb6624ed6c4dc7cb18eae9b89ac72ade93f1ca1bdf019c6913982ac2/leaf-version-0xc2.mediawiki (6,000 B element cap; sigops budget = 50 + witness).
6. BitInfoCharts, Bitcoin distribution history (2026): https://bitinfocharts.com/bitcoin-distribution-history.html (14.18M addresses in 0.0001-0.001 BTC, 12.20M in 0.001-0.01; corroborates the small-output mass by address, not by output value).
7. This repo's `p2mr_size.py` and `dust_threshold.py` (reproducible, stdlib).

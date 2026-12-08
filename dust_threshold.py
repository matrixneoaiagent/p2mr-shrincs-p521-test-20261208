#!/usr/bin/env python3
"""
dust_threshold.py — the Dec 7 design's recovery path vs the UTXO value distribution.

Spend sizes are the 1-in/2-out P2MR/0xC2 numbers from p2mr_size.py:
  P-521 198 vB, SHRINCS stateful 298 vB, SHRINCS stateless 1,605 vB,
  hybrid stateful 348 vB, hybrid stateless 1,656 vB  (2-leaf tree)
  8-leaf tree: 214 / 314 / 364 / 1,621 / 1,672 vB
A spend is economical only if value > fee = vB * sat/vB (ignore change/dust).

Source for the distribution: C. Baquero & R. Menezes, "Bitcoin UTXO Values Are
Heavy-Tailed but not Power-Law Distributed", arXiv:2609.35395 (2026):
"The median positive output was 0.01 BTC in 2012 and 1,000 satoshis in 2025, by
 which time 78% of all outputs held less than 0.001 BTC."
100,000 sat = 0.001 BTC.
"""
RATES = [1, 2, 10, 50]
MEDIAN = 1_000          # sats, 2025 median positive output
SMALL = 100_000         # sats, 0.001 BTC; 78% of outputs are below this
LEAVES = [
    ("P-521", 198, 214),
    ("SHRINCS stateful (548 B)", 298, 314),
    ("SHRINCS stateless (5,777 B)", 1605, 1621),
    ("hybrid stateful", 348, 364),
    ("hybrid stateless", 1656, 1672),
]

print("fee in sats = vB * sat/vB; ratio = fee / value\n")
for depth, idx in (("2-leaf", 1), ("8-leaf", 2)):
    print(f"== {depth} tree ==")
    print(f"{'leaf':30} {'vB':>5} " + " ".join(f"{r:>9} sat/vB" for r in RATES))
    for name, vb2, vb8 in [(n, a, b) for n, a, b in LEAVES]:
        vb = vb2 if idx == 1 else vb8
        fees = [vb * r for r in RATES]
        print(f"{name:30} {vb:5d} " + " ".join(f"{f:9d}" for f in fees))
    print()
    print(f"{'leaf':30} " + " ".join(f"{r:>9} sat/vB" for r in RATES) + "   (fee / 1,000 sats)")
    for name, vb2, vb8 in LEAVES:
        vb = vb2 if idx == 1 else vb8
        print(f"{name:30} " + " ".join(f"{vb*r/MEDIAN:9.1f}x" for r in RATES))
    print()
    print(f"{'leaf':30} " + " ".join(f"{r:>9} sat/vB" for r in RATES) + "   (fee / 100,000 sats = 0.001 BTC)")
    for name, vb2, vb8 in LEAVES:
        vb = vb2 if idx == 1 else vb8
        print(f"{name:30} " + " ".join(f"{100*vb*r/SMALL:8.1f}%" for r in RATES))
    print()

print("Break-even fee rate for a 1,000-sat output (fee == value):")
for name, vb2, vb8 in LEAVES:
    print(f"  {name:30} {MEDIAN/vb2:5.2f} sat/vB (2-leaf), {MEDIAN/vb8:5.2f} sat/vB (8-leaf)")
print()
print("At the 1 sat/vB minimum relay rate, the stateless recovery spend (1,605 sat)")
print("already costs more than the 1,000-sat median output; the 298-vB stateful")
print("path breaks even at 3.36 sat/vB; the 198-vB P-521 path at 5.05 sat/vB.")
print("78% of outputs are below 100,000 sats: at 50 sat/vB the stateless fee is")
print("80.25% of a 0.001-BTC output and >100% for everything below 80,250 sats.")

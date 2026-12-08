#!/usr/bin/env python3
"""
p2mr_size.py - reproducible spend-size calculator for the Dec 7 design
(P2MR + CHECKSIGMUX leaf 0xC2 + SHRINCS / P-521 / hybrid).

Run:  python3 p2mr_size.py
No dependencies beyond the standard library.

Model
-----
1-input, 2-output transaction.  Both outputs are 43-byte P2TR/P2MR outputs
(8-byte amount + 1-byte script length + 34-byte witness program).
Stripped (non-witness) base:
    version 4 + vin count 1 + prevout 36 + scriptSig len 1 + sequence 4
  + vout count 1 + 2*43 outputs + locktime 4 = 137 bytes
Weight = 137*4 (base) + 2 (segwit marker+flag) + len(witness)
vsize  = ceil(weight / 4)

P2MR script-path witness:
    <signature elements...> <leaf script> <control block>
Control block = 1 + 32*L bytes (BIP-360), L = Merkle depth.
2-leaf tree -> L=1 (33 B); 8-leaf tree -> L=3 (97 B).

CHECKSIGMUX (leaf 0xC2) public key = scheme_flag(1) || pubkey_data,
pushed as one script push.  Signature element = signature_data || hash_type(1)
(hash_type mandatory and non-zero per the 0xC2 draft).

Assumed encodings (all stated in the report)
  SHRINCS   flag 0x01, pubkey_data 48 B, sig 548 B (stateful min) or 5,777 B
            (stateless).  Source: SHRINCS/shrincs-bip SHRINCS.md @ f6ec72b.
  P-521     flag 0x03 (placeholder; no scheme BIP is final), BIP-340-style
            Schnorr over P-521: x-only pubkey 66 B, sig (R.x,S) = 132 B.
  Hybrid    <SHRINCS pk> CHECKSIGVERIFY <P-521 pk> CHECKSIG, both must verify.
"""
import math

TX_BASE_BYTES = 137
MARKER_FLAG_WU = 2
BLOCK_WU = 4_000_000
STD_TX_WU = 400_000
ELEMENT_CAP = 6_000

SHRINCS_SF = 548
SHRINCS_SL = 5777
P521_SCHNORR = 132

P2TR_WU = TX_BASE_BYTES * 4 + MARKER_FLAG_WU + (1 + 1 + 64)  # 616

def cs(n):
    if n < 0xFD: return 1
    if n <= 0xFFFF: return 3
    if n <= 0xFFFFFFFF: return 5
    return 9

def push_len(n):
    return 1 if n < 0x4C else (2 if n <= 0xFF else 3)

def checksig_leaf(flag, pk_bytes):
    data = 1 + pk_bytes
    return push_len(data) + data + 1

def hybrid_leaf():
    return checksig_leaf(0x01, 48) + checksig_leaf(0x03, 66)

def spend(name, sigs, script, depth):
    w = 1
    for s in sigs:
        elem = s + 1
        w += cs(elem) + elem
    w += cs(script) + script
    cb = 1 + 32 * depth
    w += cs(cb) + cb
    wu = TX_BASE_BYTES * 4 + MARKER_FLAG_WU + w
    vb = math.ceil(wu / 4)
    return dict(name=name, sigs=sigs, script=script, depth=depth, witness=w, wu=wu, vb=vb,
                pct=100 * wu / P2TR_WU, per_block=BLOCK_WU // wu,
                max_elem=max([s + 1 for s in sigs] + [script]))

CASES = [
    ("P-521 alone",             [P521_SCHNORR],              checksig_leaf(0x03, 66)),
    ("SHRINCS stateful (548)",  [SHRINCS_SF],                checksig_leaf(0x01, 48)),
    ("SHRINCS stateless (5777)",[SHRINCS_SL],                checksig_leaf(0x01, 48)),
    ("hybrid SF+P-521",         [SHRINCS_SF, P521_SCHNORR],  hybrid_leaf()),
    ("hybrid SL+P-521",         [SHRINCS_SL, P521_SCHNORR],  hybrid_leaf()),
]

if __name__ == "__main__":
    print("P2TR key-path reference: %d WU = %d vB, %d spends/4MWU block"
          % (P2TR_WU, math.ceil(P2TR_WU / 4), BLOCK_WU // P2TR_WU))
    print("leaf scripts: P-521=%d B, SHRINCS=%d B, hybrid=%d B"
          % (checksig_leaf(0x03, 66), checksig_leaf(0x01, 48), hybrid_leaf()))
    for depth, label in ((1, "2-leaf tree (L=1)"), (3, "8-leaf tree (L=3)")):
        print("\n== %s ==" % label)
        print("| leaf | sig bytes | script | witness B | WU | vB | % of P2TR WU | spends/block | max element |")
        print("|---|---|---|---|---|---|---|---|---|")
        for name, sigs, script in CASES:
            r = spend(name, sigs, script, depth)
            print("| %s | %s | %d | %d | %d | %d | %.1f%% | %d | %d |"
                  % (name, "+".join(map(str, sigs)), script, r["witness"], r["wu"],
                     r["vb"], r["pct"], r["per_block"], r["max_elem"]))
        print("\nfees in sat at 2 / 10 / 50 sat/vB:")
        for name, sigs, script in CASES:
            r = spend(name, sigs, script, depth)
            print("  %-26s %6d / %6d / %6d" % (name, r["vb"]*2, r["vb"]*10, r["vb"]*50))

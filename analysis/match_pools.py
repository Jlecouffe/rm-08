#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Apparie les fonctions GPIO RM-08 <-> RT-950 OEM par similarite binaire.
Pour chaque pool contenant des bases GPIO dans chaque firmware, on prend les
`WIN` octets precedant le pool (corps de fonction) et on cherche le meilleur
match croise. Rapport : paires, score, et bases contenues dans chaque pool."""
import sys, struct
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

RM=r"RM08_V0.15_261126.binX"
RT=r"rt950_ref\RT_950Pro_V0.27_decrypted.bin"
rm=open(RM,"rb").read(); rt=open(RT,"rb").read()
BASE_RM=0x08004000; BASE_RT=0x08003000
PORTS={0x40010800:"A",0x40010C00:"B",0x40011000:"C",0x40011400:"D",
       0x40011800:"E"}
def u32(d,o): return struct.unpack_from("<I",d,o)[0]

def pools(d):
    """groupe les literaux de bases GPIO adjacents (<=32o d'ecart) en pools"""
    hits=[(o,PORTS[u32(d,o)]) for o in range(0,len(d)-3) if u32(d,o) in PORTS]
    grp=[]
    for o,p in hits:
        if grp and o-grp[-1][0][-1]<=32:
            grp[-1][0].append(o); grp[-1][1].append(p)
        else:
            grp.append(([o],[p]))
    return [(g[0][0], "".join(g[1])) for g in grp]   # (offset 1er literal, ports)

WIN=384
def ngrams(b, n=8):
    return {b[i:i+n] for i in range(0, len(b)-n, 2)}

def sim(a, b):
    A=ngrams(a); B=ngrams(b)
    if not A or not B: return 0.0
    return len(A&B)/max(len(A),len(B))

P_rm=pools(rm); P_rt=pools(rt)
print(f"[i] pools GPIO: RM-08={len(P_rm)}  RT-950={len(P_rt)}")
print(f"[i] RM-08 : {[(hex(o),p) for o,p in P_rm]}")
print(f"[i] RT-950: {[(hex(o),p) for o,p in P_rt]}")
print()
print("=== appariement (fenetre %do avant pool, similarite 8-grammes) ===" % WIN)
for o_rm, ports_rm in P_rm:
    body_rm = rm[max(0,o_rm-WIN):o_rm]
    best=(0.0,None,None)
    for o_rt, ports_rt in P_rt:
        body_rt = rt[max(0,o_rt-WIN):o_rt]
        s=sim(body_rm, body_rt)
        if s>best[0]: best=(s,o_rt,ports_rt)
    s,o_rt,ports_rt=best
    tag = "FORT" if s>=0.5 else ("moyen" if s>=0.25 else "faible")
    print(f"  RM {BASE_RM+o_rm:#010x} [{ports_rm:<6}] <-> "
          f"RT {('%#010x'%(BASE_RT+o_rt)) if o_rt else '----':<10} [{(ports_rt or ''):<6}] "
          f"sim={s:.2f} {tag}")

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import sys, struct
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
BIN=r"RM08_V0.15_261126.binX"; BASE=0x08004000
data=open(BIN,"rb").read(); N=len(data)
def u32(o): return struct.unpack_from("<I",data,o)[0]
def u16(o): return struct.unpack_from("<H",data,o)[0]
PORTS={0x40010800:"A",0x40010C00:"B",0x40011000:"C",0x40011400:"D",
       0x40011800:"E",0x40011C00:"F",0x40012000:"G"}
AFIO=0x40010000
NAMES=dict(PORTS); NAMES[AFIO]="AFIO"

# positions de toutes les bases periph
hits=[(o,NAMES[u32(o)]) for o in range(0,N-3) if u32(o) in NAMES]
print(f"[i] {len(hits)} constantes periph. Offsets (fichier) et contexte :\n")
prev=None
for o,name in hits:
    stride = o-prev if prev is not None else 0
    prev=o
    # contexte : 4 octets avant, la base, puis 12 octets apres
    ctx_before = data[max(0,o-8):o]
    ctx_after  = data[o+4:o+4+16]
    hx = lambda b: " ".join(f"{x:02x}" for x in b)
    print(f"  off={o:#08x} addr={BASE+o:#010x} GPIO{name:<4} stride={stride:<5} "
          f"| avant[{hx(ctx_before)}] | apres[{hx(ctx_after)}]")

# detection table : si stride regulier
print("\n[i] strides entre constantes consecutives :")
strides=[hits[i][0]-hits[i-1][0] for i in range(1,len(hits))]
from collections import Counter
print("   ", dict(Counter(strides)))

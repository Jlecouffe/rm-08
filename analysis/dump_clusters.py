#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Dump structure des clusters de bases GPIO (tables d'init presumees).
Annote chaque mot 32 bits : base GPIO, pointeur RAM, pointeur flash, ou
petite valeur (masque/mode probable)."""
import sys, struct
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
BIN=r"RM08_V0.15_261126.binX"; BASE=0x08004000
data=open(BIN,"rb").read(); N=len(data)
def u32(o): return struct.unpack_from("<I",data,o)[0]
def u16(o): return struct.unpack_from("<H",data,o)[0]
PORTS={0x40010800:"GPIOA",0x40010C00:"GPIOB",0x40011000:"GPIOC",
       0x40011400:"GPIOD",0x40011800:"GPIOE",0x40010000:"AFIO"}

def classify(v):
    if v in PORTS: return f"<<{PORTS[v]}>>"
    if 0x40000000<=v<0x40030000: return f"periph {v:#010x}"
    if 0x20000000<=v<0x20018000: return f"RAM {v:#010x}"
    if 0x08004000<=v<0x08070000: return f"flash-> {v:#010x}"
    if v<0x10000: return f"imm {v:#x} ({v})"
    # peut etre 2x16 : masque+mode
    lo,hi=v&0xFFFF,(v>>16)&0xFFFF
    return f"val {v:#010x}  (lo={lo:#06x} hi={hi:#06x})"

# clusters avec E et/ou B (ports PA/RF). offsets fichier reperes plus tot.
clusters = [0x6864, 0x166b4, 0x1a228, 0x1fc20, 0x21b98, 0x23c20]
for c in clusters:
    print(f"\n========== cluster @ fichier {c:#08x} / addr {BASE+c:#010x} ==========")
    start=(c-32)& ~3
    for o in range(start, c+64, 4):
        tag = "  <-- ici" if o==c else ""
        print(f"  {BASE+o:#010x} ({o:#07x}): {data[o:o+4].hex()}  {classify(u32(o))}{tag}")

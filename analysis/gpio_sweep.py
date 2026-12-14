#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import sys, struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

BIN=r"RM08_V0.15_261126.binX"; BASE=0x08004000
data=open(BIN,"rb").read(); N=len(data)
def u32(o): return struct.unpack_from("<I",data,o)[0]

PORTS={0x40010800:"A",0x40010C00:"B",0x40011000:"C",0x40011400:"D",
       0x40011800:"E",0x40011C00:"F",0x40012000:"G"}
AFIO=0x40010000;
PERIPH=dict(PORTS); PERIPH[AFIO]="AFIO"
for b in range(0x40021000,0x40021400,4): pass

md=Cs(CS_ARCH_ARM, CS_MODE_THUMB|CS_MODE_LITTLE_ENDIAN); md.detail=True

# toutes les positions d'un literal == base periph
litset={}
for o in range(0,N-3):
    v=u32(o)
    if v in PERIPH: litset.setdefault(BASE+o, PERIPH[v])

# balayage global : tout ldr-literal visant un de ces pools
hits=[]
for a in range(0,N-3,2):
    try: ins=next(md.disasm(data[a:a+4],BASE+a,1),None)
    except StopIteration: ins=None
    except Exception: ins=None
    if ins is None or ins.id==0: continue
    if not ins.mnemonic.startswith("ldr"): continue
    if "pc" not in ins.op_str: continue
    for op in ins.operands:
        if op.type==ARM_OP_MEM and op.mem.base==ARM_REG_PC:
            pc=(ins.address+4)&~3; tgt=pc+op.mem.disp
            if tgt in litset:
                reg=ins.reg_name(ins.operands[0].reg)
                hits.append((ins.address, reg, litset[tgt], ins.mnemonic, ins.op_str))

print(f"[i] literaux periph distincts : {len(set(litset))}  positions : {len(litset)}")
print(f"[i] LDR-literal visant une base periph : {len(hits)}")
from collections import Counter
print("    par port :", dict(Counter(h[2] for h in hits)))
for h in hits[:40]:
    print(f"    {h[0]:#010x} {h[3]:<6} {h[4]:<22} -> GPIO{h[2]}")

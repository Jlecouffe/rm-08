#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Disasm avant depuis une ancre sure (adresse d'instruction validee).
Annote : ldr literal (valeur resolue), adr (cible), str/ldr [reg,#off] avec
nom de registre GPIO si l'offset correspond, immediats = masques de broches."""
import sys, struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
BIN=r"RM08_V0.15_261126.binX"; BASE=0x08004000
data=open(BIN,"rb").read(); N=len(data)
def u32(o): return struct.unpack_from("<I",data,o)[0]
md=Cs(CS_ARCH_ARM, CS_MODE_THUMB|CS_MODE_LITTLE_ENDIAN); md.detail=False
REG={0:"CRL",4:"CRH",8:"IDR",0xC:"ODR",0x10:"BSRR",0x14:"BRR",0x18:"LCKR"}
PORTS={0x40010800:"GPIOA",0x40010C00:"GPIOB",0x40011000:"GPIOC",
       0x40011400:"GPIOD",0x40011800:"GPIOE"}

anchor=int(sys.argv[1],0); count=int(sys.argv[2]) if len(sys.argv)>2 else 90
a=anchor-BASE
print(f"=== disasm depuis {anchor:#010x} ===")
for _ in range(count):
    if a>=N-4: break
    ins=next(md.disasm(data[a:a+4],BASE+a,1),None)
    if ins is None:
        print(f"  {BASE+a:#010x}  ???? {data[a:a+4].hex()}")
        a+=2; continue
    note=""
    s=f"{ins.mnemonic} {ins.op_str}"
    # resoudre ldr rX,[pc,#imm]
    if ins.mnemonic.startswith("ldr") and "[pc" in ins.op_str:
        try:
            imm=int(ins.op_str.split("#")[1].rstrip("]"),0)
            tgt=((ins.address+4)&~3)+imm; fo=tgt-BASE
            if 0<=fo<N-3:
                v=u32(fo)
                note=f"; ={v:#010x}"+(" <"+PORTS[v]+">" if v in PORTS else "")
        except Exception: pass
    if ins.mnemonic=="adr":
        try:
            imm=int(ins.op_str.split("#")[1],0)
            tgt=((ins.address+4)&~3)+imm
            note=f"; -> {tgt:#010x}"
        except Exception: pass
    print(f"  {ins.address:#010x}  {data[a:a+ins.size].hex():<8}  {s:<36}{note}")
    a+=ins.size

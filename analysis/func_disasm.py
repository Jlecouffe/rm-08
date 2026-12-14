#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Desassemble la zone de code avant un literal pool donne, en cherchant
le debut de fonction (prologue push) puis disasm lineaire jusqu'au pool."""
import sys, struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
BIN=r"RM08_V0.15_261126.binX"; BASE=0x08004000
data=open(BIN,"rb").read()
def u32(o): return struct.unpack_from("<I",data,o)[0]
md=Cs(CS_ARCH_ARM, CS_MODE_THUMB|CS_MODE_LITTLE_ENDIAN); md.detail=False

pool_off = int(sys.argv[1],0) if len(sys.argv)>1 else 0x6864
back     = int(sys.argv[2],0) if len(sys.argv)>2 else 0x300

# chercher des prologues push en remontant
start = max(0, pool_off - back)
cands=[]
for a in range(start, pool_off, 2):
    h=struct.unpack_from("<H",data,a)[0]
    if (h & 0xFE00) == 0xB400 or h in (0xB510,0xB570,0xB5F0,0xB500,0xB530):  # push
        cands.append(a)
    if h==0xE92D:  # push.w premier demi-mot... en LE c'est 2D E9
        pass
for a in range(start, pool_off, 2):
    if data[a]==0x2d and data[a+1]==0xe9: cands.append(a)
cands=sorted(set(cands))
print(f"[i] prologues candidats avant pool {BASE+pool_off:#010x} : "
      f"{[hex(BASE+c) for c in cands[-6:]]}")

# disasm depuis le premier candidat "plausible" (le plus ancien dans la fenetre)
if not cands: sys.exit("aucun prologue trouve")
a0=cands[0]
print(f"[i] disasm depuis {BASE+a0:#010x} jusqu'au pool {BASE+pool_off:#010x}:\n")
a=a0
while a < pool_off+4:
    ins=next(md.disasm(data[a:a+4],BASE+a,1),None)
    if ins is None:
        print(f"  {BASE+a:#010x}  ??  {data[a:a+2].hex()}"); a+=2; continue
    b=data[a:a+ins.size].hex()
    print(f"  {ins.address:#010x}  {b:<8}  {ins.mnemonic:<8} {ins.op_str}")
    a+=ins.size

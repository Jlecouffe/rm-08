#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Qui reference les pools contenant les bases GPIO ?
   1) ADR (thumb16 add rd,pc,#imm ; thumb2 adr.w) visant pool +/- 16 octets
   2) literal flash 0x08xxxxxx pointant dans pool +/- 16 octets
"""
import sys, struct
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
BIN=r"RM08_V0.15_261126.binX"; BASE=0x08004000
data=open(BIN,"rb").read(); N=len(data)
def u16(o): return struct.unpack_from("<H",data,o)[0]
def u32(o): return struct.unpack_from("<I",data,o)[0]
PORTS={0x40010800:"A",0x40010C00:"B",0x40011000:"C",0x40011400:"D",
       0x40011800:"E"}
pools=[(o,PORTS[u32(o)]) for o in range(0,N-3) if u32(o) in PORTS]
pooladdrs={}
for o,p in pools:
    for d in range(-16,17,4):
        pooladdrs.setdefault(BASE+o+d, []).append((BASE+o,p))

# --- 1) ADR thumb16 : 0xA000|rd<<8|imm8  (add rd, pc, #imm8*4)
print("=== ADR 16-bit visant un pool GPIO (+/-16o) ===")
n=0
for a in range(0,N-1,2):
    h=u16(a)
    if (h>>11)==0b10100:  # ADR
        imm=(h&0xFF)*4; rd=(h>>8)&7
        tgt=((BASE+a+4)&~3)+imm
        if tgt in pooladdrs:
            for pa,p in pooladdrs[tgt]:
                print(f"  {BASE+a:#010x} adr r{rd}, ={tgt:#010x} -> pool GPIO{p} @{pa:#010x}")
                n+=1
print(f"  total {n}")

# --- 1b) ADR.W thumb2 : F20F / F2AF (add rd, pc, #imm12 / sub)
print("=== ADR.W 32-bit visant un pool GPIO ===")
n=0
for a in range(0,N-3,2):
    h1=u16(a)
    if h1 in (0xF20F,0xF2AF, 0xF60F):  # add/sub rd,pc,imm12 variantes
        h2=u16(a+2)
        imm = ((h1>>10)&1)<<11 | ((h2>>12)&7)<<8 | (h2&0xFF)
        rd=(h2>>8)&0xF
        pc=(BASE+a+4)&~3
        tgt = pc - imm if h1==0xF2AF else pc + imm
        if tgt in pooladdrs:
            for pa,p in pooladdrs[tgt]:
                print(f"  {BASE+a:#010x} adr.w r{rd}, ={tgt:#010x} -> pool GPIO{p} @{pa:#010x}")
                n+=1
print(f"  total {n}")

# --- 2) pointeur flash vers pool
print("=== literal flash 0x08xxxxxx pointant dans un pool GPIO (+/-16o) ===")
n=0
for o in range(0,N-3,4):
    v=u32(o)
    if 0x08004000<=v<0x08070000 and v in pooladdrs:
        for pa,p in pooladdrs[v]:
            print(f"  literal @{BASE+o:#010x} = {v:#010x} -> pool GPIO{p} @{pa:#010x}")
            n+=1
            if n>40: break
    if n>40: break
print(f"  total {n}")

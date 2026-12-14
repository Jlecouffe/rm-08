#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Trace d'exECUTION reelle du boot RM-08 : montre ou va vraiment le CPU."""
import struct, sys, collections
from unicorn import *
from unicorn.arm_const import *
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

fw=bytearray(open(r"RM08_V0.15_261126.binX","rb").read())
# patch sbfx(0xf74X)->ubfx(0xf34X) dans l'image flash chargee (contourne lacune Unicorn)
np=0
for i in range(len(fw)-1):
    if (fw[i]&0xF0)==0x40 and fw[i+1]==0xf7:
        fw[i+1]=0xf3; np+=1
print(f"[i] sbfx->ubfx patchs: {np}")

md=Cs(CS_ARCH_ARM, CS_MODE_THUMB)
uc=Uc(UC_ARCH_ARM, UC_MODE_THUMB|UC_MODE_MCLASS)
try: uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_M4)
except: pass
uc.mem_map(0x08000000,0x80000); uc.mem_write(0x08004000,bytes(fw))
uc.mem_map(0x20000000,0x20000); uc.mem_write(0x20000000,b"\x00"*0x20000)
PORTS={0x40010800:"A",0x40010C00:"B",0x40011000:"C",0x40011400:"D",0x40011800:"E"}
peri={}
def rp(u,o,s,d): return peri.get(0x40000000+o,0xFFFFFFFF)
gpio_w=[]
def wp(u,o,s,v,d):
    a=0x40000000+o; peri[a]=v
    for pb,pn in PORTS.items():
        if pb<=a<pb+0x1c: gpio_w.append((pn,a-pb,v))
uc.mmio_map(0x40000000,0x10000000,rp,None,wp,None)
uc.mem_map(0xE000E000,0x2000); uc.mem_write(0xE000ED88,struct.pack("<I",0x00F00000))
uc.mmio_map(0xE0000000,0xE000E000-0xE0000000,lambda u,o,s,d:0,None,lambda u,o,s,v,d:None,None)
uc.mmio_map(0xE0010000,0xE0000000+0x10000000-0xE0010000,lambda u,o,s,d:0,None,lambda u,o,s,v,d:None,None)

sp=struct.unpack_from("<I",fw,0)[0]; reset=struct.unpack_from("<I",fw,4)[0]
uc.reg_write(UC_ARM_REG_SP,sp)
trace=[]; n={"c":0}
def hk(u,addr,size,d):
    if n["c"]<80:
        b=u.mem_read(addr,size)
        ins=next(md.disasm(bytes(b),addr,1),None)
        trace.append((addr,ins.mnemonic+" "+ins.op_str if ins else "??", bytes(b).hex()))
    n["c"]+=1
    if n["c"]>400000: u.emu_stop()
uc.hook_add(UC_HOOK_CODE,hk)
def un(u,a,ad,s,v,d):
    try: u.mem_map(ad&~0xFFF,0x1000); return True
    except: return False
uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED|UC_HOOK_MEM_WRITE_UNMAPPED|UC_HOOK_MEM_FETCH_UNMAPPED,un)
try:
    uc.emu_start(reset|1,0x08080000,count=0)
    print(f"[i] arret normal apres {n['c']} instr")
except UcError as e:
    print(f"[!] {e} @PC={uc.reg_read(UC_ARM_REG_PC):#010x} apres {n['c']} instr")
print(f"[i] ecritures GPIO: {len(gpio_w)}")
print("\n=== TRACE (80 premieres instr) ===")
for a,m,b in trace:
    print(f"  {a:#010x}  {b:<8}  {m}")
if gpio_w:
    print("\n=== GPIO writes ===")
    for pn,off,v in gpio_w[:40]: print(f"  GPIO{pn} +{off:#x} = {v:#010x}")

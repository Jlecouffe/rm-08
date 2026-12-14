#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Emulation boot RM-08 (AT32F403A, Cortex-M4) -> capture config GPIO.
MCLASS + modele M4 ; hook instruction-invalide emule sbfx (lacune Unicorn)
et saute le VFP non essentiel. Journalise les ecritures 0x40010000-0x40012000."""
import struct, sys, collections
from unicorn import *
from unicorn.arm_const import *
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from capstone.arm import ARM_OP_REG, ARM_OP_IMM
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

BIN=r"RM08_V0.15_261126.binX"
fw=open(BIN,"rb").read()
FLASH=0x08000000; APP=0x08004000; RAM=0x20000000; RAMSZ=0x20000
PERI=0x40000000; PERISZ=0x10000000
PORTS={0x40010800:"A",0x40010C00:"B",0x40011000:"C",0x40011400:"D",0x40011800:"E"}

md=Cs(CS_ARCH_ARM, CS_MODE_THUMB); md.detail=True
REGMAP={f"r{i}":getattr(__import__('unicorn.arm_const',fromlist=['x']),f"UC_ARM_REG_R{i}") for i in range(13)}
REGMAP["sb"]=UC_ARM_REG_R9; REGMAP["sl"]=UC_ARM_REG_R10; REGMAP["fp"]=UC_ARM_REG_R11
REGMAP["ip"]=UC_ARM_REG_R12; REGMAP["lr"]=UC_ARM_REG_LR; REGMAP["sp"]=UC_ARM_REG_SP

uc=Uc(UC_ARCH_ARM, UC_MODE_THUMB|UC_MODE_MCLASS)
try: uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_M4)
except Exception as e: print("[!] model:",e)
uc.mem_map(FLASH,0x80000); uc.mem_write(APP,fw)
uc.mem_map(RAM,RAMSZ); uc.mem_write(RAM,b"\x00"*RAMSZ)

peri_state={}; writes=[]
def rd_peri(u,off,sz,d):
    a=PERI+off
    return peri_state.get(a,0xFFFFFFFF)
def wr_peri(u,off,sz,value,d):
    a=PERI+off; peri_state[a]=value
    for pb,pn in PORTS.items():
        if pb<=a<pb+0x1c:
            writes.append((len(writes),pn,a-pb,value)); return
uc.mmio_map(PERI,PERISZ,rd_peri,None,wr_peri,None)
uc.mem_map(0xE000E000,0x2000); uc.mem_write(0xE000E000,b"\x00"*0x2000)
uc.mem_write(0xE000ED88,struct.pack("<I",0x00F00000))
uc.mmio_map(0xE0000000,0xE000E000-0xE0000000, lambda u,o,s,d:0,None,lambda u,o,s,v,d:None,None)
uc.mmio_map(0xE0010000,0xE0000000+0x10000000-0xE0010000, lambda u,o,s,d:0,None,lambda u,o,s,v,d:None,None)

sp=struct.unpack_from("<I",fw,0)[0]; reset=struct.unpack_from("<I",fw,4)[0]
print(f"[i] SP={sp:#010x} reset={reset:#010x}")
uc.reg_write(UC_ARM_REG_SP,sp)

skipped=collections.Counter()
def hook_invalid(u, ud):
    pc=u.reg_read(UC_ARM_REG_PC)
    code=u.mem_read(pc,4)
    ins=next(md.disasm(bytes(code),pc,1),None)
    if ins is None:
        skipped["undecodable"]+=1; return False
    m=ins.mnemonic
    if m=="sbfx":
        ops=ins.operands
        rd=ins.reg_name(ops[0].reg); rn=ins.reg_name(ops[1].reg)
        lsb=ops[2].imm; width=ops[3].imm
        val=u.reg_read(REGMAP[rn])
        field=(val>>lsb)&((1<<width)-1)
        if field&(1<<(width-1)): field-=(1<<width)
        u.reg_write(REGMAP[rd], field & 0xFFFFFFFF)
        u.reg_write(UC_ARM_REG_PC, pc+ins.size)
        skipped["sbfx-emulated"]+=1
        return True
    if m.startswith("v") or m in ("vmrs","vmov"):   # VFP non essentiel au pinmap -> saute
        u.reg_write(UC_ARM_REG_PC, pc+ins.size); skipped[f"skip-{m}"]+=1; return True
    skipped[f"UNHANDLED-{m}"]+=1
    return False
uc.hook_add(UC_HOOK_INSN_INVALID, hook_invalid)

hits=collections.Counter(); state={"n":0}
STUCK=300000; MAXINS=6000000
SKIP_FUNCS={0x080254a8}   # SystemInit (data-like) -> retour immediat
def hook_code(u,address,size,ud):
    state["n"]+=1; hits[address]+=1
    if address in SKIP_FUNCS:
        u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR)|1); return
    if hits[address]>STUCK: u.emu_stop()
    elif state["n"]>MAXINS: u.emu_stop()
uc.hook_add(UC_HOOK_CODE,hook_code)
def hook_unmapped(u,access,address,size,value,ud):
    try: u.mem_map(address & ~0xFFF,0x1000); return True
    except: return False
uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED|UC_HOOK_MEM_WRITE_UNMAPPED|UC_HOOK_MEM_FETCH_UNMAPPED,hook_unmapped)

try:
    uc.emu_start(reset|1, FLASH+0x80000, count=0)
except UcError as e:
    print(f"[!] UcError: {e} @PC={uc.reg_read(UC_ARM_REG_PC):#010x} instr={state['n']}")
print(f"[i] instr executees={state['n']}  ecritures GPIO={len(writes)}  hook={dict(skipped)}")

def decode_nib(nib):
    mode=nib&3; cnf=(nib>>2)&3
    if mode==0: return {0:"IN-analog",1:"IN-float",2:"IN-pull",3:"?"}[cnf]
    typ={0:"OUT-PP",1:"OUT-OD",2:"AF-PP",3:"AF-OD"}[cnf]
    return typ
def crl_pins(val,crh):
    o=8 if crh else 0
    return [(o+i,(val>>(i*4))&0xF) for i in range(8) if (val>>(i*4))&0xF]
RT950={"A7":"BK_SCAN_LATCH","D1":"LCD_CS","D2":"LCD_RST",
 "B0":"RF_V3R_EN*","B1":"RF_V3T_EN*","B8":"AMP_EN*","B9":"PWR_LATCH",
 "C4":"BAND_RELAY*","C5":"BK_SCAN_EN","C6":"LCD_BL","C13":"LED_RED","C14":"LED_GREEN",
 "E1":"SPK_MUTE*","E4":"PA_ENABLE*","E7":"RF_U3T_EN*",
 "E12":"RF_U3R_EN*","E13":"RF_U6R_EN*","E14":"RF_SW3T_EN*"}
last={}; setb=collections.defaultdict(int); clrb=collections.defaultdict(int)
for seq,port,off,val in writes:
    if off in (0,4,0xC): last[(port,off)]=val
    if off==0x10: setb[port]|=val&0xFFFF; clrb[port]|=(val>>16)&0xFFFF
    if off==0x14: clrb[port]|=val&0xFFFF
print("\n======== CONFIG GPIO CAPTUREE PAR EMULATION ========")
for port in "ABCDE":
    pins={}
    for off in (0,4):
        if (port,off) in last:
            for pin,nib in crl_pins(last[(port,off)],off==4): pins[pin]=decode_nib(nib)
    allp=set(pins)|{b for b in range(16) if (setb[port]|clrb[port])>>b&1}
    if not allp: continue
    print(f"\n--- GPIO{port} ---")
    for pin in sorted(allp):
        key=f"{port}{pin}"; drv=""
        if setb[port]>>pin&1: drv+=" SET1"
        if clrb[port]>>pin&1: drv+=" CLR0"
        ann=RT950.get(key,""); crit=" <<<PA/RF" if ann.endswith("*") else ""
        print(f"   P{key:<4} {pins.get(pin,'(drive)'):<12}{drv:<10} RT950={ann}{crit}")

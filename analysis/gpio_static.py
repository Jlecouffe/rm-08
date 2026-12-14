#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Extraction statique du pinmap GPIO depuis le firmware RM-08 (.binX, en clair).
Methode : les bases de peripherique (GPIOx, AFIO, RCC) apparaissent comme
literaux (pc-relative pool). Pour chaque literal, on trouve le LDR qui le
charge, puis on decode vers l'avant les ecritures (CRL/CRH/BSRR/BRR/ODR) et
les masques immediats -> broches + role.
Aucune ecriture, lecture seule du fichier.
"""
import sys, struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN
from capstone.arm import ARM_OP_IMM, ARM_OP_REG, ARM_OP_MEM

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

BIN = r"RM08_V0.15_261126.binX"
BASE = 0x08004000

data = open(BIN, "rb").read()
N = len(data)
print(f"[i] {BIN}  {N} octets  base={BASE:#010x}")

# --- bases peripheriques connues (map STM32F1 / AT32F403A) ---
PORTS = {
    0x40010800: "A", 0x40010C00: "B", 0x40011000: "C",
    0x40011400: "D", 0x40011800: "E", 0x40011C00: "F", 0x40012000: "G",
}
AFIO = 0x40010000
RCC  = 0x40021000
PERIPH = dict(PORTS)
PERIPH[AFIO] = "AFIO"
PERIPH[RCC]  = "RCC"

# offsets registres GPIO
REG = {0x00:"CRL", 0x04:"CRH", 0x08:"IDR", 0x0C:"ODR",
       0x10:"BSRR", 0x14:"BRR", 0x18:"LCKR"}

# --- pinmap de reference RT-950 (verifie binaire par l'auteur du depot) ---
RT950 = {
 "A0":"ADC_VOX","A1":"ADC_BATT","A4":"DAC","A7":"BK_SCAN_LATCH",
 "A9":"BT_UART1_TX","A10":"BT_UART1_RX",
 "B0":"RF_V3R_EN*","B1":"RF_V3T_EN*","B3":"LCD_BL2","B4":"ENC_A","B5":"ENC_B",
 "B6":"SI4732_SCL","B7":"SI4732_SDA","B8":"AMP_EN*","B9":"PWR_LATCH",
 "B10":"GPS_UART3_TX","B11":"GPS_UART3_RX",
 "B12":"FLASH_CS","B13":"FLASH_SCK","B14":"FLASH_MISO","B15":"FLASH_MOSI",
 "C0":"KEY_COL0","C1":"KEY_COL1","C2":"KEY_COL2","C3":"KEY_COL3",
 "C4":"BAND_RELAY*","C5":"BK_SCAN_EN","C6":"LCD_BL","C10":"CPS_UART4_TX",
 "C11":"CPS_UART4_RX","C13":"LED_RED","C14":"LED_GREEN",
 "D0":"LCD_WR","D1":"LCD_CS","D2":"LCD_RST","D3":"LCD_DC",
 "D4":"KEY_ROW0","D5":"KEY_ROW1","D6":"KEY_ROW2","D7":"KEY_ROW3",
 "D8":"LCD_D0","D9":"LCD_D1","D10":"LCD_D2","D11":"LCD_D3",
 "D12":"LCD_D4","D13":"LCD_D5","D14":"LCD_D6","D15":"LCD_D7",
 "E1":"SPK_MUTE*","E2":"PTT2(in)","E3":"PTT(in)","E4":"PA_ENABLE*",
 "E6":"EXT_PTT(in)","E7":"RF_U3T_EN*","E8":"BK4829_CS0","E10":"BK4829_SCK",
 "E11":"BK4829_SDA","E12":"RF_U3R_EN*","E13":"RF_U6R_EN*","E14":"RF_SW3T_EN*",
 "E15":"BK4829_CS1",
}
# * = critique ampli/RF (actif-bas), mauvaise polarite = destruction PA
PA_CRIT = {k for k,v in RT950.items() if v.endswith("*")}

md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
md.detail = True

def u32(off):
    return struct.unpack_from("<I", data, off)[0]

# 1) trouver tous les offsets fichier ou un u32 == une base periph
lit_hits = {}  # off_fichier -> base
for off in range(0, N-3, 2):   # pools souvent alignes 4, mais on scanne pas-2
    v = u32(off)
    if v in PERIPH:
        lit_hits[off] = v
print(f"[i] literaux = base periph trouves : {len(lit_hits)}")
from collections import Counter
c = Counter(PERIPH[v] for v in lit_hits.values())
print("    repartition :", dict(c))

# 2) pour chaque literal, chercher un LDR pc-relative qui le charge, dans la
#    fenetre [lit-1024 .. lit]. On decode une courte sequence Thumb a partir
#    de candidats d'alignement et on regarde si un ldr litteral vise ce pool.
def find_ldr_loads(lit_off):
    """retourne liste (instr_addr_fichier, reg) des LDR qui chargent ce pool"""
    res = []
    lit_addr = BASE + lit_off
    start = max(0, lit_off - 1024)
    # on essaie les deux alignements Thumb (offsets pairs)
    for a in range(start & ~1, lit_off, 2):
        try:
            insns = list(md.disasm(data[a:a+4], BASE + a, count=1))
        except Exception:
            continue
        if not insns:
            continue
        ins = insns[0]
        if ins.id == 0:  # invalide
            continue
        m = ins.mnemonic
        if m.startswith("ldr") and "[pc" in ins.op_str:
            # cible = align(pc+4,4) + imm
            pc = (ins.address + 4) & ~3
            # recuperer l'imm du mem operand
            for op in ins.operands:
                if op.type == ARM_OP_MEM and op.mem.base != 0:
                    tgt = pc + op.mem.disp
                    if tgt == lit_addr:
                        reg = ins.reg_name(ins.operands[0].reg)
                        res.append((a, reg))
    return res

# 3) decoder vers l'avant pour recuperer masques/offsets apres chaque LDR
def decode_forward(ldr_off, base_reg, base_val, limit=60):
    """suit base_reg ; retourne liste d'evenements (reg_gpio, offset, imm_val)"""
    events = []
    regvals = {base_reg: base_val}   # valeurs immediates connues
    imms = {}                         # reg -> derniere valeur immediate chargee
    a = ldr_off
    cnt = 0
    while cnt < limit and a < N-1:
        try:
            insns = list(md.disasm(data[a:a+4], BASE + a, count=1))
        except Exception:
            break
        if not insns or insns[0].id == 0:
            a += 2; cnt += 1; continue
        ins = insns[0]
        sz = ins.size
        m = ins.mnemonic
        ops = ins.operands
        # mov/movs/movw Rd, #imm
        if m in ("mov","movs","movw") and len(ops)==2 and ops[1].type==ARM_OP_IMM:
            imms[ins.reg_name(ops[0].reg)] = ops[1].imm
        # ldr Rd,=imm (literal) : valeur depuis le pool
        elif m.startswith("ldr") and "[pc" in ins.op_str:
            for op in ops:
                if op.type==ARM_OP_MEM:
                    pc=(ins.address+4)&~3; tgt=pc+op.mem.disp; fo=tgt-BASE
                    if 0<=fo<=N-4:
                        imms[ins.reg_name(ops[0].reg)] = u32(fo)
        # orr/orrs Rd, Rd, #imm  (accumulation de masque) - approx
        elif m in ("orr","orrs") and len(ops)>=2 and ops[-1].type==ARM_OP_IMM:
            rd=ins.reg_name(ops[0].reg); imms[rd]=imms.get(rd,0)|ops[-1].imm
        # str Rs, [base_reg, #off]
        elif m.startswith("str"):
            if len(ops)>=2 and ops[-1].type==ARM_OP_MEM:
                mem=ops[-1].mem
                bname=ins.reg_name(mem.base) if mem.base else None
                if bname==base_reg:
                    off=mem.disp
                    src=ins.reg_name(ops[0].reg)
                    val=imms.get(src)
                    events.append((off, val, ins.address, src))
        # si le base_reg est ecrase par autre chose -> stop
        if m in ("mov","movs","movw","ldr","add","sub") and len(ops)>=1:
            rd=ins.reg_name(ops[0].reg)
            if rd==base_reg and not (m.startswith("ldr") and "[pc" in ins.op_str and False):
                # base_reg reassigne : on arrete le suivi (sauf ldr qui l'a defini au depart)
                if a!=ldr_off:
                    break
        # fin de fonction probable
        if m in ("bx","pop") and "pc" in ins.op_str:
            break
        a += sz; cnt += 1
    return events

# 4) agreger par port : quelles broches, quel registre
from collections import defaultdict
port_bits = defaultdict(lambda: defaultdict(set))  # port -> pin -> set(reg)
bsrr_set  = defaultdict(set)  # port -> pins mis a 1 (BSRR bas) / set a 0 (BSRR haut/BRR)
bsrr_clr  = defaultdict(set)

def bits_of(mask):
    return [i for i in range(16) if mask & (1<<i)]

def crl_pins(val, is_crh):
    # chaque broche = 4 bits ; non-zero => configuree
    base_pin = 8 if is_crh else 0
    pins=[]
    for i in range(8):
        nib=(val>>(i*4))&0xF
        if nib!=0:
            pins.append((base_pin+i, nib))
    return pins

nloads=0
for lit_off, bval in sorted(lit_hits.items()):
    if bval not in PORTS:   # on ne decode en profondeur que les GPIO
        continue
    port = PORTS[bval]
    for ldr_off, reg in find_ldr_loads(lit_off):
        nloads+=1
        for off, val, iaddr, src in decode_forward(ldr_off, reg, bval):
            rname = REG.get(off, f"+{off:#x}")
            if off in (0x00,0x04) and val is not None:   # CRL/CRH
                for pin,nib in crl_pins(val, off==0x04):
                    port_bits[port][pin].add(rname)
            elif off in (0x10,) and val is not None:     # BSRR
                for b in bits_of(val & 0xFFFF): bsrr_set[port].add(b)
                for b in bits_of((val>>16)&0xFFFF): bsrr_clr[port].add(b)
            elif off in (0x14,) and val is not None:     # BRR
                for b in bits_of(val & 0xFFFF): bsrr_clr[port].add(b)
            elif off in (0x0C,) and val is not None:     # ODR direct
                for b in bits_of(val & 0xFFFF): port_bits[port][b].add("ODR")

print(f"[i] LDR de base GPIO decodes : {nloads}")
print()
print("================ BROCHES GPIO VUES DANS LE FIRMWARE RM-08 ================")
allpins=set()
for port in "ABCDEFG":
    pins=port_bits.get(port,{})
    extra=bsrr_set.get(port,set())|bsrr_clr.get(port,set())
    for b in extra: pins.setdefault(b,set()).add("BSRR/BRR")
    if not pins: continue
    print(f"\n--- GPIO{port} ---")
    for pin in sorted(pins):
        key=f"{port}{pin}"
        allpins.add(key)
        name=RT950.get(key,"?")
        crit=" <<< PA/RF CRITIQUE" if key in PA_CRIT else ""
        regs=",".join(sorted(pins[pin]))
        drv=""
        if pin in bsrr_set.get(port,set()): drv+=" SET1"
        if pin in bsrr_clr.get(port,set()): drv+=" CLR0"
        print(f"   P{key:<4} [{regs:<14}]{drv:<10}  RT950={name}{crit}")

print("\n================ CONTROLE : broches PA/RF critiques attendues ================")
for key in sorted(PA_CRIT):
    seen = key in allpins
    tag = "VUE dans le fw" if seen else "NON vue (fw partage 42.8% - peut etre config ailleurs/differemment)"
    print(f"   P{key:<4} {RT950[key]:<14} -> {tag}")

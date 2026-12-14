#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Scan des literaux bit-band (0x42000000-0x43FFFFFF) -> port/registre/broche.
alias = 0x42000000 + byte_off*32 + bit_in_byte*4
reg_byte = 0x40000000 + byte_off ; mot = reg_byte & ~3 ;
broche = (reg_byte & 3)*8 + bit_in_byte
Valide sur RT-950 OEM (pinmap connu) puis applique au RM-08."""
import sys, struct
from collections import defaultdict
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

FILES=[("RT-950", r"rt950_ref\RT_950Pro_V0.27_decrypted.bin"),
       ("RM-08 ", r"RM08_V0.15_261126.binX")]
GPIO={0x40010800:"A",0x40010C00:"B",0x40011000:"C",0x40011400:"D",
      0x40011800:"E"}
REG={0x00:"CRL",0x04:"CRH",0x08:"IDR",0x0C:"ODR",0x10:"BSRR",0x14:"BRR"}
RT950={  # reference connue (verifiee binaire) — pour annotation
 "A0":"ADC_VOX","A1":"ADC_BATT","A4":"DAC","A7":"BK_SCAN_LATCH",
 "A9":"BT_TX","A10":"BT_RX",
 "B0":"RF_V3R_EN*","B1":"RF_V3T_EN*","B3":"LCD_BL2","B4":"ENC_A","B5":"ENC_B",
 "B6":"SI4732_SCL","B7":"SI4732_SDA","B8":"AMP_EN*","B9":"PWR_LATCH",
 "B10":"GPS_TX","B11":"GPS_RX","B12":"FLASH_CS","B13":"FLASH_SCK",
 "B14":"FLASH_MISO","B15":"FLASH_MOSI",
 "C0":"KEY_COL0","C1":"KEY_COL1","C2":"KEY_COL2","C3":"KEY_COL3",
 "C4":"BAND_RELAY*","C5":"BK_SCAN_EN","C6":"LCD_BL","C10":"CPS_TX",
 "C11":"CPS_RX","C13":"LED_RED","C14":"LED_GREEN",
 "D0":"LCD_WR","D1":"LCD_CS","D2":"LCD_RST","D3":"LCD_DC",
 "D4":"KEY_ROW0","D5":"KEY_ROW1","D6":"KEY_ROW2","D7":"KEY_ROW3",
 "E1":"SPK_MUTE*","E2":"PTT2(in)","E3":"PTT(in)","E4":"PA_ENABLE*",
 "E6":"EXT_PTT(in)","E7":"RF_U3T_EN*","E8":"BK_CS0","E10":"BK_SCK",
 "E11":"BK_SDA","E12":"RF_U3R_EN*","E13":"RF_U6R_EN*","E14":"RF_SW3T_EN*",
 "E15":"BK_CS1",
}

def decode_alias(v):
    if not (0x42000000 <= v < 0x44000000): return None
    off = v - 0x42000000
    byte_off = off >> 5
    bit_in_byte = (off >> 2) & 7
    if off & 3: return None          # alias toujours multiple de 4
    reg_byte = 0x40000000 + byte_off
    word = reg_byte & ~3
    pin = (reg_byte & 3)*8 + bit_in_byte
    # quel GPIO ?
    for base,p in GPIO.items():
        if base <= word < base+0x18:
            return (p, REG.get(word-base, hex(word-base)), pin)
    return ("periph", hex(word), pin)

for name, path in FILES:
    data=open(path,"rb").read(); n=len(data)
    found=defaultdict(int)
    for o in range(0, n-3, 4):           # pools alignes 4
        v=struct.unpack_from("<I",data,o)[0]
        d=decode_alias(v)
        if d and d[0]!="periph":
            found[d]+=1
    print(f"\n================== {name} : literaux bit-band GPIO ==================")
    tot=0
    for (p,reg,pin),cnt in sorted(found.items()):
        key=f"{p}{pin}"; ann=RT950.get(key,"")
        print(f"  P{p}{pin:<3} {reg:<4} x{cnt:<3}  {ann}")
        tot+=cnt
    print(f"  TOTAL {tot} literaux, {len(found)} (port,reg,pin) distincts")

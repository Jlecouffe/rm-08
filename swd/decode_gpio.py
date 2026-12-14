#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Decode AT32F403A / STM32F1-compatible GPIO registers read via SWD on the RM-08,
and annotate every pin with the RT-950 sibling's known function. Flags the
safety-critical PA / TX pins.

Usage:
    python decode_gpio.py dump.txt
  where dump.txt contains the raw output of OpenOCD 'mdw', STM32CubeProgrammer
  '-r32', or pyOCD — any lines of the form:
      0x40010800: 44444444 44444444 0000abcd 00001234
  (address followed by one or more 32-bit hex words). Order/spacing don't matter;
  the script indexes everything by absolute address.

Registers per port (base: A=0x40010800 B=..C00 C=..1000 D=..1400 E=..1800):
    +0x00 CRL   config pins 0-7   (4 bits/pin)
    +0x04 CRH   config pins 8-15
    +0x08 IDR   input data (live level of every pin)
    +0x0C ODR   output data (driven level of output pins)
"""
import sys, re
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

PORTS = {"A":0x40010800,"B":0x40010C00,"C":0x40011000,"D":0x40011400,"E":0x40011800}

# RT-950 Pro pin names (sibling radio, from Hertzz58 rt950_pinmap.h, binary-verified).
# These are a REFERENCE for the RM-08, confirmed per-pin by the live read.
RT950 = {
 "A0":"ADC_VOX(ADC2_CH0)","A1":"ADC_BATT(ADC2_CH1)","A2":"RSSI/SINGLE_IN(AIN)","A3":"BT_UART_IN",
 "A4":"DAC_OUT(DAC1)","A5":"APC","A6":"FM_RESET","A7":"BK_SCAN_LATCH",
 "A8":"GPS_ENABLE","A9":"BT_TX(USART1)","A10":"BT_RX(USART1)","A11":"POWER_OFF",
 "A12":"SIDE_KEY4/BOT_PROG","A13":"SWDIO","A14":"SWCLK","A15":"REPLAY",
 "B0":"RF_V3R_EN*","B1":"RF_V3T_EN*","B2":"V3RX_EN/BOOT1","B3":"BACKLIGHT2",
 "B4":"ENC_A","B5":"ENC_B","B6":"SI4732_SCL","B7":"SI4732_SDA",
 "B8":"AMP_EN","B9":"PWR_LATCH","B10":"GPS_TX(USART3)","B11":"GPS_RX(USART3)",
 "B12":"FLASH_CS","B13":"FLASH_SCK","B14":"FLASH_MISO","B15":"FLASH_MOSI",
 "C0":"KEY_COL0","C1":"KEY_COL1","C2":"KEY_COL2","C3":"KEY_COL3",
 "C4":"BAND_RELAY","C5":"BK_SCAN_EN","C6":"BACKLIGHT","C7":"PTT_DETECT",
 "C8":"SIDEPORT_RX","C9":"GPIO_PC9","C10":"CPS_TX(UART4)","C11":"CPS_RX(UART4)",
 "C12":"BEEP_SW","C13":"LED_RED","C14":"LED_GREEN","C15":"SIDEPORT_SPK",
 "D0":"LCD_WR","D1":"LCD_CS","D2":"LCD_RST","D3":"LCD_DC",
 "D4":"KEY_ROW0","D5":"KEY_ROW1","D6":"KEY_ROW2","D7":"KEY_ROW3",
 "D8":"LCD_D0","D9":"LCD_D1","D10":"LCD_D2","D11":"LCD_D3",
 "D12":"LCD_D4","D13":"LCD_D5","D14":"LCD_D6","D15":"LCD_D7",
 "E0":"PWR_SWITCH","E1":"SPK_MUTE","E2":"PTT2","E3":"PTT",
 "E4":"PA_ENABLE","E5":"SIDE_KEY1/TOP_PROG","E6":"EXT_PTT","E7":"RF_U3T_EN*",
 "E8":"BK_SEN1(CS0)","E9":"SW_TO_BT","E10":"BK_SCK","E11":"BK_SDA",
 "E12":"RF_U3R_EN*","E13":"RF_U6R_EN*","E14":"RF_SW3T_EN*","E15":"BK_SEN2(CS1)",
}
# Safety-critical: wrong pin/polarity here can destroy the PA. (* = active-low per RT-950)
PA_CRITICAL = {"E4","B8","C4","E7","E12","E13","E14","B0","B1"}
PTT_INPUTS  = {"E3","E2","E6"}
# active-low enables that MUST read HIGH (ODR=1) at RX/idle:
ACTIVE_LOW_IDLE_HIGH = {"B0","B1","E7","E12","E13","E14"}

def mode_role(nib):
    mode=nib&3; cnf=(nib>>2)&3
    if mode==0:
        return {0:"AIN(analog)",1:"IN-FLOAT",2:"IN-PULL",3:"IN?"}[cnf]
    spd={1:"10MHz",2:"2MHz",3:"50MHz"}[mode]
    return {0:"OUT-PP",1:"OUT-OD",2:"AF-PP",3:"AF-OD"}[cnf]+" "+spd

def parse(path):
    mem={}
    pat=re.compile(r'(0x[0-9a-fA-F]{8}|[0-9a-fA-F]{8})\s*:?\s+((?:[0-9a-fA-F]{8}\s*)+)')
    for line in open(path, encoding="utf-8", errors="ignore"):
        m=pat.search(line)
        if not m: continue
        addr=int(m.group(1),16)
        for i,w in enumerate(m.group(2).split()):
            try: mem[addr+4*i]=int(w,16)
            except: pass
    return mem

def main():
    if len(sys.argv)<2:
        print("usage: python decode_gpio.py <dump.txt>"); return
    mem=parse(sys.argv[1])
    if not mem:
        print("Aucune valeur de registre trouvée dans le fichier."); return
    print("="*74)
    print("  PINMAP RM-08 — lecture SWD en direct (config que le firmware a programmée)")
    print("  OUT-xx = sortie, IN-xx = entrée, AF = fonction alternée, AIN = analogique")
    print("  nom RT-950 = référence sœur (à confirmer par cette lecture)")
    print("="*74)
    warnings=[]
    for P,base in PORTS.items():
        crl=mem.get(base+0x00); crh=mem.get(base+0x04)
        idr=mem.get(base+0x08); odr=mem.get(base+0x0C)
        if crl is None and crh is None:
            print("\n### GPIO%s : (pas de données)"%P); continue
        print("\n### GPIO%s   CRL=%s CRH=%s IDR=%s ODR=%s"%(P,
            "%08X"%crl if crl is not None else "----","%08X"%crh if crh is not None else "----",
            "%08X"%idr if idr is not None else "----","%08X"%odr if odr is not None else "----"))
        for pin in range(16):
            reg = crl if pin<8 else crh
            if reg is None: continue
            nib=(reg>>(4*(pin%8)))&0xF
            role=mode_role(nib)
            key="%s%d"%(P,pin)
            name=RT950.get(key,"?")
            olvl = (odr>>pin)&1 if odr is not None else None
            ilvl = (idr>>pin)&1 if idr is not None else None
            lvl = ("ODR=%d"%olvl) if role.startswith(("OUT","AF")) and olvl is not None else \
                  ("IDR=%d"%ilvl) if ilvl is not None else ""
            tag=""
            if key in PA_CRITICAL: tag=" <<< PA/TX CRITIQUE"
            elif key in PTT_INPUTS: tag=" <<< PTT (entrée)"
            # safety check: active-low enable must be HIGH at idle
            if key in ACTIVE_LOW_IDLE_HIGH and olvl==0 and role.startswith("OUT"):
                tag+="  /!\ ODR=0 (actif-bas = ACTIVÉ ! anormal au repos)"
                warnings.append(key)
            print("   P%s%-2d  %-13s  %-6s  %s%s"%(P,pin,role,lvl,name,tag))
    print("\n"+"="*74)
    print("  SYNTHÈSE BROCHES PA/TX CRITIQUES (comparer au nom RT-950) :")
    for key in sorted(PA_CRITICAL|PTT_INPUTS, key=lambda k:(k[0],int(k[1:]))):
        P=key[0]; pin=int(key[1:]); base=PORTS[P]
        reg = mem.get(base+(0x00 if pin<8 else 0x04))
        odr = mem.get(base+0x0C)
        if reg is None:
            print("   %-4s %-18s : pas lu"%(key,RT950[key])); continue
        nib=(reg>>(4*(pin%8)))&0xF
        olvl=(odr>>pin)&1 if odr is not None else "?"
        print("   %-4s %-18s : %-12s ODR=%s"%(key,RT950[key],mode_role(nib),olvl))
    if warnings:
        print("\n  /!\ ANOMALIES: ",", ".join(warnings),
              "— un enable actif-bas est à 0 au repos. À NE PAS ignorer avant TX.")
    else:
        print("\n  (aucune anomalie de polarité détectée au repos sur les enables actifs-bas)")

if __name__=="__main__":
    main()

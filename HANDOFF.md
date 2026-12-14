# RM-08 — Passation reverse engineering (briefing pour la session Claude suivante)

> **Pour Claude** : lis ce fichier en entier avant d'agir. Il dit où on en est, ce qui est
> prouvé, ce qui a été tenté, et **le verrou** à résoudre. Tout est en clair dans ce repo.
> Objectif final : **porter OpenRTX sur la radio RM-08** (base : fork OpenRTX du Radtel RT-950 Pro).
> **Contrainte n°1 : ne jamais faire activer le PA par un firmware tant que les broches PA/RF
> ne sont pas vérifiées — mauvaise broche/polarité en émission = ampli de puissance grillé.**

---

## 1. Faits établis (sûrs, vérifiés)

- **MCU** : **AT32F403A** (Artery), Cortex-M4F @120 MHz, clone **compatible STM32F103** →
  mapping registres STM32F1 (GPIO CRL/CRH/IDR/ODR/BSRR(+0x10)/BRR(+0x14)).
- **Firmware d'origine** : `RM08_V0.15_261126.binX` (435120 o = 0x6A3B0), **EN CLAIR** (non chiffré,
  prouvé : 6069 sous-chaînes ≥16 o byte-identiques avec le RT-950 OEM déchiffré).
- **Carte flash** : app @**0x08004000**, bootloader USB-HID 16 Ko @0x08000000 (**jamais écrasé** →
  filet de sécurité, re-flashable via combinaison de touches au démarrage *à confirmer*).
- **Vector table** @file 0 : SP=`0x200168E0`, reset=`0x08004191`.
  Reset handler @0x08004190 : `ldr r0,[0x41ac]`=**0x080254a9** ; `blx r0` (→ SystemInit) ;
  puis `ldr r0,[0x41b0]`=**0x0800417d** ; `bx r0` (→ startup).
- **Signature modèle** `"C8000       "` (C8000 + 7 espaces, 12 o) @file 0x3E0 **et** 0x7E0.
- **Flash custom** = .bin brut lié @0x08004000 + SP en 0x2000xxxx + signature "C8000", renommé
  `.binX`, flashé via `BT-C8000_HidBootloader.exe`. **Aucun chiffrement ni signature crypto.**
- **Ports GPIO utilisés** : **A, B, C, D, E** (pas F/G). RCC @0x40021000, AFIO @0x40010000.
  (31 constantes de base GPIO trouvées dans le binaire : A×4, B×10, C×7, D×2, E×8.)

## 2. Mécanisme GPIO du RM-08 (élucidé)

- La config se fait via **2 helpers set/clear** : `FUN_08015a76` et `FUN_08015a7a`, appelés
  **`helper(base_GPIO, masque_1bit)`**. La base vient d'une **variable globale** (pas d'un
  littéral inline) → c'est pourquoi un simple scan de littéraux ne retrouve pas les accès.
- **2 broches PROUVÉES directement depuis le binaire** (global = littéral GPIO détecté + masque 1 bit) :
  - **PA7** (sortie, CLR) → RT-950 = `BK_SCAN_LATCH` ✅
  - **PD1** (sortie, SET) → RT-950 = `LCD_CS` ✅
  - → Les deux **collent au RT-950**. Donc le pinmap RM-08 **suit** le RT-950 là où on peut vérifier.

## 3. ⛔ LE VERROU (le problème à résoudre)

Les **cibles d'appel du code profond** tombent sur des octets qui **ne s'exécutent pas tels quels** :
- `SystemInit` @**0x080254a8** (2ᵉ chose exécutée au boot) décode en `sbfx; cmp; pop {r1,r2,pc}` =
  non-sens — **alors que du vrai code SystemInit existe plus loin dans la même zone** (écriture
  `CPACR` 0xE000ED88 pour activer la FPU, puis `pop {r4,pc}`).
- Les helpers GPIO @**0x08015a76/7a** : idem, charabia, alors que le code appelant est **propre**.

**Confirmé par 3 outils indépendants** : Capstone (désassemblage linéaire), **Ghidra 12.1.4**
(headless → "WARNING: bad instruction data", `halt_baddata()`), **Unicorn** (émulation).

### Hypothèses non tranchées (à vérifier)
1. **Transformation au boot** : décompression / relocation / déchiffrement partiel d'une partie
   de la flash avant exécution.
2. **Image .binX en segments non contigus** : au-delà d'un certain point, `file_offset ≠ addr-0x4000`.
   (Le début, vector table + reset + startup @0x0800417d, est propre ; le profond, non.)

**C'est LE point qui débloque l'extraction exhaustive du pinmap (dont les broches PA/RF).**

## 4. Ce qui a été tenté (voir `analysis/`)

| Outil | Résultat |
|---|---|
| **Capstone** scan littéraux | 31 bases GPIO, mais **3** chargées par `ldr [pc]` seulement (vs **91** côté RT-950) → config par table/global. 11 `ADR` vers des clusters de bases. |
| **Ghidra** (headless) | 1383 fonctions décompilées → `analysis/ghidra/decomp_rm08.c`. Helpers + bcp de fonctions profondes = `halt_baddata`. 63 appels aux helpers, args souvent en charabia. |
| **Unicorn** (`analysis/emu_gpio.py`) | MCLASS + modèle M4. Obstacles : (a) ce build Unicorn **ne décode pas `sbfx`** (lacune ; `ubfx` OK) → contourné par hook ; (b) SystemInit + helper = octets non exécutables → l'émulation diverge (saut vers 0 après avoir sauté SystemInit). |

## 5. Pistes à explorer (next steps, par ordre de valeur)

1. **Trancher §3** : chercher dans `startup` (@0x0800417d) une routine de **copie/décompression
   flash→RAM ou flash→flash** (boucle memcpy-like) exécutée avant `main`. Si le code profond est
   recopié/décompressé quelque part, émuler jusqu'après cette étape puis désassembler la cible.
   Comparer `file_offset→addr` sur plusieurs pointeurs profonds connus pour détecter un décalage/segments.
2. **Émulation propre depuis startup** : init .data/.bss, stubs périphériques (lectures RCC = « prêt »),
   activer la FPU (CPACR) côté M-profile dans Unicorn, **capturer toutes les écritures
   0x40010000-0x40012000** (= CRL/CRH/BSRR/BRR → pinmap réel). `analysis/emu_gpio.py` est la base.
3. **Ground-truth SANS RISQUE matériel = lecture SWD** (outillage prêt dans `swd/`) : OpenOCD portable
   + `rm08_read.cfg` (lit CRL/CRH/IDR/ODR des ports A-E, sans reset) + `decode_gpio.py`. Il faut le
   **pilote WinUSB** sur le ST-Link (Zadig fourni dans `swd/zadig/`). Radio allumée en réception,
   CPU halté, **lecture seule** → donne la config GPIO exacte. Non destructif. ST-Link V2 :
   D0→broche SWDIO (PA13), CLK→SWCLK (PA14), GND→GND ; 3.3V non connecté (radio auto-alimentée).
4. Demander à l'auteur du fork RT-950 (`rt950_ref/`) si un outil de décompression/déchiffrement existe.

## 6. Pinmap RT-950 (HYPOTHÈSE — vérifié binaire sur RT-950, PAS prouvé sur RM-08 sauf PA7/PD1)

`*` = critique ampli/RF, **actif-bas** (repos/RX = HIGH, TX = LOW). Mauvaise polarité = PA grillé.

| Fonction | Broche | | Fonction | Broche |
|---|---|---|---|---|
| ADC_VOX | PA0 | | LCD data D0-D7 | PD8-PD15 |
| ADC_BATT | PA1 | | LCD_WR / CS / RST / DC | PD0 / PD1 / PD2 / PD3 |
| DAC | PA4 | | LCD_BL / BL2 | PC6 / PB3 |
| BK_SCAN_LATCH | PA7 ✅ | | Clavier colonnes | PC0-PC3 |
| BT UART1 TX/RX | PA9 / PA10 | | Clavier lignes | PD4-PD7 |
| **RF_V3R_EN*** | **PB0** | | Encodeur | PB4 / PB5 |
| **RF_V3T_EN*** | **PB1** | | BK4829 CS0/CS1 | PE8 / PE15 |
| SI4732 SCL/SDA | PB6 / PB7 | | BK4829 SCK/SDA | PE10 / PE11 |
| **AMP_EN*** | **PB8** | | **PA_ENABLE*** | **PE4** |
| PWR_LATCH | PB9 | | **RF_U3T_EN*** | **PE7** |
| GPS UART3 TX/RX | PB10 / PB11 | | **RF_U3R_EN*** | **PE12** |
| FLASH CS/SCK/MISO/MOSI | PB12-PB15 | | **RF_U6R_EN*** | **PE13** |
| **BAND_RELAY*** | **PC4** | | **RF_SW3T_EN*** | **PE14** |
| BK_SCAN_EN | PC5 | | **SPK_MUTE*** | **PE1** |
| CPS UART4 TX/RX | PC10 / PC11 | | PTT / PTT2 / EXT_PTT | PE3 / PE2 / PE6 |
| LED_RED / GREEN | PC13 / PC14 | | HSE | 8 MHz, PLL×15 = 120 MHz |

## 7. ✅ Chemin SÛR en attendant la vérif des broches PA/RF

- **Niveau 0 — « écran + clavier » (UI-only)** : configurer **uniquement GPIOC** (PC0-3, PC6) et
  **GPIOD** (LCD + lignes clavier). **Laisser GPIOA/GPIOB/GPIOE en entrée** (défaut reset). Ainsi
  **aucune** broche PA/RF n'est pilotée → le PA reste à l'état matériel sûr, **même si le pinmap
  est faux**. Risque matériel quasi nul. Permet déjà de valider l'écran et le clavier.
- **Niveau 1 — RX** : seulement après vérification des broches RF (SWD §5.3 ou multimètre).
- **Niveau 2 — TX** : en dernier, broches PA 100 % confirmées. **Jamais émettre sans charge fictive 50 Ω.**

## 8. Arborescence du repo

```
RM08_V0.15_261126.binX     firmware d'origine (en clair)
rt950_ref/                 référence RT-950 Pro (OEM déchiffré, bootloader, pinmap, scripts BTF)
swd/                       outillage lecture SWD (OpenOCD portable, Zadig, rm08_read.cfg, decode_gpio.py)
analysis/                  scripts Python d'analyse (voir analysis/README.md)
analysis/ghidra/decomp_rm08.c   décompilation Ghidra (1383 fonctions) — grepable
HANDOFF.md                 ce fichier
```

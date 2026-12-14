# analysis/ — scripts de reverse engineering du firmware RM-08

Lire d'abord [`../HANDOFF.md`](../HANDOFF.md) (état des lieux + le verrou à résoudre).

Tous les scripts se lancent **depuis la racine du repo** (chemins relatifs au `.binX`), avec
l'option `-I` (isolation) car ils lisent un binaire non fiable :

```bash
python -I analysis/<script>.py
```

Dépendances : `capstone`, `unicorn` (pour l'émulateur).

| Script | Rôle |
|---|---|
| `trace.py` | **Trace d'exécution réelle** depuis le reset (sbfx patché→ubfx). Prouve que l'image .binX ne s'exécute PAS en linéaire : crash à SystemInit (saut vers 0). C'est la preuve du verrou. |
| `emu_gpio.py` | **Émulateur Unicorn** (Cortex-M4) du boot. Bouche l'horloge/les périphériques, saute `SystemInit`, contourne la lacune `sbfx` d'Unicorn, et **journalise les écritures GPIO** (0x40010000-0x40012000). C'est la base pour l'étape §5.2 du HANDOFF. État : diverge car le code profond n'est pas exécutable tel quel (voir le verrou). |
| `gpio_static.py` | Scan des littéraux = bases GPIO + décodage des écritures CRL/CRH/BSRR/BRR qui suivent. |
| `gpio_sweep.py` | Balayage global des `ldr [pc]` visant une base GPIO. **Montre 3 (RM-08) vs 91 (RT-950)** → config par table/global. |
| `gpio_table.py` | Contexte brut autour de chaque constante de base GPIO (détection de tables). |
| `dump_clusters.py` | Dump structuré (mot par mot, annoté) des clusters de bases GPIO, surtout GPIOE/GPIOB. |
| `pool_refs.py` | Cherche les `ADR` / pointeurs flash qui référencent les pools de bases GPIO. |
| `anchor_disasm.py` | Désassemble vers l'avant depuis une adresse d'ancre, en résolvant les `ldr [pc]`. Usage : `python -I analysis/anchor_disasm.py 0x0801e208 60`. |
| `func_disasm.py` | Cherche un prologue (`push`) avant une adresse et désassemble la fonction. |
| `match_pools.py` | Apparie les fonctions à pool-GPIO RM-08 ↔ RT-950 par similarité (montre ~43 % de partage). |
| `bitband.py` | Scan des alias bit-band (0x42xxxxxx) → aucun dans les 2 firmwares. |
| `ghidra/decomp_rm08.c` | Décompilation Ghidra 12.1.4 (1383 fonctions). Grep utile : `FUN_08015a76`, `FUN_08015a7a`, `0x40011`. Beaucoup de fonctions profondes = `halt_baddata` (le verrou). |

## Résumé des résultats

- Mécanisme GPIO = helpers set/clear `helper(base, masque_1bit)`, base depuis un global.
- Broches **prouvées** : `PA7` (BK_SCAN_LATCH), `PD1` (LCD_CS) — conformes au RT-950.
- **Verrou** : `SystemInit` (0x080254a8) et les helpers (0x08015a76/7a) décodent en charabia alors
  que les appelants sont propres → transformation au boot ou segments non contigus ? **Non tranché.**
  C'est la priorité pour extraire les broches PA/RF.

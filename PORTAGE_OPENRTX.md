# RM-08 — Portage OpenRTX (firmware Sarsat), en cours de développement

> Mise à jour du 18/12/2026. Le portage d'OpenRTX visé par
> [HANDOFF.md](HANDOFF.md) **tourne sur un RM-08 réel** : réception, décodeurs,
> HF, GPS, Bluetooth, et émission sur charge fictive.

- Sources : [firmware/](firmware/), copie de
  [f4dvk/Sarsat_RM-08](https://github.com/f4dvk/Sarsat_RM-08) (le dépôt où le
  développement continue).
- Binaire : pré-version
  [rm08-v2026.12.18.2-dev](https://github.com/f4dvk/Sarsat_RM-08/releases/tag/rm08-v2026.12.18.2-dev)
  (`sarsat_rm08.binX`, à flasher avec le chargeur USB HID, et l'image de
  retour au firmware d'usine `rm08_retour_usine.binX`).
- État détaillé, compilation et flashage :
  [firmware/README_RM08.md](firmware/README_RM08.md).

## 1. Le verrou du §3 : le .binX est chiffré (XOR par blocs)

Contrairement à ce qu'indique le §1 de HANDOFF.md, le `.binX` **est chiffré**.
Le chiffrement est simple, et c'est le **chargeur qui le déchiffre** pendant
l'écriture : la flash contient l'image en clair, le fichier non.

À partir de l'offset **0x800**, par blocs de **168 octets** (offset `i`,
`r = i % 168`) :

| `r` | Traitement |
|---|---|
| 0 – 55 | en clair |
| 56 – 111 | XOR `b"KDHT"[i % 4]` |
| 112 – 167 | XOR `b"RBGI"[i % 4]` |

Les octets 0x00 et 0xFF sont laissés tels quels, ainsi que ceux dont le résultat
serait 0x00 ou 0xFF. Les **10 derniers paquets de 56 octets** (560 octets) ne
sont **pas** déchiffrés par le chargeur : ils restent en clair dans le fichier.

Ce schéma explique le motif observé au §3. Le début du fichier (0x0–0x800) et
le premier tiers de chaque bloc sont en clair : c'est là que du « vrai code »
réapparaît, à des distances variables d'une cible d'appel. Le reste est du code
XORé, d'où les `sbfx` et `pop {…,pc}` sans sens.

Vérification sur `RM08_V0.15_261126.binX` de ce dépôt, à SystemInit
(0x080254a8, offset 0x214a8) :

```
fichier   : 42 f7 53 01 53 2a 06 bd ...   (sbfx ; cmp ; pop {r1,r2,pc})
déchiffré : 10 b5 14 48 01 68 41 f4 70 01 01 60 ...
            push {r4,lr} ; ldr r0,=CPACR ; ldr r1,[r0] ;
            orr r1,#0xF00000 ; str r1,[r0]       (activation de la FPU)
```

L'outil est symétrique : la même commande chiffre une image brute et déchiffre
un `.binX`.

```sh
python3 firmware/tools/rm08/rm08_binx.py --skip RM08_V0.15_261126.binX RM08_V0.15_dechiffre.bin
```

Le fichier doit être un multiple de 56 octets ; une image à envoyer se complète
à un multiple de 168 avec 0xFF.

## 2. Chargeur et flashage

- Mode chargeur : poste éteint, tenir **EXIT + BAND**, allumer. L'écran reste
  noir et le poste apparaît en USB comme « KEDIHENG Tech / KD32 Custm HID ».
  Ceci confirme la combinaison « à confirmer » du §1.
- Le chargeur (0x08000000, 16 Ko) n'est jamais écrasé : le poste se récupère
  toujours par EXIT + BAND.
- **Retour au firmware d'usine en deux temps.** Le portage passe le processeur
  en mode 224 Ko de mémoire vive (octet d'option EOPB0) à son premier
  démarrage, et le V0.15 ne démarre pas dans ce mode : flashé directement, le
  poste reste noir (constaté le 18/12/2026). Il faut d'abord flasher l'image
  `rm08_retour_usine.binX` (jointe aux releases, option de compilation
  `rm08_factory_return`), qui remet la mémoire vive à 96 Ko : rétroéclairage
  allumé et LED verte fixe = fait, LED rouge clignotante = échec. Ensuite
  seulement, EXIT + BAND et le `.binX` d'usine. Procédure essayée deux fois
  sur le poste ; détail dans `firmware/README_RM08.md`.
- Sous Linux : `firmware/tools/rm08/rm08_flash.py`. Il reprend le protocole de
  `BT-C8000_HidBootloader.exe` (trames `F0`, CRC16, paquets de 56 octets,
  commandes 0x01 / 0x04 / 0x03 / 0x45). `--dry-run` vérifie un fichier sans
  rien envoyer.
- Le chargeur acquitte parfois sans écrire. Après un flash, vérifier l'heure de
  compilation affichée par le firmware (« À propos »).

## 3. Brochage établi sur le RM-08

Relevé dans le V0.15 déchiffré, puis vérifié sur le poste. Ces points corrigent
ou complètent la table du §6 (détail dans
[firmware/platform/targets/RM-08/pinmap.h](firmware/platform/targets/RM-08/pinmap.h)) :

| Fonction | RM-08 | Remarque |
|---|---|---|
| Trajets RF : réception PB0 / PE12 / PE13, émission PB1 / PE7 / PE14 | actifs à l'état **haut**, un seul à la fois | V0.15 (0x0801E0A4 pour la réception) ; la table du §6 les donne actifs bas |
| `RF_TX_EN` | **PE6** haut pendant toute l'émission | V0.15 0x0802595C / 0x08025D84 ; ce n'est pas un PTT externe |
| PTT micro | **PE2** (bas = émission) | vérifié sur le poste |
| Touche sous le PTT | **PE3** (1750 Hz) | |
| Maintien de l'alimentation | **PC15** haut | |
| Touches de façade | PC0..PC4 + PE0 (bouton droit = marche), une entrée par touche, bas = appuyé | pas de matrice (V0.15 0x08016658) |
| Second encodeur | PC7 / PC8 | |
| Haut-parleur | PB3 haut avec chaque source audio | |
| Audio vers Bluetooth | PE9 / PC9 | |
| USB | PA11 / PA12 | ne jamais les piloter |

Puissance : DAC 2, valeur d'étalonnage d'usine (flash externe 0xF000), gain PA
en 0xF300. Valeurs mesurées sur charge :

- VHF : 7,7 / 17 / 22,4 W ;
- UHF : 3,7 / 14,5 / 15,5 W.

## 4. État du portage

Déjà essayé sur le poste : écran paysage, deux VFO, réception sur les deux
BK4829, décodeurs (SARSAT 406, APRS, POCSAG, sondes, SSTV, ISM, ACARS…), HF
SI4732 en AM/FM, GPS.

Bluetooth (module à commandes AT du poste, USART1 à 115200) :

- liaison de données BLE avec l'appli Android MultiRX Link ;
- le module ne transporte aucun son vers un téléphone, firmware d'usine
  compris (vérifié sur le V0.15). Le son de l'appli passe donc en données sur
  la liaison BLE : réception à 8 kHz compressée (ADPCM IMA, 4,2 ko/s),
  émission par le micro du téléphone, envoyée au modulateur par le DAC du
  processeur (PC12 haut : chemin mesuré plat et linéaire de 500 Hz à 3 kHz) ;
- oreillette Bluetooth classique : écoute et émission par son micro.

Émission de banc (`RM08_TX_BENCH`, 144–146, 430–440 et 26–30 MHz seulement,
sur charge 50 Ω) :

- FM voix, bande étroite ; VHF 25 / 10 / 5 W, UHF 22 / 10 / 5 W, 27 MHz
  7 / 2,5 / 1 W ;
- 1750 Hz, CTCSS et DCS ;
- balise APRS et SSTV par le générateur de tonalité du BK4829 ;
- DTMF au clavier pendant l'émission, par le DAC (la paire de générateurs du
  BK4829, qu'emploie le V0.15, donne des produits d'intermodulation 17 à
  19 dB sous les tons).

Reste à faire :

- digipeater APRS (pas encore essayé) ;
- lever les limites de banc une fois toutes les bandes mesurées.

Défaut matériel relevé : un sifflement aigu dans le haut-parleur quand le micro
à main est en veille, présent aussi avec le V0.15.

Le patch BLU du SI4732 (Silicon Labs) n'est fourni ni dans les sources ni dans
le binaire.

**Règle de sécurité du §7, toujours valable : jamais d'émission sans charge
fictive 50 Ω.**

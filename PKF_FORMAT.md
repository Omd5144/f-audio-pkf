# F.Audio `.pkf` firmware packages — how this shi works

Reverse-engineered 2026-11-15, static analysis only. No flashing, no exe
executed, originals untouched (working copies in this folder).

**Bottom line: the `.pkf` is NOT encrypted.** It is a plain container
(magic `RFPG`, version `VER2x`) holding a file table plus the files
themselves. Fonts, images and UI data are stored **plaintext**. Only the
four (M20) / three (FA6) firmware blobs are wrapped in `CZip1.00`, which
is just **raw DEFLATE** with a CRC trailer — `python3 -m zlib` opens it.
The raw firmware images are extracted in `extracted/` (see §6).

Packages analysed:
- `M20_9.33_HSP_20260820.pkf` — 7,701,081 B,
  SHA256 `a0a6691b751b86ee70545abdf47b9fca8ad6485e069aac3b2dc9635f30962f80`
- `FA6_9.81_LDAC_990K_32bit_96K_981_20290907.pkf` — 5,548,052 B,
  SHA256 `5adf8541e7cc2c86c37417fc94f9d2ec9295292d7138a153954a86142e746c9a`

Parser: [`pkf_parse.py`](pkf_parse.py) — parses, verifies structure, and
extracts everything. `python3 pkf_parse.py FILE.pkf --list` /
`--extract-dir DIR`. Full entry listings: `entries_m20.txt`,
`entries_fa6.txt`.

---

## 1. Container layout (both files)

```
0x000000  ┌─────────────────────────────────────────────────┐
          │  Header, 264 bytes (0x108)                      │  §2
0x000108  ├─────────────────────────────────────────────────┤
          │  Entry table: N × 24-byte records               │  §3
          │    M20: 124 records → ends 0xCA8                 │
          │    FA6: 274 records → ends 0x1AB8                │
          ├─────────────────────────────────────────────────┤
          │  Name table: UTF-16LE names, back-to-back       │  §3
          │    M20: 0xCA8–0x1C75 (4,046 B)                    │
          │    FA6: 0x1AB8–0x4575 (10,942 B)                  │
          ├─────────────────────────────────────────────────┤
          │  Data region: entries back-to-back, no gaps      │  §3
          │    M20: 0x1C76–0x758258 (7,693,795 B)             │
          │    FA6: 0x4576–0x54A813 (5,530,270 B)             │
EOF       └─────────────────────────────────────────────────┘
```

Verified structurally for both files: entry table ends exactly where the
name table starts; name table size equals the sum of all name lengths;
data entries are contiguous (`entry[n+1].off == entry[n].off +
entry[n].size`, zero violations); the last entry ends exactly at EOF.

## 2. Header (264 bytes, `0x000–0x107`)

Annotated hexdump (M20; FA6 differences noted):

```
offset  hex                                              field
0x000   52 46 50 47  "RFPG"                               magic (note:
                                                          "RFPG", not "RGPF")
0x004   08 01 00 00  u32 = 0x108 = 264                     entry-table offset
                                                          (= header size)
0x008   59 82 75 00  u32 = 7,701,081                        total file size
                                                          (== file length)
0x00C   46 9f 8b 3b  u32 — UNKNOWN (FA6: 6c 98 db 88)       §7
0x010   56 45 52 32  "VER2"                                version string
0x014   32 / 51      u8: 0x32 '2' (M20) / 0x51 'Q' (FA6)   sub-version byte
0x015   09           u8 = 9 (both files)                   UNKNOWN §7
0x016   00 00        u16 = 0
0x018   08 / 07      u8: 8 (M20) / 7 (FA6)                 UNKNOWN §7
0x019   09 ea 07 a6 00  5 bytes, identical in both files   UNKNOWN §7
0x01E   40 d0 02 00  u32 = 184,384 (M20)                   UNKNOWN §7
                     20 50 02 00  u32 = 151,584 (FA6)
0x022   00…00        130 bytes of zeros (reserved)
0x0A4   7c 00 00 00  u32 = 124 (M20) / 0x112 = 274 (FA6)   ENTRY COUNT
0x0A8   46 00 2e 00 41 00 55 00 44 00 49 00 4f 00 00 00 …
                     UTF-16LE "F.AUDIO" (32-char field, 0xA8–0xE7)
0x0E8   4d 00 32 00 30 00 00 00 …
                     UTF-16LE "M20" / "FA6" (16-char field, 0xE8–0x107)
```

Full header hex (M20):
```
0x00: 52 46 50 47 08 01 00 00 59 82 75 00 46 9f 8b 3b
0x10: 56 45 52 32 32 09 00 00 08 09 ea 07 a6 00 40 d0
0x20: 02 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
0xA0: 00 00 00 00 7c 00 00 00 46 00 2e 00 41 00 55 00
0xB0: 44 00 49 00 4f 00 00 00 …(zeros)…
0xE0: 00 00 00 00 00 00 00 00 4d 00 32 00 30 00 00 00
      …(zeros to 0x107)…
```
FA6 differs only at: `0x008` (size `14 a8 54 00`), `0x00C`
(`6c 98 db 88`), `0x014` (`51` 'Q'), `0x018` (`07`), `0x01E`
(`20 50 02 00`), `0x0A4` (`12 01 00 00` = 274), `0x0E8` (`46 00 41
00 36 00` = "FA6").

## 3. Entry table (24 bytes per record, little-endian)

```
+0x00  u32  size      stored data size in bytes
+0x04  u32  B         per-package constant — UNKNOWN, §7
+0x08  u32  C         per-package constant — UNKNOWN, §7
+0x0C  u32  namelen   name length in UTF-16 code units, INCLUDING the NUL
+0x10  u32  nameoff   absolute file offset of the UTF-16LE name
+0x14  u32  dataoff   absolute file offset of the entry data
```

Names are UTF-16LE, NUL-terminated, packed back-to-back in the name
table (no alignment padding; the next name starts immediately after the
previous NUL). Names use Windows-style backslash paths, e.g.
`UI\STATUS\BG.RAW`, `UI-1\D-MUSIC0.PNG`, `LOGO\ONOFF_28.PNG`.

Example record — M20 entry 1 (`MAINAPP`):
```
0x120: 3a 65 0b 00 | b0 da a8 da | bc da a8 da | 08 00 00 00 |
       c0 0c 00 00 | a8 66 00 00
       size=0xB653A=746,810   B=0xDAA8DAB0  C=0xDAA8DABC
       namelen=8 ("MAINAPP\0")  nameoff=0xCC0  dataoff=0x66A8
```

Entry census:

| group | M20 (124) | FA6 (274) |
|---|---|---|
| root (no folder) | 9 | 7 |
| `UI\` | 2 | 267 |
| `UI-1\` | 95 | — |
| `LOGO\` | 18 | — |
| by extension | NOEXT 4, FNT 2, DAT 1, UID 1, INI 1, PNG 46, RAW 69 | NOEXT 3, FNT 2, DAT 1, UID 1, PNG 74, RAW 193 |

Entry 0 is always `BOOT-LOADER`, entry 1 `MAINAPP`, entry 2 `ARM-MCU`
(M20 also has entry 3 `TOUCH-FW`). Then fonts (`*.fnt`),
`unicode.dat`, `uitext.uid` (and M20's `ui_color.ini`), then all the UI
assets.

## 4. `CZip1.00` — the firmware blob format (CRACKED)

Only the firmware entries are wrapped; everything else is plaintext.

```
offset  content
0       "CZip1.00" (8 bytes ASCII)
8       u32  uncompressed length (little-endian)
12      raw DEFLATE stream (zlib wbits=-15, NO zlib/gzip wrapper)
…       u32  CRC32 of the DECOMPRESSED data with NO final XOR
             ("JAMCRC" = zlib.crc32(data) ^ 0xFFFFFFFF), little-endian
        (last 4 bytes of the entry)
```

Decryption is therefore one line of Python:

```python
import zlib, struct
blob = entry_bytes
unc_len = struct.unpack_from("<I", blob, 8)[0]
plain = zlib.decompressobj(-15).decompress(blob[12:-4])
assert len(plain) == unc_len
assert struct.unpack_from("<I", blob, len(blob)-4)[0] == zlib.crc32(plain) ^ 0xFFFFFFFF
```

Verified: all 7 CZip entries (4 M20 + 3 FA6) decompress to exactly
the declared length with matching JAMCRC trailers. Compression ratios
1.4–1.7×. There is **no encryption, no key, no XOR, no `.KH`-style
stream cipher** anywhere in this format (see §8).

The identical first 4 deflate bytes (`ed bd 09 7c`) in both
BOOT-LOADERS are not a header field — they are just the start of the
deflate stream, identical because both bootloaders share the same
plaintext prefix.

## 5. How the player and the HSP tool consume the package

Per the folder readmes + what the extracted code contains:

**TF-card upgrade (normal path).** Copy the `.pkf` to the TF card root,
then System Settings → firmware upgrade. Needs 30%+ battery. The
player's BOOT-LOADER does the work — it contains the NXP MCUXpresso
SDK (RT1052 `fsl_clock` / `fsl_flexspi` / `fsl_semc` assert strings),
a FAT driver (string `YSFATV1`), the `CZip1.00` inflate code, and a
lookup for the entry name `MAINAPP` (stored as the 12-byte field
`MAINAPP    `). Flow: parse `RFPG` header → walk the 24-byte entry
table → find entries by name → CZip-inflate each firmware blob →
verify the JAMCRC trailer → write each blob to its flash/home
(BOOT-LOADER, MAINAPP, ARM-MCU, TOUCH-FW, fonts, UI assets).

**PC unbrick (HSP tool).** Power off, hold **VOL+ (M20) / VOL− (FA6)**
while connecting USB, open the tool (`RT1050_UpdateTool`, the
`HSP_FAUDIO_M20_FA5_FA6.exe` — flasher only, no firmware inside) and
click Update. The tool itself knows the format: its strings contain
`RFPG` and `VER2`. Same package, same parse — just delivered over USB
(SDP) instead of from the TF card.

## 6. The extracted firmware (in `extracted/`)

| file | stored → plain | SHA256 (plain) | what it is |
|---|---|---|---|
| `M20_boot-loader.bin` | 18,994 → 32,584 | `524de9264a3fdcb2…` | Cortex-M, SP `0x20020000`, reset `0x2415` (runs at address 0, ITCM). M20/FA6 bootloaders 59.6% byte-identical in overlap. Contains the updater (FAT + CZip + `MAINAPP` lookup). |
| `M20_mainapp.bin` | 746,810 → 1,175,401 | `86d1affa6f65dfe3…` | The player app. Cortex-M vector table: SP `0x20020000`, reset `0x800013e1` — **runs from SDRAM at `0x80000000`** (loaded there by BOOT-LOADER). Strings include `LDAC`, `M20_HOOK_F29_*` debug tags, `[H0B2] VERSION=M20_HOOK_LIST_PROBE_V0.2`. |
| `M20_arm-mcu.bin` | 3,566 → 5,084 | `29752e7164421d9a…` | Separate MCU firmware, STM32-style: SP `0x200004e0`, reset `0x08000229` (flash base `0x08000000`). |
| `M20_touch-fw.bin` | 9,958 → 15,416 | `8b4723d832ec67c7…` | Touch-controller firmware; no ARM vector table (head `00 00 00 3c fa 35 02 04…`) — inner format not identified. |
| `FA6_boot-loader.bin` | 18,787 → 32,252 | `523cf25320ac7e99…` | Same as M20's (same reset `0x2415`). |
| `FA6_mainapp.bin` | 723,698 → 1,144,832 | `5a58f6b5ebda7585…` | Same layout as M20's (reset `0x800013e1`); only 4.8% byte-identical to M20's in overlap — mostly different code, shared scaffolding. Strings include `HSP ACTIVE SR=%d CODEC=%d`, `FA6_P44E_R3_TEST02_BT_LYRIC_BOTTOM_20260804`. |
| `FA6_arm-mcu.bin` | 3,270 → 4,624 | `e7263eae2da1be77…` | STM32-style, SP `0x20000530`, reset `0x08000119`. |

Also in `extracted/`: sample plaintext PNGs (`M20_UI_CHARGBAT.PNG`,
`M20_UI_CHARGEAC.PNG`, `M20_UI-1_BG.PNG`, `FA6_UI_POWERON.PNG`,
`FA6_UI_POWEROFF.PNG`, `FA6_UI_BACKGRND.PNG`) — proof the container
parses correctly; all 46/74 PNGs and all RAW/font assets are stored
plaintext and extract with the same parser.

Full SHA256s: run `sha256sum extracted/*.bin`.

Notes:
- Neither MAINAPP is a raw flash image: no `FCFB`, no IVT at a fixed
  offset (the one `D1 00 20 41` byte pattern found inside MAINAPP is
  coincidental Thumb-2 code, not an IVT — the surrounding bytes are
  identical code in both files, not a vector table).
- `uitext.uid` is a plaintext string database (UI text, incl. the
  multi-language strings) with a small binary header; `unicode.dat` is
  a u16 mapping table; `*.fnt` are raw bitmap fonts.

## 7. What is still unknown (honest list)

- **Header `0x00C`** (u32: `0x3b8b9f46` M20 / `0x88db986c` FA6).
  Ruled out: CRC32 and JAMCRC of the whole file, of the file from
  `0x108`, of the entry table, of the name table, of the entry-table +
  names region, of the data region, of the header with the field zeroed;
  CRC32C (Castagnoli) and its JAMCRC variant of the whole file and of
  the data region; Adler32 of the file; MD5/SHA256 of the file (no
  4-byte window matches). Probably a checksum over a region/seed not
  yet guessed, or a package build ID.
- **Header `0x015` = `0x09`** (both files) and **`0x018` = 8 (M20) /
  7 (FA6)**. Best-fit hypothesis for `0x018`: the count of "system"
  entries the updater writes to firmware/flash — firmware blobs +
  fonts + `unicode.dat` + `uitext.uid` (M20: 4+2+1+1 = 8; FA6:
  3+2+1+1 = 7; M20's `ui_color.ini` excluded). Unproven.
- **Header `0x019–0x01D` = `09 EA 07 A6 00`** (identical in both
  files). Plausibly a pack date (`09` + year `0x07EA` = 2026 + two
  unknown bytes) — the folder is dated 19/09/2026. Byte `0x1D`
  (`0xA6`) is not the sum / XOR / CRC8 of `header[0:0x1C]`.
- **Header `0x01E`** (u32: 184,384 M20 / 151,584 FA6). Ruled out: any
  entry's size or offset, any folder's total size, any file-extension
  total, firmware totals (stored or uncompressed), header/table/name
  sizes.
- **Entry fields B and C** (u32s at record +4 / +8). Per-package
  constant (M20: `0xDAA8DAF0` / `0xDAA8DAD8`; FA6: `0xD627D659` /
  `0xD63FD671`), with a few entries differing in bytes 0 and/or 2
  (MAINAPP in both files; `uitext.uid`, `POWERON.PNG`, `POWEROFF.PNG`
  in FA6). Ruled out: CRC32, CRC32C, JAMCRC, Adler32, MD5/SHA1 first
  4 bytes of the entry name (ASCII or UTF-16), of the stored blob, of
  the decompressed data, of the deflate stream; the `.KH` keystream
  (zero / `0x01` / `CZip1.00` IVs); an XOR key for the entry data;
  the constants do not appear anywhere in the extracted firmware.
  The odd bytes are all `0xDA` (M20) / `0xD6` (FA6), which is the
  signature of 4 UTF-16 code units with zero high bytes XORed with a
  2-byte key — but no consistent plaintext was found. Purpose unknown;
  they are **not needed to parse or verify anything** (sizes, offsets
  and the CZip CRCs are all self-consistent without them).
- **Header `0x014`** sub-version byte: `0x32` ('2', M20) vs `0x51`
  ('Q', FA6). The version string is `VER2` + this byte.
- **TOUCH-FW inner format** (15,416 B, no ARM vector table).
- **Exact flash layout** the updater writes to (which flash offsets
  BOOT-LOADER / MAINAPP / ARM-MCU land at, how the FCFB/IVT for the
  RT1052 boot image is constructed around BOOT-LOADER). The updater
  code in BOOT-LOADER would settle this; it was not disassembled.

## 8. Relation to the `.KH` format (DS02/DS03) — NOT the same scheme

The DS02/DS03 `.KH` files are `HSPENC01` + a 32-byte-key stream cipher
whose payload decrypts to a ZIP holding a 122,880-byte raw flash image
(`FCFB` + IVT at `0x1000`, vector table at `0x2000`). The `.pkf` uses
**none of that**: no `HSPENC01` magic, no IV, no SHA-256 field, no key,
no ZIP, no `FCFB`/IVT in the stored form. It is a different, newer
package format for the M20/FA6 players: plain container + raw DEFLATE.
The DS03 image and the M20/FA6 images are also laid out differently —
DS03 is one raw flash image, while M20/FA6 split into BOOT-LOADER
(address 0) + MAINAPP (SDRAM `0x80000000`) + ARM-MCU (STM32) +
TOUCH-FW.

## 9. Reproduce it

```sh
python3 pkf_parse.py M20_9.33_HSP_20260820.pkf --list
python3 pkf_parse.py M20_9.33_HSP_20260820.pkf --extract-dir out_m20
python3 pkf_parse.py FA6_9.81_LDAC_990K_32bit_96K_981_20290907.pkf --extract-dir out_fa6
# one entry, decoded, to stdout:
python3 pkf_parse.py M20_9.33_HSP_20260820.pkf --entry MAINAPP > mainapp.bin
```

The parser asserts every structural invariant (table/name/data
boundaries, contiguity, last-entry == EOF) and verifies each CZip
entry's length and JAMCRC trailer; it exits non-zero on any mismatch.

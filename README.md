# F.audio `.pkf` firmware packages — FA6 & M20 reverse engineering

Static analysis only. Nothing flashed, nothing executed, originals
untouched. The bottom line: **the `.pkf` is NOT encrypted.** It is a plain
container (magic `RFPG`, version `VER2x`) holding a file table plus the
files themselves. Fonts, images and UI data are stored **plaintext**.
Only the firmware blobs are wrapped in `CZip1.00`, which is just **raw
DEFLATE** with a CRC trailer — `python3 -m zlib` opens it.

## Firmware files

| file | bytes | SHA256 |
|---|---|---|
| `FA6_9.81_LDAC_990K_32bit_96K_981_20290907.pkf` | 5,548,052 | `5adf8541e7cc2c86c37417fc94f9d2ec9295292d7138a153954a86142e746c9a` |
| `FA6_3.0_20260702.pkf` | 5,483,436 | `33716e8f7c332d5bdb75d456d54e830a513b41e9964069a53aaad173efd6432b` |
| `M20_9.33_HSP_20260820.pkf` | 7,701,081 | `a0a6691b751b86ee70545abdf47b9fca8ad6485e069aac3b2dc9635f30962f80` |

## What's inside

- **MCU:** NXP i.MX RT1052 (Cortex-M7 Thumb-2), MAINAPP runs from SDRAM
  at `0x80000000`. BOOT-LOADER (~32 KB) runs at address 0 and holds the
  updater.
- **Decoders:** real libFLAC, APE, AAC/M4A, DSD, and Sony LDAC. Bluetooth
  on a CSR8811 (aptX comes with Qualcomm's chip).
- **Structure:** BOOT-LOADER + MAINAPP + ARM-MCU + TOUCH-FW + fonts/UI
  assets. FA6 9.81 has 274 entries; M20 9.33 has its own table
  (`entries_fa6.txt`, `entries_m20.txt`).
- **USB:** XMOS VID `0x20B1` — same pattern as the T3D (see
  [f-audio-t3d-firmware](https://github.com/Omd5144/f-audio-t3d-firmware)):
  the RT1052's own USB OTG running a port of the XMOS xCORE USB Audio
  stack, no XMOS chip on board.

## Files in this repo

- [`PKF_FORMAT.md`](PKF_FORMAT.md) — the container format, fully mapped
- [`CODE_ANALYSIS.md`](CODE_ANALYSIS.md) — what's in MAINAPP, function
  by function (M20 vs FA6)
- [`FA6-COMPLETE-ANALYSIS.md`](FA6-COMPLETE-ANALYSIS.md) — code-level
  analysis of FA6 3.0: Capstone Thumb-2 sweeps of all three executables
  (MAINAPP 435,461 instructions decoded, 5,241 BL-target functions),
  literal-pool / MOVW-MOVT mining, string cross-references. Claims carry
  file offsets / virtual addresses; anything not directly evidenced is
  marked *(inferred)*.
- [`pkf_parse.py`](pkf_parse.py) — parses, verifies structure, extracts
  everything
- `entries_fa6.txt`, `entries_m20.txt` — parsed entry listings

## Usage

```sh
# list entries
python3 pkf_parse.py FA6_9.81_LDAC_990K_32bit_96K_981_20290907.pkf --list

# extract everything (CZip blobs decompressed + CRC-verified)
python3 pkf_parse.py FA6_9.81_LDAC_990K_32bit_96K_981_20290907.pkf --extract-dir extracted_fa6
```

The extracted firmware images are NOT in this repo — the parser
reproduces them from the `.pkf` files above.

## Caveats

- The header u32 at `0x0C` remains unidentified (same open unknown as in
  the T3D `.npg` format). It is not needed to parse or verify anything.
- TOUCH-FW inner format not identified.

## License

The parser, notes, and analysis in this repo are GPLv3 (see `LICENSE`).
The `.pkf` firmware binaries are F.audio's property, mirrored here for
research, recovery, and analysis.

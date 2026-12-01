# F.Audio MAINAPP — Code Analysis

**What code is inside the extracted F.Audio firmware, and how it works.**
Static analysis only. Nothing was executed, nothing was modified.

| | M20 | FA6 |
|---|---|---|
| File | `extracted/M20_mainapp.bin` | `extracted/FA6_mainapp.bin` |
| Size | 1,175,401 B | 1,144,832 B |
| SHA-256 | `86d1affa6f65dfe333b6a3c1872f6216c524ddd391b500c5b193a18704ecf016` | `5a58f6b5ebda7585bc03e2d42d2fd70ee128d1bfe42fc9e9aa518deab5226b0f` |
| .pkf | `M20_9.33_HSP_20260820.pkf` | `FA6_9.81_LDAC_990K_32bit_96K_981_20290907.pkf` |
| CPU | Cortex-M7 Thumb-2 (i.MX RT1052) | same |
| Runs from | SDRAM `0x80000000` | same |

Companions (also analysed below): `M20/FA6_boot-loader.bin` (~32 KB, runs at address 0),
`M20/FA6_arm-mcu.bin` (~5 KB, STM32), `M20_touch-fw.bin` (15,416 B).

**Evidence levels used in this doc:** **FOUND** — verified in the binary (string, address,
bytes, or disassembly quoted). **LIKELY** — inference from strong circumstantial evidence,
labelled as such. **UNKNOWN** — not established; the section says what would settle it.

**Tools:** `arm-none-eabi-objdump` (full linear disassembly), Python Capstone 5.0.7
(venv in `analysis/`) for targeted dumps and cross-references, plus byte-pattern scans
(`analysis/movwscan.py`, `analysis/xref.py`, `analysis/callers.py`, `analysis/funcdump.py`,
`analysis/query.py`). All scripts live in `analysis/`; disassembly dumps in `analysis/dis_*.txt`,
string dumps in `analysis/strings_*.txt`, xref maps in `analysis/xrefs_*.json` /
`analysis/calls_*.json`.

**One-line answer to the question Omar asked:** the player is a custom-RTOS app on the
RT1052 that decodes FLAC (libFLAC), APE, AAC/M4A, WAV, DSD (DSF + DFF) and LDAC locally,
takes Bluetooth A2DP (SBC / aptX / aptX-HD / aptX-LL / AAC / LDAC) through a CSR8811,
and pushes PCM to an ESS ES9039-family DAC over **FlexIO I2S fed by circular eDMA**
(ping-pong, half + major interrupts). There is **no MP3, Opus, ALAC, or Ogg Vorbis decoder
in either binary** — zero strings, zero magic constants, zero tables (see §3.7).
The DAC is runtime-detected over I2C and can be any of six ESS parts.

---

## 1. Architecture & memory map

### 1.1 Vector table (MAINAPP, both binaries identical layout)

| Field | Address | Value |
|---|---|---|
| Initial SP | `0x80000000` | `0x20020000` |
| Reset | `0x80000004` | `0x800013e1` (code at `0x800013e0`) |
| SVC | — | `0x80001d31` |
| PendSV | — | `0x80001411` |
| SysTick | — | `0x80001d49` |

SP `0x20020000` = top of the RT1052's 128 KB DTCM/SRAM region. The image is linked to run
from SDRAM at `0x80000000` (the bootloader loads it there; see §6.1).

### 1.2 Reset / entry — MAINAPP `0x800013e0` (FOUND)

```
0x800013e0:  cpsid i                  ; interrupts off
0x800013e2:  ldr r0, [pc, #0x1c]      ; load a register address from the pool
0x800013e4:  ldr r1, [pc, #0x1c]
0x800013e6:  str r1, [r0]             ; write a control value (VTOR / clock gate)
0x800013e8:  ldr r2, [r1]
0x800013ea:  <32-bit msr-class insn>  ; (Capstone splits it; the .byte artefacts
0x800013ee:  mov.w r0, #0            ;  below are the same instruction)
0x800013f6:  ldr r0, [pc, #0x10]
0x800013f8:  blx r0                   ; call an init function via pointer
0x800013fa:  cpsie i                  ; interrupts on
0x800013fc:  ldr r0, [pc, #0xc]
0x800013fe:  bx  r0                   ; jump to main() via pointer
```

So: disable IRQs → write one control register → call an init routine through a function
pointer → enable IRQs → jump to `main` through a function pointer. The exception handlers
right after (`0x80001414` onwards) are all the same two-instruction stub —
`ldr r0, [pc, #0xcc]; bx r0` — an **indirect jump through a pointer table**. That is a
relocatable vector dispatch: the RTOS installs its own handlers at runtime rather than
using fixed vector entries. (The `0x80001410` PendSV entry is `b.w #0x80001410`, a self-loop
placeholder.)

### 1.3 Memory-map hints (FOUND)

- **SDRAM `0x80000000`** — code + data (the whole 1.1 MB image lives here).
- **DTCM/SRAM `0x20000000–0x20020000`** — stack top `0x20020000`; the DAC-config tables
  live at `0x801036ac`/`0x80103748`/`0x80103818`/`0x8010384c`/`0x8010377c`/`0x801037b0`/
  `0x801037e4` (SDRAM addresses, i.e. in-image data).
- **ITCM `0x00000000`** — the bootloader runs here (address 0); the MAINAPP DMA path also
  writes control words at **`0x6278` / `0x627C` / `0x6280`** (low ITCM addresses; see §4.3).
- **Peripherals touched by the audio path:** `0x400E8000` (eDMA), `0x400EC000` (DMAMUX),
  `0x401B0000` (audio clock block + FlexIO shifter buffers — see §4.2), `0x400E0000`
  region (FlexIO/eDMA config registers).

### 1.4 What the code is built from (FOUND)

- **NXP MCUXpresso SDK** — source paths embedded in the binary, e.g.
  `../../Device/MIMXRT1052/drivers/fsl_usdhc.c`, `fsl_sdmmc_host.c` (SDHC/USDHC with ADMA),
  FatFS (`SDHC Fat disk en`).
- **Custom RTOS, not FreeRTOS/ThreadX/Zephyr** — zero strings for any of those; the RTOS
  is in `../../RTOS/rtos_memory_heap_64M.c` (M20) vs `../../RTOS/rtos_memory_heap_32M.c`
  (FA6). Scheduler strings: `thread (%s) already in readylist!why?`,
  `insert_thread_to_timeout_list`, `thread timeout list why repeat [%s]`.
- **USB:** MSC + HID + UAC (`USB ADC max sample rate`, `usb xmos process`, `USB ADC1 process`,
  `HID Set Idle`). The `usb xmos process` string is a label only — the USB stack is NXP's,
  not an XMOS stack.
- **UI:** the M20 UI derives from a Z9/Z10 Pro player (`src/z9&10pro_ui.cpp`, string
  `Z10pro player`); the FA6 UI is the `FA5 player` tree. UI and audio live in the **same
  binary** (one image, one RTOS, separate threads — see §6.3).

---

## 2. Decoder inventory

| Decoder | M20 | FA6 | Library / fingerprint | Evidence |
|---|---|---|---|---|
| **FLAC** | ✅ | ✅ | **libFLAC** (exact enum string table) | §3.1 |
| **APE** (Monkey's Audio) | ✅ | ✅ | version-checked probe, 3930–3990 | §3.2 |
| **AAC / M4A** | ✅ | ✅ | MP4 box parser (`ftyp`, `mvhd`…`stbl`) | §3.3 |
| **WAV / PCM** | ✅ | ✅ | `RIFF` magic, 4 probe sites | §3.4 |
| **DSD** (DSF + DFF) | ✅ | ✅ | `DSD ` + `FRM8` magics, DoP path | §3.5 |
| **LDAC** (Bluetooth decode) | ✅ | ✅ | Sony LDAC, ~15 KB decoder state | §3.6 |
| **A2DP SBC / aptX / aptX-HD / aptX-LL / AAC** | ✅ | ✅ | CSR8811 BT stack | §5 |
| **MP3** | ❌ | ❌ | — | §3.7 |
| **Opus** | ❌ | ❌ | — | §3.7 |
| **ALAC** | ❌ | ❌ | — | §3.7 |
| **Ogg Vorbis** | ❌ | ❌ | — | §3.7 |

### 3.1 FLAC — libFLAC (FOUND)

- **34 `FLAC__` strings** in both binaries, including the full
  `FLAC__STREAM_DECODER_*` enum table (`FLAC__STREAM_DECODER_WRITE_STATUS_CONTINUE`,
  `..._LOST_SYNC`, `..._BAD_HEADER`, etc.) and `FLAC__STREAM_DECODER_ERROR_STATUS_*`.
  That string table is the libFLAC public API's enum-to-string mapping — a fingerprint
  strong enough to name the library.
- A **pointer table to those strings** exists in the image (M20 file offset `0xbd1ac`,
  FA6 `0xb0e04`).
- **Frame-sync scanner, M20 `0x8005a0d8`** (FOUND, disassembled). It slides a window over
  a buffer looking for the 4-byte constant `0x664c6143` (`"fLaC"`):

```
0x8005a0d8:  push {r4-r7, lr}
0x8005a0da:  mov  r4, r0            ; r0 = pointer to cursor
0x8005a0dc:  mov  r5, r1            ; r1 = pointer to remaining length
0x8005a0de:  ldr  r6, [r4]
0x8005a0e0:  movw r7, #0x6143
0x8005a0e4:  movt r7, #0x664c       ; r7 = 0x664c6143 = "fLaC"
0x8005a0e8:  cmp  r6, r7
0x8005a0ea:  beq  #0x8005a11c        ; found -> return 1
0x8005a0ec:  ldr  r6, [r5]
0x8005a0ee:  subs r6, #1
0x8005a0f0:  str  r6, [r5]
0x8005a0f2:  beq  #0x8005a11a        ; out of bytes -> return 0
0x8005a0f4:  ldr  r6, [r4]
0x8005a0f6:  adds r6, #1
0x8005a0f8:  str  r6, [r4]
0x8005a0fa:  ldrb r6, [r6]
0x8005a0fc:  cmp  r6, #0x66         ; 'f'
0x8005a0fe:  bne  #0x8005a0ec
            ...                    ; then checks 'L','a','C' byte by byte
0x8005a11c:  movs r0, #1
0x8005a11e:  pop  {r4-r7, pc}
```

  It is called from exactly one place — `0x8000e506` (call-graph, `calls_M20_mainapp.json`).
  No `libFLAC` version string was found, so the version is UNKNOWN.
- Related: the string `VORBIS_COMMENT` is present, but that is libFLAC's metadata-block
  name (FLAC files carry Vorbis comments) — **not** an Ogg Vorbis decoder (see §3.7).

### 3.2 APE — Monkey's Audio (FOUND)

- **Magic check, M20 func `0x80004ae8`** (disassembled). It reads 8 bytes from the file
  and compares the first word with `0x2043414D` (`"MAC "`):

```
0x80004b4a:  movw r1, #0x414d
0x80004b4e:  ldr  r0, [sp, #0x10]
0x80004b50:  movt r1, #0x2043       ; r1 = 0x2043414d = "MAC "
0x80004b54:  cmp  r0, r1
0x80004b56:  bne  #0x80004b74        ; not APE
0x80004b58:  ldrh.w r0, [sp, #0x14]
0x80004b5c:  subw r1, r0, #0xf5a     ; version - 3930
0x80004b60:  cmp  r1, #0x3c
0x80004b62:  bls  #0x80004b7e        ; version in [3930, 3990]
```

- **Version split:** if version ≥ `0xF8C` (3980) it calls `0x80048050` (newer APE path),
  otherwise `0x800480e8` (older path). Then it checks the channel byte (`[r6]` must be
  1 or 2), calls `0x80014ea8` (APE decoder init), and caps the sample rate at
  `0x2EE00` = **192,000 Hz**.
- Strings: `ape dec error = %d`, `APETAGEX`. The `MAC ` magic sits at file offset
  `0x92f8c` inside code bytes — that hit alone is weak, but the probe function above is
  the real evidence.

### 3.3 AAC / M4A (FOUND)

- **Container magic:** `ftyp` (`0x70797466`) checked at M20 `0x800132c0`, inside func
  `0x80012ab8` (a table-search helper that walks a list of box types).
- **Full MP4 box-parse error set** in both binaries: `mvhd`, `mdia`, `minf`, `stbl`,
  `hdlr`, `soun`, `trak`, `dinf`, `udts`, plus `M4A aac parse error!`.
- **AAC stream errors:** `AAC esds error!`, `AAC desc length error!`, `AAC Header Error!`,
  `AAC Enc bitrate/samplerate/channels`, `aac vbr not support`, `aac find codec sc`.
- **No AAC library fingerprint:** no `faad` / `FDK` / `NeAAC` / `ADTS` strings. The AAC
  decoder library is therefore **UNKNOWN** (likely a proprietary or stripped build; it
  parses `esds` itself, which points at a hand-rolled or vendor AAC decoder rather than
  FAAD). A2DP AAC is a separate path (see §5).

### 3.4 WAV / PCM (FOUND)

- **`RIFF` magic (`0x46464952`)** built by `movw`/`movt` at **four** sites in M20:
  `0x8001e750`, `0x8001eae6`, `0x8001eba0`, `0x8001ebe2` (func `0x8001e66e` region).
  Four sites = the WAV parser checks RIFF in several places (header, `fmt `, `data`,
  and a re-sync path). This is how WAV was found — **there is no `RIFF`/`WAVE`/`.wav`
  string in the binary at all**; the evidence is the magic constant in code.
- The WAV probe function itself (`0x8001e66e`) is a one-line wrapper (`bl 0x80060000`),
  i.e. the real parsing lives in the called helper.

### 3.5 DSD — DSF + DFF (FOUND)

- **DSF magic `DSD ` (`0x20445344`)** at five sites: `0x8000b694`, `0x8000b720`,
  `0x8000b8d2`, `0x8000be90`, `0x8000c030` (func `0x8000b4e0` region).
- **DFF magic `FRM8` (`0x384d5246`)** at `0x8000b60a` (same function).
- The function `0x8000b4e0` is a 64-bit stream-position helper (`smull`/`umull`/`mla`,
  64-bit compare, alignment to 64 bytes) that advances the DSD file cursor and calls a
  refill callback — i.e. the DSD reader, not just a prober.
- **DSD output path:** see §4.4 (DSD rate → MCLK computation, DoP-style DMA with
  `SOFF=8`). No `DSD64/128/256/512`, `.dsf`, `.dff`, or `.iso` strings exist, so the
  supported DSD rates are **UNKNOWN from strings** — the rate handling is in the MCLK
  function (§4.4), which branches on the DSD64 rate (2,822,400 Hz).
- SACD ISO: strings `SACDText`, `SACDTRL1`, `SACDTRL2`, `SACDTTxt`, `SACDMTOC` exist,
  so SACD *metadata* parsing is present; whether full SACD-ISO playback works is
  UNKNOWN (no `.iso` string, no ISO probe found).

### 3.6 LDAC — Sony LDAC decoder (FOUND, both binaries)

This is the one the FA6 9.81 changelog advertises ("added LDAC"). It is real, and it
is in **both** binaries — under different log tags.

**M20** — strings `M20 LDAC DEC OPEN CODEC=0x%X`, `M20 LDAC ACTIVE SR=%u F=%d PCM=%d`,
`M20 LDAC RX BIND CTX=%08X DEC=%08X`, `M20 LDAC ERR=%d F=%d` (11 LDAC strings total).

- **Config function `0x8011932c`** — called once, from `0x8004ce6e` (func `0x8004ce00`,
  right after the DAC-detect function). It sets a 2-bit field (bits 16–17) in a codec
  config word, gated on a flag bit — the LDAC quality/mode select (HQ/SQ/MQ) or
  sample-rate bits (exact field meaning UNKNOWN). It then calls `0x80119220` with `r0=5`.
- **RX-bind function `0x8011b66a`** — called once, from `0x8011a014` (inside the LDAC
  module). It builds a decoder-instance struct: `[+0x10]=4`, `[+0x14]=0`, `[+0x18]` =
  result of a call, and stores **three function pointers** (`0x800933cb`, `0x8011b54f`,
  `0x8011b537`) — decode callbacks. It then zeroes a **`0x3AFC` = 15,100-byte** region
  (a `memset` loop: `r3=0xFFFFC504`, `adds #1`, `strb`, `blo`) — that is the LDAC
  decoder's state buffer (Sony's LDAC decoder state is ~15 KB).

**FA6** — strings `LD33 FRAME SR=%d F=%d PCM=%d`, `LD33 ERR ID=%d F=%d E=%d`,
plus `LD20`/`LD21`/`LD22` log tags.

- **LD33 function `0x80109d50`** (refs at `0x80109ef6`, `0x80109f2e`): it computes two
  struct pointers (`r0+0x583c`, `r0+0x1d48`), calls `0x80105f39`, then zeroes a
  **`0x3AF4` = 15,092-byte** region with the same memset-loop shape, sets `[r4]=-1`,
  and zeroes `[r4+4]`/`[r4+8]`. The ~15 KB state size matches M20's LDAC state to
  within 8 bytes — **LD33 is the FA6 LDAC decoder**, just renamed in the logs.
- The FA6-only strings `ldac encode header len should be done`,
  `ldac parse header not defined`, `LDAC selector need to be implemented` belong to the
  **A2DP codec selector**, not the decoder — the selector is a stub, the decoder is real.
  (The same `LDAC selector need to be implemented` string exists in M20 too.)

**Verdict:** LDAC decode is present in both. FA6's 9.81 "added LDAC" matches the LD33
module; M20 9.33 already had it. The 990 kbps in the FA6 .pkf filename
(`LDAC_990K_32bit_96K`) is the HQ bitrate; whether 990k is actually negotiated is
UNKNOWN (the A2DP selector is a stub — see §5).

### 3.7 What is NOT there — MP3, Opus, ALAC, Ogg (FOUND by absence)

- **MP3:** zero hits for `mp3`/`MP3`/`mpeg` (case-insensitive) in either binary; no MP3
  frame-sync constant (`0xFFFB`/`0xFFFA`/`0xFFE0`) used as a compare — the 61 `0xfffb`
  hits in the M20 disassembly are all **data words** (`<UNDEFINED> instruction:
  0xfffbfffc` etc.), not sync checks; the single `movt r1, #65531` (`0xFFFB`) at
  `0x8003fc6a` builds a 32-bit constant whose high half is `0xFFFB`, not an MP3 sync
  test. No `LAME`/`Xing`/`VBRI`/`Helix`/`MP3Dec` strings, no Huffman tables identified.
- **WAV** was found the same way MP3 was *not* found (magic constant in code), so the
  method is proven capable of finding a stringless decoder — MP3's absence is therefore
  meaningful, not a method gap.
- **Opus:** zero hits for `Opus`/`.opus`. **ALAC:** zero hits. **Ogg Vorbis:** zero
  hits for `OggS` (`0x5367674f`); the `VORBIS_COMMENT` string is libFLAC metadata, not
  an Ogg decoder.
- **Caveat (honest):** a decoder that detected its format purely by a sync pattern with
  no strings, no magic constant, and no identifiable tables could in principle hide.
  But every other format in this firmware leaves at least one fingerprint, and the
  format set that *is* present (FLAC/APE/AAC/WAV/DSD/LDAC) is complete and self-consistent.
  **Most likely: this player genuinely has no MP3 decoder.** If Omar plays an MP3 on it
  and it works, that would overturn this — it has not been tested here.
- **"DTS":** only two strings, `DTS stream read = %d,%d` and
  `DTS context_filter = %d,%d` (both binaries). Meaning UNKNOWN — the referencing
  function was not traced. Do not read this as a DTS decoder.

---

## 4. Audio pipeline

```
file on SD / USB / BT
  -> format probe (magic: "fLaC" / "MAC " / "RIFF" / "ftyp" / "DSD " / "FRM8")
  -> decoder (libFLAC / APE / AAC / WAV / DSD / LDAC / A2DP codec)
  -> decoded PCM into a ring buffer (SDRAM)
  -> eDMA TCD channel 1 (PCM) — circular, ping-pong
  -> FlexIO I2S shifter buffer (0x401B0280)
  -> ESS DAC (runtime-detected over I2C, 6 variants)
```

### 4.1 The DAC — ESS ES9039 family, runtime-detected (FOUND)

**Detect function, M20 `0x8004cbe0`** (called once, from `0x80048212`; FA6 equivalent
`func 0x80041090`, ref `0x80041288`). It reads an ID byte over I2C (device address
`0x40`, helpers `0x8004d628` / `0x8004d678` — 35 and 16 callers respectively, i.e. the
shared I2C read/write helpers) and dispatches:

| ID byte | Result | Config table |
|---|---|---|
| `(id & 0xFC) == 0x40` | `ESS9018Q2C` | `0x801036ac` |
| `(id & 0xFC) == 0x70` | `ESS9118EC` | `0x80103748` |
| `(id & 0xFC) == 0xC0` | `ESS9028Q2M` | `0x80103818` |
| `(id & 0xFC) == 0xD0` / `0xD4` | `ESS9038Q2M` | `0x8010384c` |
| `(id & 0x1C) == 4` | `ESS9039Q2M` | `0x801037b0` |
| reg `0xE1` reads `0x50` / `0x52` | `ESS9039PRO` | `0x8010377c` |
| reg `0xE1` reads `0x63` | `ESS9039Q2M Double` | `0x801037e4` |
| anything else / read fails | `ESS9039Q2M` (default) / NULL | `0x801037b0` |

Strings: `CODEC:ESS9018Q2C`, `ESS9118EC`, `ESS9028Q2M`, `ESS9038Q2M`, `ESS9039Q2M`,
`ESS9039PRO`, `ES9218P`, `ESS9039Q2M Double`. All logging goes through the common log
function `0x800908ec` (255 call sites in M20). **So the same firmware image supports six
ESS DACs and picks the right register table at boot by reading the chip ID.** That is why
one .pkf serves the M20 and another the FA6, and why the DS03's fixed `ESS9039Q2M` string
is not the model here. There is no CS43131 or ROHM DAC anywhere in either binary.

### 4.2 Output — FlexIO I2S (FOUND)

**Init function, M20 `0x8004ef70`** (FA6 `0x80043558`, ref `0x8004357e`). Four callers,
all in the audio-manager region `0x800354f0` / `0x80035560` / `0x80035604` / `0x8003570e`
— i.e. the rate-switch / output-restart path calls it once per output (re)configuration.

What it does (disassembled):

- Takes the sample rate as its first argument. Compares it with **`0x2B10FF` =
  2,822,400** — the DSD64 bit rate. If the rate is above DSD64 it takes a different
  clock branch (writes `5` to `0x401B0010`, polls for bits `0x5`); otherwise it writes
  `1` and polls for bit 0. That is the **audio-PLL select**: PCM rates vs DSD rates get
  different PLL settings.
- Writes `0x55555555` to `0x401B0200` and `0x401B0208` — a test pattern into the FlexIO
  shifter buffers (prime the shifters with an alternating-bit pattern).
- Programs eDMA channel enables in the `0x400E8018–0x400E801F` range (byte writes:
  `0x40` to `0x400E8018`, `1` to `0x400E801A`/`0x400E801C`/`0x400E801F`) and TCD
  fields at `0x400E9018`/`0x400E901C`/`0x400E9038`/`0x400E903C`.
- Calls helpers `0x80046f30` and `0x80046d98` (FlexIO shifter/timer setup).
- Logs `flex io i2s init = %d,%d,%d` (ref `0x8004f0ce`).

**The `0x401B0280` question.** The DMA destination (see §4.3) is `0x401B0280`. The
`0x280` offset matches FlexIO's **SHIFTBUFBIS0** (the byte-swapped shifter-0 buffer),
and the `0x55555555` writes to `0x401B0200`/`0x401B0208` match SHIFTBUF0/SHIFTBUF2.
The byte-swapped buffer also explains the firmware's byteswap helper `0x80060078`
(30 call sites). **LIKELY: `0x401B0000` is a FlexIO base and `0x401B0280` is its
SHIFTBUFBIS0.** Not certain: the same function also polls `0x401B0010` in a way that
reads like a clock/PLL lock wait, so the block's exact identity (FlexIO vs a combined
clock+FlexIO block) needs the RT1052 header to confirm. The pipeline conclusion —
FlexIO I2S, DMA-fed — does not depend on that detail.

### 4.3 DMA — circular eDMA, ping-pong (FOUND)

**Start function, M20 `0x8004ebf8`** (called once, from `0x800355ca` — the same
audio-manager region as the FlexIO-init callers; FA6 `0x80043038`, ref `0x800430e4`).
Signature is `(rate, buffer_ptr, buffer_len, flags)`. Disassembled in full:

- Logs `audio dma start = %d,0x%x,0x%x,0x%x` (ref `0x8004ec34`).
- Gates on flag bits in args 1–2; if either is set, it skips the DMA start entirely.
- `cpsid i` (IRQs off during setup), clears bit 0 of `0x401B0008`, configures DMAMUX
  at `0x400EC004` (read-modify-write: set `0x80000001`, clear `0x7E`).
- Writes `0` to `0x627C` and `0x2B81` to `0x6278`, and later the 4th argument to
  `0x6280` — low-ITCM control words (role UNKNOWN; plausibly a DMA descriptor shadow).
- **TCD programming, channel 1 (PCM path, rate ≤ DSD64):**

| TCD field | Address | Value | Meaning |
|---|---|---|---|
| SADDR | `0x400E9000 + ch*32` | arg1 (buffer) | source = PCM ring buffer |
| SOFF | `+0x04` | `4` | advance 4 B per minor loop |
| ATTR | `+0x06` | `0x0202` | SSIZE=32-bit, DSIZE=32-bit |
| NBYTES | `+0x08` | `4` | 4 B per minor loop |
| SLAST | `+0x0C` | `-arg2` | rewind SADDR by the buffer length → **circular** |
| DADDR | `+0x10` | `0x401B0280` | destination = FlexIO shifter buffer |
| DOFF | `+0x14` | `0` | destination fixed |
| CITER / BITER | `+0x16` / `+0x1E` | `arg2 >> 2` | iterations = buffer words |
| DLASTSGA | `+0x18` | `0` | |
| CSR | `+0x1C` | `6` | **INTMAJOR (2) + INTHALF (4)** |

  **CSR = 6 is the ping-pong mechanism:** the eDMA fires an interrupt at the half-point
  and at the major-loop end, so the decoder refills the half the DMA just consumed.
  Combined with `SLAST = -length`, this is a classic circular double-buffer.
- Then it writes `1` to `0x401B0030` (the "audio running" flag the FlexIO-init function
  reads) and enables the eDMA channel (byte writes in `0x400E8018–0x400E801F`).
- **DSD path (rate > 2,822,400, branch at `0x8004edc8`):** same TCD shape but
  `SADDR = arg1 + 4` (skips the first 4 bytes — the DoP marker/header) and
  `SOFF = 8` (steps 8 bytes per minor loop — the DSD stereo interleave), with DMAMUX
  reconfigured at `0x400EC000` (set `0x80000041`, clear `0x3E`).

### 4.4 DSD rate → MCLK (FOUND)

**Function, M20 `0x8004b9d8`** (FA6 `0x8003fe88`, ref `0x8003ff80`). It takes the DSD
bit rate and computes the master clock:

- If rate > `0x2B10FF` (2,822,400 = DSD64) it branches to a separate path (`0x8004ba64`)
  for the higher DSD rates.
- Otherwise it computes `MCLK = rate × 128` (`lsl #7`) and clamps it:
  `0x1588800` = **22,579,200 Hz** (the 44.1 kHz-family MCLK) and `0x1770000` =
  **24,576,000 Hz** (the 48 kHz-family MCLK) appear as the clamp constants, reached
  through a fixed-point multiply by `0xB7A32847` with `ror #7`.
- Logs `ess9039 dsd => %d,%d` (ref `0x8004bad0`) with the two computed MCLK values.
- A second function, M20 `0x8004cb30` (log `dsd %d => %d`), is the DSD mode select.
  Whether the output is DoP or native DSD is **UNKNOWN from the code read so far** —
  the DMA path's `SADDR+4` / `SOFF=8` shape is consistent with DoP framing, but that is
  an inference, not a proof. DSD64–512 support is likewise UNKNOWN (only the DSD64
  threshold is in the code).

### 4.5 Sample-rate switching (FOUND, in outline)

The audio manager at `0x800354f0–0x8003570e` is the switch point: it calls the FlexIO
init (`0x8004ef70`) four times and the DMA start (`0x8004ebf8`) once. The four FlexIO
calls are the per-rate (re)configuration — the exact four rates were not enumerated
(the call sites pass different arguments; tracing each is a follow-up). The DSD branch
in both the FlexIO init and the DMA start keys off the 2,822,400 Hz threshold, so the
44.1 kHz / 48 kHz families and DSD are handled by the same two functions with different
PLL/TCD parameters. The full list of supported PCM rates (32 k–768 k) is UNKNOWN from
this pass — the strings mention `USB ADC max sample rate` but no rate table was isolated.

### 4.6 Volume / PEQ / DSP stages (NOT FOUND in the audio path)

- **Volume:** no volume-control code was traced in the output path. The DAC-config
  tables (see §4.1) are register tables; whether they include a volume register was not
  checked.
- **PEQ / EQ:** EQ exists as **UI only**. M20 has equalizer UI strings
  (`equalizer_band_value_color`, `select band = %d`, `EQICON.RAW`); FA6 has
  `UI\SETUP\EQBG.PNG` and `EQFOC*`/`EQNOR*` assets. **Whether any DSP EQ processing
  exists in the audio path is NOT established** — no biquad code, no EQ coefficient
  tables, and no EQ function in the decoder→DMA path were found. Do not assume the
  player's EQ is real DSP; it may be UI-only.
- There is a byteswap helper (`0x80060078`, 30 callers) and a heavily-used helper
  `0x80060028` (134 callers, probably `memset`-class). No resampler was identified.

---

## 5. Bluetooth / A2DP (FOUND)

- **BT chip: CSR8811** — strings `patch for csr8811-A08`, `App_CsrWarmReset...`, `QCC`
  fragments, HCI strings `HCIACL`/`HCICRTX`/`HCIERTX`, threads `BT Stack Thread`,
  `BT Uart Thread`. Audio/BT stack version string: **`AUDSDK_0.9.47.1.20220328_2`**
  (an Audioscience-style SDK, March 2022).
- **A2DP sink codecs:** SBC (`sbc input %d samples, output = %d bytes`), aptX, aptX-HD,
  aptX-LL, AAC (`bt aac frame size too small`, `bt aac frame data error`), LDAC
  (see §3.6). Strings: `A2DP_StreamConfigWrite`, `A2DP_STREAM_START_IND! locak SNK`
  (sic), `a2dp open codec: enc_size=%d, pcm_size=%d`, `unknown-codec`,
  `desired codecs=0x%02x not valid, use availale codecs=0x%02x` (sic),
  `no auto select a2dp codecs, call BT_A2DPSelectCodec`.
- The LDAC *selector* is a stub (`LDAC selector need to be implemented`), so which
  A2DP codec actually gets negotiated at runtime is UNKNOWN — the decoder itself is
  real (§3.6), the selection logic is not finished.

---

## 6. Overall structure

### 6.1 Bootloader — BOOT-LOADER (FOUND, in outline)

| | M20 | FA6 |
|---|---|---|
| Size | 32,584 B | 32,252 B |
| Vector table | SP `0x20020000`, reset `0x2415`, NMI `0x2441`, HardFault `0x2445` | identical |
| Handlers | all clustered at `0x2414–0x2445` (tiny stubs) | identical |

- Strings: **`MAINAPP`** (M20 file offset `0x75d0`, FA6 `0x7488`), **`YSFATV1`** (the
  vendor's FAT filesystem driver), **`CZip1.00`** (the same raw-DEFLATE inflater as in
  the .pkf container), `***assertion failed : %s, file : %s , line: %d`,
  `sram alloc memory error : %d`.
- Load flow (from the strings + `PKF_FORMAT.md`, **LIKELY** in this order): read the
  `MAINAPP` file from the SD card via YSFAT → CZip-inflate it into SDRAM at
  `0x80000000` → jump to the MAINAPP reset `0x800013e1`.
- The reset handler at `0x2414` is a small struct-fill routine (array indexing with
  ×3/×9 scaling, byte writes at offsets `0x17`/`0x18`/`0x1a`/`0x2e`/`0x2f`) — it
  initialises a table (probably the file/volume table) before the main loop. The exact
  jump-to-MAINAPP instruction was **not isolated** (the main loop was only partially
  traced), and the `MAINAPP` filename string has no `movw`/`movt`/pool/`adr` reference
  found in the bootloader — the lookup mechanism (probably a table walk inside YSFAT)
  is UNKNOWN. This is a gap, not a contradiction: the flow is evidenced by the strings
  and the container format, just not by a single traced jump.

### 6.2 ARM-MCU — the companion MCU (FOUND, in outline)

| | M20 | FA6 |
|---|---|---|
| Size | 5,084 B | 4,624 B |
| Vector table | SP `0x200004e0`, reset `0x08000229` | SP `0x20000530`, reset `0x08000119` |
| Code | 2,495 instructions, 24 functions | 2,277 instructions, 20 functions |

- **It is an STM32F0** (Cortex-M0): resolved peripheral addresses include `0x48000400`
  (GPIOB), `0x40021000`/`0x40021018` (RCC / APB2ENR), `0x40010000` (SYSCFG — EXTI
  config), `0x40005400` (I2C1), `0xE000E000`/`0xE000E100`/`0xE000ED1C` (NVIC/SCS).
  There are **no strings at all** in either ARM-MCU binary.
- **Reset (M20 `0x08000228`, aligned):** loads a pointer from a literal pool, validates
  a magic/version byte (`lsrs #0x18`, compare, branch), writes two pointers, then
  `blx` to the init function at **`0x080007e8`** and `bx` to the main loop at
  **`0x08000100`**. All fault handlers are `b .` infinite loops.
- **Init (`0x080007e8`):** a clock init — sets a clock-enable bit, polls a ready flag
  (bit 1 of `[r0,#0x24]`), configures a divider (`0x009F0000` written to `[r1,#8]`,
  bit 18 cleared), then calls `0x80007b0`.
- **Main loop (`0x08000100`):** a **table-driven command dispatcher** — it loads a
  jump table via `adr` + `ldm`, walks entries of `(arg0, arg1, arg2, handler)`, and
  `bx`es to each handler (Thumb bit set). A standard `memcpy` (16/8/4-byte loop) sits
  right after it at `0x800013c`.
- **Role (LIKELY): the button/power companion.** I2C1 (to the main RT1052) + SYSCFG/EXTI
  + GPIOB is the classic shape for "reads the physical buttons, reports them over I2C,
  and handles power/LED signalling". The exact button mapping and power sequencing live
  in the dispatch-table handlers and were **not individually traced** — that is the
  remaining gap for this chip.

### 6.3 RTOS / threads (FOUND)

- Custom RTOS (see §1.4). Thread names found as strings: `main task start`,
  `MusicDecoder Thread`, `Music DMA Thread`, `Music Parse Thread`, `Text Scroll Thread`,
  `First Run Thread`, `Battery Charge Thread`, `USB App Thread`, `MSC Thread`,
  `Debug UART Thread`, `TimerEventThread`, `BT Stack Thread`, `BT Uart Thread`,
  `MainTaskApplication`.
- **Note on those names:** they have no `movw`/`movt` or literal-pool reference (see
  §7). They are referenced via PC-relative `adr` from code placed immediately before
  the string literal — the same mechanism proven for `ape dec error` and `APETAGEX`.
  The threads themselves are real (the decoder/DMA/BT functions they would run are all
  traced and live); only the individual name-registration call sites were not all
  isolated.
- **UI and audio are one binary, separate threads.** The UI code (Z9/Z10-Pro-derived
  on M20, FA5-derived on FA6) and the audio code (decoders → DMA → FlexIO) share the
  image and the RTOS; the `MusicDecoder` / `Music DMA` / `Music Parse` threads are the
  audio side, the UI threads drive the display and touch.

### 6.4 TOUCH-FW — CST836U touch firmware (FOUND)

- 15,416 B. Not ARM code (no vector table — the first bytes are a firmware header).
- The last bytes of the file contain the embedded original filename:
  **`5CPH_2312055_CST836U_DH_XBT_FDT295TP-0295008-V1.hex`**
  (file offset `0x3c05`), and the string **`836u_lib_ver1.0`** sits at offset `0x5ca`.
- **This is the firmware for a Hynitron CST836U capacitive touch controller**
  (the M20's touch panel; the M20 strings also include `CST226SE Detect` and
  `Touch Panel Init success!` / `tp read point error` / `TouchPad Driver` — so the
  M20's main app can detect/program the touch controller, and this blob is the image
  it flashes over I2C). Inner format beyond the header + the trailing filename was not
  reverse-engineered; the CST836U is an 8051-core part, so this is almost certainly
  8051 code, not ARM. No FA6 touch-fw was in the .pkf (FA6 uses a TFT + keys instead).

---

## 7. Method note — the "unreferenced strings" puzzle, solved

During the analysis, 8 strings had no reference findable by the standard methods:
`M20 LDAC DEC OPEN CODEC=0x%X`, `ape dec error = %d`, `M4A aac parse error!`,
`APETAGEX`, `SACDText`, `main task start`, `MusicDecoder Thread`,
`Audio DMA thread start`. No `movw`/`movt` pair, no literal-pool entry, no offset
table, and not even the bare `movw` low half exists for any of them.

The mechanism is **PC-relative `adr` from code placed immediately before the string
literal** — the compiler puts the string literal right after the function that uses
it, so the reference is a 16-bit `adr` reaching ≤1 KB, which the `movw`/pool scans
cannot see. Proven twice:

```
0x80092c6c:  adr r0, #0x10        ; -> 0x80092c80 "ape dec error = %d\n"
0x80092c6e:  bl  <log function>    ; (32-bit bl, next instruction)
0x80055f24:  adr r1, #0x80        ; -> 0x80055fa8 "APETAGEX"
```

The bytes immediately before `ape dec error` (`cd f7 ce f9 00 20 d8 e7 04 46 21 46
04 a0 ...`) decode as real Thumb code (`bl`, `movs`, `b`, `mov`, `adr`), confirming
the region is interleaved code + string literals, not a pure .rodata section. The
same pattern accounts for the remaining six strings; their individual `adr` sites
were not all isolated (the scan only covered the 1 KB *before* each string, and
`adr` can also point forward). The bootloader's `MAINAPP` string has the same status
(no reference found by any method). **Nothing in this doc rests solely on one of
those strings** — every decoder claim is backed by a second, independent piece of
evidence (a magic constant in code, a called function, or a decoder state buffer).

A related tooling lesson: Capstone's linear disassembly **drifts** in this binary
(the `.byte 0x80, 0xf3` artefacts in the dumps are the split halves of 32-bit
instructions, and `0x800013ea` / `0x800022a` show the same). All function dumps in
this doc were taken from known function starts; the linear `dis_*.txt` files should
not be trusted instruction-by-instruction without re-aligning at a function boundary.
Vector values carry the Thumb bit — always clear bit 0 before disassembling
(`0x08000229` → code at `0x08000228`).

---

## 8. M20 vs FA6 — what actually differs

Only **4.8% byte-identical**. The two MAINAPPs share the same skeleton (same vector
table, same RTOS, same FlexIO/eDMA pipeline, same ESS DAC detect, same LDAC decoder
shape) and differ in the feature set around it. Concrete diffs (all FOUND):

| Area | M20 (9.33) | FA6 (9.81) |
|---|---|---|
| RTOS heap | `rtos_memory_heap_64M.c` (64 MB) | `rtos_memory_heap_32M.c` (32 MB) |
| LDAC log tags | `M20 LDAC ...` | `LD33 ...` / `LD20` / `LD21` / `LD22` |
| LDAC state size | `0x3AFC` (15,100 B) | `0x3AF4` (15,092 B) |
| Touch | `CST226SE Detect`, `Touch Panel Init success!`, `tp read point error`, `TouchPad Driver` + separate `M20_touch-fw.bin` (CST836U) | none (no touch-fw in the .pkf) |
| Display driver | — | `TFT Driver %s detect` / `TFT Driver no found!`, `LCD_Saving key drv` |
| UI tree | `UI-1` asset tree, `ui_color.ini`, `yuegaungbaohe` | `UI\HOME\|LIST\|PLAY\|SETUP\|STATUS\|TIME\|CONTROL` (267 `UI\` entries), `UI\SETUP\EQBG.PNG`, `EQFOC*`/`EQNOR*` |
| UI lineage | `Z10pro player`, `src/z9&10pro_ui.cpp` | `FA5 player` (shared FA5/FA6 firmware) |
| CPU string | `MIMXRT1042 cpu start` | `P44E-XV cpu start` |
| HSP / hooks | many `F29D5x` / `[H0B2]` / `[FMTF*]` hook tags with dates (e.g. `GM20_HOOK_F29_D56_FIX3_SIDE_KEY_DOUBLE_CLICK_ACTUAL_ONOFF_PORTABLE_PKF_20260801`), TF speed-test strings (`TF CARD READ TEST`, `[F29D58F1] TFTEST_BEGIN…`), `SLOW / STUTTER RISK` | `P44B` / `P44E` tags (`[P44B][3.5OUT] APPLY…`), `HSP ACTIVE SR=%d CODEC=%d PTR=0x%X` |
| Audio log extras | — | `adc samplerate = %d`, `sample rate = %d`, `usb adc all exit`, `music parse screen start`, `play logo start` |
| Key audio functions | FlexIO init `0x8004ef70`, DMA start `0x8004ebf8`, DAC detect `0x8004cbe0`, DSD `0x8004b9d8`, LDAC config `0x8011932c`, LDAC bind `0x8011b66a` | FlexIO init `0x80043558`, DMA start `0x80043038`, DAC detect `0x80041090`, DSD `0x8003fe88`, LD33 `0x80109d50` |

Both have the same decoder set (FLAC/APE/AAC/WAV/DSD/LDAC, no MP3/Opus/ALAC/Ogg),
the same A2DP codec set, the same ESS DAC detect, and the same FlexIO+eDMA pipeline.
The differences are the product shell: touch vs TFT+keys, UI lineage, heap size, and
the debug/hook instrumentation. The FA6 9.81 "LDAC added" is real (LD33), but M20 9.33
already had an LDAC decoder — so LDAC is not a differentiator between these two
versions, only the log tags differ.

---

## 9. Unknowns (honest list)

1. **MP3** — no evidence in either binary (§3.7). Would be overturned by playing an
   MP3 on the device, or by finding a sync-based detector with no fingerprint.
   The format-dispatch function (the one that calls the FLAC/APE/WAV/DSD probers) was
   not isolated; tracing it would settle MP3 definitively.
2. **AAC decoder library** — no `faad`/`FDK`/`NeAAC` fingerprint. The `esds` parser is
   hand-rolled; the decoder core is unidentified.
3. **DSD modes** — DoP vs native, and DSD64–512 support, not proven. The DMA shape
   (`SADDR+4`, `SOFF=8`) leans DoP; the MCLK function only proves the DSD64 threshold.
4. **Volume / PEQ in the audio path** — not found. EQ is UI-only as far as traced.
5. **Supported PCM sample rates** — the rate table was not isolated; the audio manager
   (`0x800354f0–0x8003570e`) calls FlexIO init four times with different arguments.
6. **`0x401B0000` block identity** — FlexIO base vs a combined clock+FlexIO block
   (§4.2). Needs the RT1052 header. Does not change the pipeline conclusion.
7. **Bootloader jump** — the exact jump to MAINAPP was not isolated; the `MAINAPP`
   filename lookup mechanism is unknown (§6.1).
8. **ARM-MCU handlers** — the dispatch-table entries (button/power functions) were not
   individually disassembled (§6.2).
9. **A2DP codec negotiation** — the selector is a stub, so the actually-negotiated BT
   codec is unknown (§5).
10. **`DTS` strings** — two log strings, referencing function not traced (§3.7).
11. **libFLAC version** — no version string.
12. **SACD ISO playback** — metadata strings exist; full ISO playback unproven.

**What would unblock these:** a proper ARM disassembler with function-boundary
recovery (Ghidra/IDA) instead of linear Capstone — the binary interleaves code and
string literals, so linear disassembly drifts; tracing the audio manager
(`0x800354f0–0x8003570e`) and the format dispatcher (callers of the FLAC sync finder
`0x8000e506`, the APE probe `0x80004ae8`, the WAV probe `0x8001e66e`, the DSD probe
`0x8000b4e0`); and a bench test (play FLAC/MP3/DSD/LDAC on the device and watch the
logs — the log function `0x800908ec` has 255 call sites, so UART output would confirm
the live path).

---

## 10. Appendix — key addresses (M20 unless noted)

| What | M20 | FA6 |
|---|---|---|
| Reset / entry | `0x800013e0` | same |
| Log function | `0x800908ec` (255 callers) | — |
| FLAC sync scanner | `0x8005a0d8` (caller `0x8000e506`) | — |
| APE probe | `0x80004ae8` (magic at `0x80004b4a`) | — |
| APE decode paths | `0x80048050` (≥v3980) / `0x800480e8` | — |
| WAV probe region | `0x8001e66e` (RIFF at `0x8001e750` et al.) | — |
| M4A probe | `0x80012ab8` (`ftyp` at `0x800132c0`) | — |
| DSD probe / position | `0x8000b4e0` (`FRM8` at `0x8000b60a`, `DSD ` at `0x8000b694` et al.) | — |
| DAC detect | `0x8004cbe0` (caller `0x80048212`) | `0x80041090` |
| I2C helpers | `0x8004d628` (35 callers) / `0x8004d678` (16 callers) | — |
| FlexIO I2S init | `0x8004ef70` (callers `0x800354f0/60/04/0e`) | `0x80043558` |
| DMA start | `0x8004ebf8` (caller `0x800355ca`) | `0x80043038` |
| DSD MCLK | `0x8004b9d8` | `0x8003fe88` |
| DSD mode select | `0x8004cb30` | — |
| LDAC config | `0x8011932c` (caller `0x8004ce6e`) | — |
| LDAC RX bind | `0x8011b66a` (caller `0x8011a014`) | — |
| LDAC decode (FA6) | — | `0x80109d50` (LD33) |
| Byteswap helper | `0x80060078` (30 callers) | — |
| Common helper | `0x80060028` (134 callers) | — |
| Bootloader reset | `0x2415` (code `0x2414`) | same |
| ARM-MCU reset | `0x08000229` (code `0x08000228`) | `0x08000119` |
| ARM-MCU init / main | `0x080007e8` / `0x08000100` | — |
| TOUCH-FW | CST836U, `5CPH_2312055_CST836U_DH_XBT_FDT295TP-0295008-V1.hex` | n/a |

*Doc written from static analysis of the extracted binaries in `~/workspace/f-audio-pkf/`.
Container format: see `PKF_FORMAT.md`. No firmware was executed. The .KH key is not
involved and is not recorded here.*

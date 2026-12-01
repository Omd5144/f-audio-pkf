#!/usr/bin/env python3
"""Parse F.Audio .pkf firmware packages (RFPG / VER22 container).

Format (reverse-engineered 2026-11-15 from M20_9.33 and FA6_9.81 packages):
  Header (0x000-0x107, 264 bytes):
    0x000  char[4]  "RFPG" magic
    0x004  u32      entry-table offset (= 0x108)
    0x008  u32      total file size (== file length)
    0x00C  u32      unknown (not CRC32/Adler of file/table/data; see PKF_FORMAT.md)
    0x010  char[4]  "VER2"
    0x014  u8       format sub-version byte (0x32 '2' M20, 0x51 'Q' FA6)
    0x015  u8       0x09 (both files; unknown)
    0x016  u16      0
    0x018  u8       0x08 M20 / 0x07 FA6 (fits the count of system entries:
                     firmware + fonts + unicode.dat + uitext.uid)
    0x019  u8[5]    09 EA 07 A6 00 (identical in both files; unknown,
                     plausibly a pack date: 09 + year 0x07EA=2026 + 0xA6 00)
    0x01E  u32      184384 M20 / 151584 FA6 (unknown)
    0x022-0x0A3     zeros (reserved)
    0x0A4  u32      entry count (124 M20, 274 FA6)
    0x0A8  UTF-16   brand, 32 chars max ("F.AUDIO")
    0x0E8  UTF-16   model, 16 chars max ("M20" / "FA6")
  Entry table at 0x108, 24 bytes per record, little-endian:
    +0x00 u32  data size (stored size)
    +0x04 u32  field B (per-package constant; see PKF_FORMAT.md)
    +0x08 u32  field C (per-package constant, few entries differ)
    +0x0C u32  name length in UTF-16 code units, INCLUDING the NUL
    +0x10 u32  absolute file offset of the UTF-16LE name
    +0x14 u32  absolute file offset of the entry data
  Name table: immediately after the entry table, back-to-back UTF-16LE
  names (no per-name padding beyond the NUL counted in the length).
  Data region: immediately after the name table; entries are contiguous,
  entry[n+1].off == entry[n].off + entry[n].size, last entry ends at EOF.

  Firmware entries (BOOT-LOADER, MAINAPP, ARM-MCU, TOUCH-FW) are CZip:
    "CZip1.00" (8 bytes) + u32 uncompressed length + raw DEFLATE stream
    (zlib wbits=-15) + u32 CRC32(decompressed) with NO final XOR
    (JAMCRC), little-endian. Everything else (fonts, .dat, .uid, .ini,
    .PNG, .RAW) is stored plaintext.

Usage:
  python3 pkf_parse.py FILE.pkf [--list] [--extract-dir DIR] [--entry NAME]
"""
import argparse
import hashlib
import os
import struct
import sys
import zlib

MAGIC = b"RFPG"
CZIP_MAGIC = b"CZip1.00"
TABLE_OFF = 0x108
REC_SIZE = 24


class PkfError(Exception):
    pass


def parse_header(d):
    if d[:4] != MAGIC:
        raise PkfError("bad magic %r" % d[:4])
    table_off, total_size, unk_0c = struct.unpack_from("<III", d, 4)
    ver = d[0x10:0x14]
    subver = d[0x14]
    b15, b18 = d[0x15], d[0x18]
    tail = d[0x19:0x1E]
    unk_1e = struct.unpack_from("<I", d, 0x1E)[0]
    count = struct.unpack_from("<I", d, 0xA4)[0]
    brand = d[0xA8:0xE8].decode("utf-16le", errors="replace").split("\x00")[0]
    model = d[0xE8:0x108].decode("utf-16le", errors="replace").split("\x00")[0]
    return {
        "table_off": table_off, "total_size": total_size, "unk_0c": unk_0c,
        "ver": ver, "subver": subver, "b15": b15, "b18": b18,
        "tail_19": tail, "unk_1e": unk_1e, "count": count,
        "brand": brand, "model": model,
    }


def parse_entries(d, hdr):
    recs = []
    for i in range(hdr["count"]):
        off = hdr["table_off"] + i * REC_SIZE
        size, b, c, namelen, nameoff, dataoff = struct.unpack_from("<IIIIII", d, off)
        raw = d[nameoff:nameoff + namelen * 2]
        name = raw.decode("utf-16le", errors="replace").rstrip("\x00")
        recs.append({"i": i, "size": size, "b": b, "c": c, "namelen": namelen,
                     "nameoff": nameoff, "off": dataoff, "name": name})
    return recs


def czip_decompress(blob):
    """Decompress one CZip entry blob; returns (plaintext, uncompressed_len).

    Layout: "CZip1.00" + u32 uncompressed_len + raw DEFLATE stream
    + u32 CRC32(decompressed) with NO final XOR (JAMCRC), little-endian.
    """
    if blob[:8] != CZIP_MAGIC:
        raise PkfError("not a CZip entry")
    (unc_len,) = struct.unpack_from("<I", blob, 8)
    dec = zlib.decompressobj(-15)
    out = dec.decompress(blob[12:-4])
    if not dec.eof or dec.unused_data or dec.unconsumed_tail:
        raise PkfError("deflate stream does not end cleanly before trailer")
    if len(out) != unc_len:
        raise PkfError(f"decompressed {len(out)} != header {unc_len}")
    (trailer_crc,) = struct.unpack_from("<I", blob, len(blob) - 4)
    if trailer_crc != (zlib.crc32(out) ^ 0xFFFFFFFF):
        raise PkfError(f"trailer CRC mismatch: {trailer_crc:#010x} != "
                       f"{zlib.crc32(out) ^ 0xFFFFFFFF:#010x}")
    return out, unc_len


def entry_data(d, rec):
    return d[rec["off"]:rec["off"] + rec["size"]]


def main():
    ap = argparse.ArgumentParser(description="Parse F.Audio .pkf packages")
    ap.add_argument("pkf")
    ap.add_argument("--list", action="store_true", help="print entry table")
    ap.add_argument("--extract-dir", help="extract all entries (CZip decoded)")
    ap.add_argument("--entry", help="extract one entry by name to stdout")
    args = ap.parse_args()

    d = open(args.pkf, "rb").read()
    hdr = parse_header(d)
    if hdr["total_size"] != len(d):
        print(f"WARNING: header size {hdr['total_size']} != file size {len(d)}",
              file=sys.stderr)
    recs = parse_entries(d, hdr)

    # structural verification
    assert hdr["table_off"] + hdr["count"] * REC_SIZE == recs[0]["nameoff"], \
        "name table does not start right after entry table"
    for i in range(len(recs) - 1):
        assert recs[i]["off"] + recs[i]["size"] == recs[i + 1]["off"], \
            f"data not contiguous at entry {i}"
    assert recs[-1]["off"] + recs[-1]["size"] == len(d), "last entry != EOF"
    assert recs[0]["off"] == recs[0]["nameoff"] + sum(
        r["namelen"] * 2 for r in recs), "name table size mismatch"

    print(f"{args.pkf}: {len(d)} bytes, brand={hdr['brand']!r} "
          f"model={hdr['model']!r} ver={hdr['ver']!r} subver={hdr['subver']:#x} "
          f"entries={hdr['count']}", file=sys.stderr if args.entry else sys.stdout)
    print(f"  header: table_off={hdr['table_off']:#x} unk_0c={hdr['unk_0c']:#010x} "
          f"b15={hdr['b15']:#x} b18={hdr['b18']:#x} tail19={hdr['tail_19'].hex()} "
          f"unk_1e={hdr['unk_1e']}", file=sys.stderr if args.entry else sys.stdout)
    print(f"  regions: header [0x0-0x107], table [0x108-0x{recs[0]['nameoff'] - 1:x}], "
          f"names [0x{recs[0]['nameoff']:x}-0x{recs[0]['off'] - 1:x}], "
          f"data [0x{recs[0]['off']:x}-0x{len(d) - 1:x}]",
          file=sys.stderr if args.entry else sys.stdout)

    if args.list:
        for r in recs:
            blob = entry_data(d, r)
            kind = "CZip" if blob[:8] == CZIP_MAGIC else (
                "PNG" if blob[:8].startswith(b"\x89PNG") else "raw")
            print(f"  [{r['i']:3d}] {r['name']:28s} off={r['off']:#08x} "
                  f"size={r['size']:8d} B={r['b']:#010x} C={r['c']:#010x} {kind}")

    if args.entry:
        want = [r for r in recs if r["name"] == args.entry]
        if not want:
            print(f"no entry named {args.entry!r}", file=sys.stderr)
            return 1
        blob = entry_data(d, want[0])
        if blob[:8] == CZIP_MAGIC:
            blob, _ = czip_decompress(blob)
        sys.stdout.buffer.write(blob)
        return 0

    if args.extract_dir:
        os.makedirs(args.extract_dir, exist_ok=True)
        for r in recs:
            blob = entry_data(d, r)
            if blob[:8] == CZIP_MAGIC:
                blob, _ = czip_decompress(blob)
            safe = r["name"].replace("\\", "_").replace("/", "_")
            path = os.path.join(args.extract_dir, f"{r['i']:03d}_{safe}")
            open(path, "wb").write(blob)
            print(f"  wrote {path} ({len(blob)} B, "
                  f"sha256={hashlib.sha256(blob).hexdigest()[:16]}...)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

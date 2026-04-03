#!/usr/bin/env python3
"""
Decode JRCE .fls files based on reverse engineering of PdlFlash.exe.

Pipeline (inferred):
1) Decode 0x28-byte header obfuscation
2) Huffman-like bitstream decode of payload into "raw" data
3) Optionally parse Motorola S-record text into flat binary image
"""

from __future__ import annotations

import argparse
import pathlib
import re
import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple


MAGIC = b"JRCE"
HEADER_SIZE = 0x28


def bswap32(v: int) -> int:
    return struct.unpack("<I", struct.pack(">I", v))[0]


def decode_header_obfuscation(h: bytes) -> bytes:
    if len(h) != HEADER_SIZE:
        raise ValueError("header must be 0x28 bytes")
    x = bytearray(h)

    # 4011a0: endian swap on dword +4 and +8
    v4 = struct.unpack_from("<I", x, 4)[0]
    v8 = struct.unpack_from("<I", x, 8)[0]
    struct.pack_into("<I", x, 4, bswap32(v4))
    struct.pack_into("<I", x, 8, bswap32(v8))

    # 4011a0: XOR 10 bytes at +0x0c and +0x16 with key bytes at +0x20..+0x27 (mod 8)
    for i in range(10):
        x[0x0C + i] ^= x[0x20 + (i & 7)]
    for i in range(10):
        x[0x16 + i] ^= x[0x20 + (i & 7)]

    return bytes(x)


@dataclass
class FlsHeader:
    raw: bytes
    dec: bytes
    payload_out_len: int
    payload_file_len_minus_header: int
    ident_a: bytes
    ident_b: bytes
    key: bytes


def parse_header(file_bytes: bytes) -> FlsHeader:
    if len(file_bytes) < HEADER_SIZE:
        raise ValueError("file too small")
    raw = file_bytes[:HEADER_SIZE]
    dec = decode_header_obfuscation(raw)

    if dec[:4] != MAGIC:
        raise ValueError("bad magic after decode")

    # PdlFlash validates sign bit of dword@+4 and uses dword@+8 as allocation size.
    d4 = struct.unpack_from("<I", dec, 4)[0]
    d8 = struct.unpack_from("<I", dec, 8)[0]
    if (d4 & 0x80000000) == 0:
        raise ValueError("header field@+4 sign bit not set")

    ident_a = dec[0x0C:0x16]
    ident_b = dec[0x16:0x20]
    key = dec[0x20:0x28]

    return FlsHeader(
        raw=raw,
        dec=dec,
        payload_out_len=d8,
        payload_file_len_minus_header=len(file_bytes) - HEADER_SIZE,
        ident_a=ident_a,
        ident_b=ident_b,
        key=key,
    )


class BitReader:
    # 401550 equivalent: MSB-first bit order per byte.
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0
        self.bit = 7
        self.cur = 0

    def read_bit(self) -> int:
        if self.bit < 0:
            self.bit = 7
        if self.bit == 7:
            if self.pos >= len(self.data):
                raise EOFError("bitstream eof")
            self.cur = self.data[self.pos]
            self.pos += 1
        b = (self.cur >> self.bit) & 1
        self.bit -= 1
        return b

    def bytes_consumed(self) -> int:
        return self.pos


def read_gamma(br: BitReader) -> int:
    # 4015f0
    zeros = 0
    if br.read_bit() == 0:
        zeros += 1
        while br.read_bit() == 0:
            zeros += 1
    if zeros == 0:
        return 1
    v = 1
    for _ in range(zeros):
        v = (v << 1) | br.read_bit()
    return v


def read_code_lengths(br: BitReader, n: int = 0x100) -> List[int]:
    # 401590
    out: List[int] = [0] * n
    prev = 0
    for i in range(n):
        if br.read_bit() == 1:
            prev = read_gamma(br) ^ prev
        out[i] = prev
    return out


def build_canonical_codes(lengths: List[int], max_bits: int = 16) -> Dict[Tuple[int, int], int]:
    counts = [0] * (max_bits + 1)
    for ln in lengths:
        if ln < 0 or ln > max_bits:
            raise ValueError(f"invalid code length {ln}")
        if ln:
            counts[ln] += 1

    next_code = [0] * (max_bits + 1)
    code = 0
    for bits in range(1, max_bits + 1):
        code = (code + counts[bits - 1]) << 1
        next_code[bits] = code

    table: Dict[Tuple[int, int], int] = {}
    for sym, ln in enumerate(lengths):
        if ln == 0:
            continue
        c = next_code[ln]
        table[(ln, c)] = sym
        next_code[ln] += 1
    return table


def decode_payload_huffman(payload: bytes, out_len: int) -> bytes:
    br = BitReader(payload)
    lengths = read_code_lengths(br, 0x100)
    table = build_canonical_codes(lengths, 16)

    out = bytearray()
    max_bits = 16
    while len(out) < out_len:
        code = 0
        matched = False
        for ln in range(1, max_bits + 1):
            code = (code << 1) | br.read_bit()
            sym = table.get((ln, code))
            if sym is not None:
                out.append(sym & 0xFF)
                matched = True
                break
        if not matched:
            raise ValueError(f"failed to decode symbol at out[{len(out)}]")
    return bytes(out)


def looks_like_srec(data: bytes) -> bool:
    head = data[:4096]
    return (b"S1" in head or b"S2" in head or b"S3" in head) and b"\nS" in head


def parse_srec_lines(data: bytes) -> List[Tuple[int, bytes]]:
    # tolerant line parser
    text = data.decode("ascii", errors="ignore")
    lines = [ln.strip() for ln in text.splitlines() if ln.strip().startswith("S")]
    recs: List[Tuple[int, bytes]] = []
    for ln in lines:
        if len(ln) < 4:
            continue
        typ = ln[1]
        if typ not in "123":
            continue
        try:
            cnt = int(ln[2:4], 16)
            body = bytes.fromhex(ln[4:])
        except Exception:
            continue
        # addr bytes by S-record type
        addr_len = {"1": 2, "2": 3, "3": 4}[typ]
        if len(body) < cnt:
            continue
        rec = body[:cnt]
        if len(rec) < addr_len + 1:
            continue
        addr = int.from_bytes(rec[:addr_len], "big")
        data_bytes = rec[addr_len:-1]  # skip checksum
        recs.append((addr, data_bytes))
    return recs


def srec_to_flat_binary(recs: List[Tuple[int, bytes]], fill: int = 0xFF) -> Tuple[bytes, int]:
    if not recs:
        return b"", 0
    lo = min(a for a, _ in recs)
    hi = max(a + len(d) for a, d in recs)
    out = bytearray([fill] * (hi - lo))
    for addr, data in recs:
        off = addr - lo
        out[off : off + len(data)] = data
    return bytes(out), lo


def main() -> int:
    ap = argparse.ArgumentParser(description="Decode JRCE .fls into raw payload.")
    ap.add_argument("input", help="input .fls path")
    ap.add_argument("-o", "--out", help="output raw path (default: <input>.raw)")
    ap.add_argument("--dump-header", action="store_true", help="print decoded header fields")
    ap.add_argument(
        "--srec-bin",
        action="store_true",
        help="if decoded payload looks like S-record text, emit flat .bin too",
    )
    args = ap.parse_args()

    in_path = pathlib.Path(args.input)
    b = in_path.read_bytes()
    h = parse_header(b)
    payload = b[HEADER_SIZE:]

    raw = decode_payload_huffman(payload, h.payload_out_len)

    out_path = pathlib.Path(args.out) if args.out else in_path.with_suffix(in_path.suffix + ".raw")
    out_path.write_bytes(raw)
    print(f"[ok] raw written: {out_path} ({len(raw)} bytes)")

    if args.dump_header:
        print(f"magic={h.dec[:4]!r}")
        print(f"field4=0x{struct.unpack_from('<I', h.dec, 4)[0]:08X}")
        print(f"out_len={h.payload_out_len}")
        print(f"ident_a={h.ident_a!r}")
        print(f"ident_b={h.ident_b!r}")
        print(f"key={h.key.hex(' ')}")

    if args.srec_bin and looks_like_srec(raw):
        recs = parse_srec_lines(raw)
        if recs:
            flat, base = srec_to_flat_binary(recs)
            bin_path = out_path.with_suffix(out_path.suffix + ".bin")
            bin_path.write_bytes(flat)
            print(f"[ok] srec flat bin: {bin_path} ({len(flat)} bytes, base=0x{base:08X})")
        else:
            print("[warn] S-record text detected but records could not be parsed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

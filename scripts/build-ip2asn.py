#!/usr/bin/env python3
"""
Reproducible builder for Backdit's offline IP-to-ASN lookup table (`data/ip2asn.bin.zst`).

Data source: https://iptoasn.com/data/ip2asn-combined.tsv.gz (PDDL / Public Domain)
Format (`BKDTASN1`, Zstd-compressed):
  - Header (16 bytes): b"BKDTASN1" + u32_le(v4_count) + u32_le(v6_count)
  - IPv4 entries (v4_count): delta-encoded ULEB128 varints (gap, span, asn)
    where start_i = (prev_end + gap) for i > 0 else gap, end_i = start_i + span
  - IPv6 entries (v6_count): delta-encoded ULEB128 varints (gap_u128, span_u128, asn)

Guardrails:
  - Strips `asn == 0` ("Not routed") rows so unrouted ranges never collide in AS0.
  - Sorts non-overlapping ranges and merges adjacent ranges with identical ASN.
"""

from __future__ import annotations

import argparse
import gzip
import ipaddress
import os
import struct
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_URL = "https://iptoasn.com/data/ip2asn-combined.tsv.gz"
MAGIC = b"BKDTASN1"


def compress_zstd(data: bytes, level: int = 19) -> bytes:
    try:
        from compression import zstd as stdlib_zstd  # Python 3.14+

        return stdlib_zstd.compress(data, level=level)
    except ImportError:
        try:
            import zstandard  # type: ignore

            return zstandard.ZstdCompressor(level=level).compress(data)
        except ImportError as exc:
            raise RuntimeError(
                "Zstd compression requires Python 3.14+ (compression.zstd) or `pip install zstandard`."
            ) from exc


def encode_varint(val: int, out: bytearray) -> None:
    if val < 0:
        raise ValueError(f"negative varint value: {val}")
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            break


def normalize_and_merge(ranges: list[tuple[int, int, int]]) -> list[tuple[int, int, int]]:
    if not ranges:
        return []
    ranges.sort(key=lambda r: (r[0], r[1]))
    merged: list[tuple[int, int, int]] = []
    for start, end, asn in ranges:
        if asn == 0 or end < start:
            continue
        if not merged:
            merged.append((start, end, asn))
            continue
        p_start, p_end, p_asn = merged[-1]
        if start <= p_end:
            # Overlapping range from upstream table: keep non-overlapping tail if any.
            if end <= p_end:
                continue
            start = p_end + 1
        if start == p_end + 1 and asn == p_asn:
            merged[-1] = (p_start, end, p_asn)
        else:
            merged.append((start, end, asn))
    return merged


def parse_tsv_gz(tsv_gz_bytes: bytes) -> tuple[list[tuple[int, int, int]], list[tuple[int, int, int]]]:
    v4: list[tuple[int, int, int]] = []
    v6: list[tuple[int, int, int]] = []
    raw = gzip.decompress(tsv_gz_bytes)
    for line in raw.splitlines():
        if not line:
            continue
        parts = line.split(b"\t")
        if len(parts) < 3:
            continue
        try:
            asn = int(parts[2])
        except ValueError:
            continue
        if asn <= 0 or asn > 0xFFFFFFFF:
            continue
        start_s = parts[0].decode("ascii")
        end_s = parts[1].decode("ascii")
        start_ip = ipaddress.ip_address(start_s)
        end_ip = ipaddress.ip_address(end_s)
        if start_ip.version != end_ip.version:
            continue
        if start_ip.version == 4:
            v4.append((int(start_ip), int(end_ip), asn))
        else:
            v6.append((int(start_ip), int(end_ip), asn))
    return normalize_and_merge(v4), normalize_and_merge(v6)


def encode_table(
    v4: list[tuple[int, int, int]], v6: list[tuple[int, int, int]]
) -> bytes:
    buf = bytearray()
    buf.extend(MAGIC)
    buf.extend(struct.pack("<II", len(v4), len(v6)))

    prev_end = 0
    for idx, (start, end, asn) in enumerate(v4):
        gap = start if idx == 0 else (start - prev_end)
        span = end - start
        encode_varint(gap, buf)
        encode_varint(span, buf)
        encode_varint(asn, buf)
        prev_end = end

    prev_end = 0
    for idx, (start, end, asn) in enumerate(v6):
        gap = start if idx == 0 else (start - prev_end)
        span = end - start
        encode_varint(gap, buf)
        encode_varint(span, buf)
        encode_varint(asn, buf)
        prev_end = end

    return bytes(buf)


def main() -> int:
    parser = argparse.ArgumentParser(description="Build Backdit offline IP-to-ASN table.")
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional local path to ip2asn-combined.tsv.gz (downloads from iptoasn.com if omitted).",
    )
    parser.add_argument(
        "--url",
        default=DEFAULT_URL,
        help=f"Source URL when --input is omitted (default: {DEFAULT_URL}).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "data" / "ip2asn.bin.zst",
        help="Destination path for compressed binary table.",
    )
    parser.add_argument(
        "--level",
        type=int,
        default=19,
        help="Zstd compression level (default: 19).",
    )
    args = parser.parse_args()

    if args.input is not None:
        tsv_gz = args.input.read_bytes()
        source_desc = str(args.input)
    else:
        req = urllib.request.Request(
            args.url,
            headers={"User-Agent": "backdit-ip2asn-builder/0.1.18"},
        )
        with urllib.request.urlopen(req, timeout=60) as resp:
            tsv_gz = resp.read()
        source_desc = args.url

    v4, v6 = parse_tsv_gz(tsv_gz)
    raw_bin = encode_table(v4, v6)
    compressed = compress_zstd(raw_bin, level=args.level)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(compressed)

    utc_date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    print(f"Source:        {source_desc}")
    print(f"Snapshot UTC:  {utc_date}")
    print(f"IPv4 ranges:   {len(v4):,} (asn==0 stripped & merged)")
    print(f"IPv6 ranges:   {len(v6):,} (asn==0 stripped & merged)")
    print(f"Raw binary:    {len(raw_bin):,} bytes ({len(raw_bin) / (1024 * 1024):.2f} MiB)")
    print(f"Compressed:    {len(compressed):,} bytes ({len(compressed) / (1024 * 1024):.2f} MiB)")
    print(f"Written to:    {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

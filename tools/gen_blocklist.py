#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Ramy Reda. EspHOLE: https://github.com/RamyRedaM/EspHOLE-using-ESP32-only
"""
gen_blocklist.py : builds blocklist.bin for EspHOLE S3 (firmware S3-3.0+)

Optional: the board downloads its lists by itself. Use this tool only for a
custom list built on your PC (then upload it from the dashboard).

By default it uses the SAME sources and allowlist as the firmware: it reads
them from firmware/esphole_s3/config.h. For the same input it writes a file
that is byte-for-byte identical to the one the board builds.

File format EHB2 (little-endian):
    b"EHB2" | u32 count | u8 bucket_bits (14) | 3 x 0
    u32 index[16385]      start of each bucket, index[16384] = count
    u32 entries[count]    low 32 bits of each 46-bit key, sorted in its bucket
  key = fmix64(fnv1a64(domain)) >> 18   (bucket = key >> 32)

Accepted input formats (mixed freely):
    hosts files      0.0.0.0 ads.example.com
    plain lists      ads.example.com
    adblock lists    ||ads.example.com^

Examples:
    python3 gen_blocklist.py                       # same lists as the board
    python3 gen_blocklist.py -s https://example.org/list.txt -s mylist.txt
    python3 gen_blocklist.py --allow allow.txt --max 300000
"""
import argparse
import os
import re
import struct
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG_H = os.path.join(HERE, "..", "firmware", "esphole_s3", "config.h")
BUCKET_BITS = 14
BUCKETS = 1 << BUCKET_BITS
LIST_CAP = 340000
M64 = (1 << 64) - 1

SKIP = {
    "localhost", "localhost.localdomain", "local", "broadcasthost",
    "ip6-localhost", "ip6-loopback", "ip6-localnet", "ip6-mcastprefix",
    "ip6-allnodes", "ip6-allrouters", "ip6-allhosts", "0.0.0.0",
}
LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


# ------------------------------------------------- must match core.cpp ----
def fnv1a64(s: str) -> int:
    h = 14695981039346656037
    for b in s.encode("latin-1"):
        h ^= b
        h = (h * 1099511628211) & M64
    return h


def fmix64(k: int) -> int:
    k ^= k >> 33; k = (k * 0xFF51AFD7ED558CCD) & M64
    k ^= k >> 33; k = (k * 0xC4CEB9FE1A85EC53) & M64
    k ^= k >> 33
    return k


def domain_key(d: str) -> int:
    return fmix64(fnv1a64(d)) >> 18          # 46 bits


def valid_domain(d: str) -> bool:
    n = len(d)
    if n < 3 or n > 253:
        return False
    dot = alpha = False
    label = 0
    for i, c in enumerate(d):
        if c == ".":
            if i == 0 or d[i - 1] == ".":
                return False
            dot = True; label = 0
            continue
        label += 1
        if label > 63:
            return False
        if "a" <= c <= "z" or c in "-_":
            alpha = True
            continue
        if "0" <= c <= "9":
            continue
        return False
    if d.endswith(".") or not dot or not alpha:
        return False
    return d not in SKIP


def normalize(d: str):
    d = d.translate(LOWER).rstrip(".")
    return d if valid_domain(d) else None


def looks_like_ip(t: str) -> bool:
    return all(c in "0123456789.:abcdef" for c in t)


def parse_line(line: str):
    """Mirror of core::parseListLine (C). Yields domains."""
    line = line.split("#", 1)[0].translate(LOWER).lstrip(" \t")
    if not line or line[0] in "![":
        return
    if line.startswith("||"):
        end = line.find("^")
        if end < 0 or "$" in line:
            return
        d = normalize(line[2:end])
        if d:
            yield d
        return
    toks = [t for t in re.split(r"[ \t\r]", line) if t][:8]
    if len(toks) == 1:
        d = normalize(toks[0])
        if d:
            yield d
    elif len(toks) >= 2 and looks_like_ip(toks[0]):
        for t in toks[1:]:
            d = normalize(t)
            if d:
                yield d


def domain_match(name: str, d: str) -> bool:
    return name == d or name.endswith("." + d)


# ------------------------------------------------------------- inputs ----
def config_strings(array_name: str):
    """Reads the un-commented strings of a C array in config.h."""
    try:
        text = open(CONFIG_H, encoding="utf-8").read()
    except OSError:
        return []
    m = re.search(array_name + r"\[\]\s*=\s*\{(.*?)\};", text, re.S)
    if not m:
        return []
    out = []
    for raw in m.group(1).splitlines():
        code = raw.split("//", 1)[0]
        out += re.findall(r'"([^"]+)"', code)
    return out


def read_source(src: str) -> str:
    if os.path.exists(src):
        with open(src, "rb") as f:
            return f.read().decode("latin-1")
    print(f"  downloading {src}")
    req = urllib.request.Request(src, headers={"User-Agent": "esphole-gen/3.0"})
    with urllib.request.urlopen(req, timeout=90) as r:
        return r.read().decode("latin-1")


def main():
    ap = argparse.ArgumentParser(description="Build blocklist.bin (EHB2) for EspHOLE S3")
    ap.add_argument("-s", "--source", action="append",
                    help="URL or file (repeatable). Default: the sources in config.h")
    ap.add_argument("--allow", help="file with domains never to block (default: ALLOWLIST in config.h)")
    ap.add_argument("--max", type=int, default=LIST_CAP, help=f"max domains (default {LIST_CAP} = firmware limit)")
    ap.add_argument("-o", "--output", default=os.path.join(HERE, "data", "blocklist.bin"))
    a = ap.parse_args()

    sources = a.source or config_strings("BLOCKLIST_SOURCES")
    if not sources:
        sys.exit("No sources: use -s URL_or_file")
    if a.allow:
        with open(a.allow, encoding="utf-8") as f:
            allow = [l.split("#")[0].strip().lower() for l in f if l.split("#")[0].strip()]
    else:
        allow = config_strings("ALLOWLIST")

    keys = set()
    for src in sources:
        before = len(keys)
        try:
            text = read_source(src)
        except Exception as e:
            sys.exit(f"ERROR: could not read {src}: {e}")
        for raw in text.split("\n"):
            for d in parse_line(raw[:511]):                 # the board reads 511 chars per line
                if any(domain_match(d, x) for x in allow):
                    continue
                keys.add(domain_key(d))
        print(f"  {src}: +{len(keys) - before} domains")
    if not keys:
        sys.exit("No domains found, nothing written.")

    keys = sorted(keys)
    if len(keys) > a.max:
        print(f"  WARNING: {len(keys)} domains, keeping {a.max} (the board's limit)")
        keys = keys[: a.max]
    count = len(keys)
    index = [0] * (BUCKETS + 1)
    for k in keys:
        index[(k >> 32) + 1] += 1
    for b in range(BUCKETS):
        index[b + 1] += index[b]
    os.makedirs(os.path.dirname(os.path.abspath(a.output)), exist_ok=True)
    with open(a.output, "wb") as f:
        f.write(b"EHB2" + struct.pack("<IB3x", count, BUCKET_BITS))
        f.write(struct.pack(f"<{BUCKETS + 1}I", *index))
        f.write(struct.pack(f"<{count}I", *[k & 0xFFFFFFFF for k in keys]))
    size = 12 + 4 * (BUCKETS + 1) + 4 * count
    print(f"\nWrote {a.output}: {count} domains, {size / 1024:.0f} KB")
    print("Upload it from the dashboard (http://esphole.local > Settings > Upload my own blocklist.bin).")


if __name__ == "__main__":
    main()

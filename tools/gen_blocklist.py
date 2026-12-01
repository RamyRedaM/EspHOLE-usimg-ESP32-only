#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Ramy Reda. EspHOLE: https://github.com/RamyRedaM/EspHOLE-using-ESP32-only
"""
gen_blocklist.py : builds data/blocklist.bin for EspHOLE S3

File format (little-endian):
    b"EHB1" | uint32 count | count x uint32 FNV-1a hashes (sorted, unique)

Accepted input formats (mixed freely):
    hosts files      0.0.0.0 ads.example.com
    plain lists      ads.example.com
    adblock lists    ||ads.example.com^

Examples:
    python3 gen_blocklist.py                       # default StevenBlack list
    python3 gen_blocklist.py -s https://example.org/list.txt -s mylist.txt
    python3 gen_blocklist.py --allow allow.txt --max 100000
"""
import argparse
import os
import re
import struct
import sys
import urllib.request

DEFAULT_SOURCES = [
    "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
]

SKIP = {
    "localhost", "localhost.localdomain", "local", "broadcasthost",
    "ip6-localhost", "ip6-loopback", "ip6-localnet", "ip6-mcastprefix",
    "ip6-allnodes", "ip6-allrouters", "ip6-allhosts", "0.0.0.0",
}
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")
IP_RE = re.compile(r"^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]*:[0-9a-f:]*)$")


def fnv1a(s: str) -> int:
    """Must match fnv1a() in firmware/esphole_s3/esphole.cpp exactly."""
    h = 0x811C9DC5
    for b in s.encode("ascii"):
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def read_source(src: str) -> str:
    if os.path.exists(src):
        with open(src, encoding="utf-8", errors="ignore") as f:
            return f.read()
    print(f"  downloading {src}")
    req = urllib.request.Request(src, headers={"User-Agent": "esphole-gen/1.0"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode("utf-8", errors="ignore")


def parse(text: str):
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip().lower()
        if not line or line.startswith("!") or line.startswith("["):
            continue
        if line.startswith("||"):                      # adblock syntax
            if "$" in line or not line.endswith("^"):
                continue
            cands = [line[2:-1]]
        else:
            tokens = line.split()
            if len(tokens) >= 2 and IP_RE.match(tokens[0]):
                cands = tokens[1:]
            elif len(tokens) == 1:
                cands = tokens
            else:
                continue
        for d in cands:
            d = d.rstrip(".")
            if d in SKIP or not d.isascii() or not DOMAIN_RE.match(d):
                continue
            yield d


def matches(name: str, parent: str) -> bool:
    return name == parent or name.endswith("." + parent)


def collapse(domains):
    """Drop entries already covered by a blocked parent (firmware blocks subdomains)."""
    s = set(domains)
    out = []
    for d in domains:
        parts = d.split(".")
        if any(".".join(parts[i:]) in s for i in range(1, len(parts) - 1)):
            continue
        out.append(d)
    return out


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description="Build blocklist.bin for ESPHole")
    ap.add_argument("-s", "--source", action="append",
                    help="URL or file (repeatable). Default: StevenBlack hosts")
    ap.add_argument("--allow", help="file with domains to never block (one per line)")
    ap.add_argument("--max", type=int, default=150000,
                    help="max domains to keep (default 150000, about 600 KB)")
    ap.add_argument("--no-collapse", action="store_true",
                    help="keep subdomains of blocked parents (use with BLOCK_SUBDOMAINS 0)")
    ap.add_argument("-o", "--output", default=os.path.join(here, "data", "blocklist.bin"))
    a = ap.parse_args()

    sources = a.source or DEFAULT_SOURCES
    seen = {}
    for src in sources:
        try:
            before = len(seen)
            for d in parse(read_source(src)):
                seen.setdefault(d, None)
            print(f"  {src}: +{len(seen) - before} domains")
        except Exception as e:
            print(f"  WARNING: could not read {src}: {e}", file=sys.stderr)
    domains = list(seen)

    if a.allow:
        with open(a.allow, encoding="utf-8") as f:
            allow = [l.split("#")[0].strip().lower() for l in f if l.split("#")[0].strip()]
        domains = [d for d in domains if not any(matches(d, x) for x in allow)]

    if not a.no_collapse:
        n0 = len(domains)
        domains = collapse(domains)
        print(f"  collapsed {n0 - len(domains)} subdomains already covered by a parent")

    if len(domains) > a.max:
        print(f"  trimming {len(domains)} -> {a.max} (raise --max if your board has PSRAM)")
        domains = domains[: a.max]

    hashes = sorted({fnv1a(d) for d in domains})
    if not hashes:
        sys.exit("No domains found, nothing written.")

    os.makedirs(os.path.dirname(os.path.abspath(a.output)), exist_ok=True)
    with open(a.output, "wb") as f:
        f.write(struct.pack("<4sI", b"EHB1", len(hashes)))
        f.write(struct.pack(f"<{len(hashes)}I", *hashes))

    kb = (8 + 4 * len(hashes)) / 1024
    print(f"\nWrote {a.output}: {len(hashes)} domains, {kb:.0f} KB")
    print("Upload it from the web page (http://esphole.local) or with the LittleFS uploader.")


if __name__ == "__main__":
    main()

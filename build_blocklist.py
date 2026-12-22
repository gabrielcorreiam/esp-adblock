#!/usr/bin/env python3
"""Download DNS blocklists and build a sorted 48-bit FNV-1a database."""
import argparse
import ipaddress
import re
import struct
import urllib.request
from pathlib import Path

SOURCES = {
    "HaGeZi Pro mini": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro.mini-onlydomains.txt",
    "StevenBlack hosts": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
}
LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
MASK48 = (1 << 48) - 1


def normalize(candidate):
    candidate = candidate.strip().lower().rstrip(".")
    if not candidate or candidate.startswith("#"):
        return None
    try:
        candidate = candidate.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    if len(candidate) > 253 or "." not in candidate:
        return None
    labels = candidate.split(".")
    if any(not LABEL.fullmatch(label) for label in labels):
        return None
    return candidate


def extract_domains(text):
    domains = set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        fields = line.split()
        try:
            ipaddress.ip_address(fields[0])
            fields = fields[1:]
        except ValueError:
            pass
        for field in fields:
            domain = normalize(field)
            if domain:
                domains.add(domain)
    return domains


def fnv1a48(domain):
    value = 0xCBF29CE484222325
    for byte in domain.encode("ascii"):
        value = ((value ^ byte) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return value & MASK48


def download(url):
    request = urllib.request.Request(url, headers={"User-Agent": "esp-dns-blocklist-builder/1.0"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read().decode("utf-8-sig", errors="replace")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", nargs="?", default="blocklist.bin", help="output binary file")
    parser.add_argument("--upload", metavar="URL", help="envia ao ESP após gerar, ex.: http://adblock.local")
    args = parser.parse_args()

    domains = set()
    for name, url in SOURCES.items():
        found = extract_domains(download(url))
        if not found:
            raise SystemExit(f"No domains parsed from {name}; refusing to write an empty or partial database.")
        domains.update(found)
        print(f"{name}: {len(found):,} domains")

    hashes = sorted({fnv1a48(domain) for domain in domains})
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("wb") as file:
        file.write(b"UBL1")
        file.write(struct.pack(">I", len(hashes)))
        for value in hashes:
            file.write(value.to_bytes(6, "big"))
    print(f"Unique domains: {len(domains):,}; unique hashes: {len(hashes):,}")
    print(f"Wrote {output} ({8 + 6 * len(hashes):,} bytes)")
    print("Format: UBL1 + 32-bit big-endian count + sorted 48-bit big-endian FNV-1a hashes")
    if args.upload:
        upload(output, args.upload)


def upload(path, base_url):
    data = Path(path).read_bytes()
    url = base_url.rstrip("/") + "/api/blocklist"
    request = urllib.request.Request(
        url, data=data, method="POST",
        headers={"X-AdBlock": "1", "Content-Type": "application/octet-stream"},
    )
    with urllib.request.urlopen(request, timeout=120) as response:
        print(f"Enviado para {url}: {response.read().decode()}")


if __name__ == "__main__":
    main()

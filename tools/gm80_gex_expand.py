#!/usr/bin/env python3
"""Expand project extension packages: <proj>/extensions/*.gex -> .ged/.dat (+help/.lib).

GMSave loads whichever *.ged it finds in a project's extensions/ folder, so the
GEnerate step has to happen before the project is opened. This keeps the
conversion out of the IDE plugin: the plugin only resolves paths.

Rules (reverse-engineered from GameMaker 8.0's own installer, then verified
byte-for-byte against packages it installed):

  .gex layout   u32 magic(1234321) | u32 version(701) | u32 seed | GED stream
                | [helpfile zlib block] | per-file zlib blocks
                bytes[0..12] are clear; bytes[13..] go through the GMKrypt
                substitution table derived from `seed`.

  .ged          decrypted GED stream, `editable` dword forced to 0, and the
                helpfile field rewritten from the packager's absolute source
                path to a bare "<PackageName><ext>".

  .dat          u32 seed, then per non-library file: u32 length + zlib block,
                everything from byte 5 encrypted with the same table.
                kind 3 (action library) payloads stay out of the .dat and are
                written loose instead.

  help/lib      stored zlib blocks are inflated and written as plain files.

Usage:
  python gm80_gex_expand.py <project.gm80>          # expand every *.gex in it
  python gm80_gex_expand.py --check <project.gm80>  # report without writing
  python gm80_gex_expand.py --extensions-dir DIR    # point at another folder
"""

import argparse
import io
import struct
import sys
import zlib
from pathlib import Path

GEX_MAGIC = 1234321
GEX_VERSION = 701
GED_VERSION = 700
KIND_ACTION_LIB = 3


def swap_table(seed: int):
    a = 6 + (seed % 250)
    b = seed // 250
    enc = list(range(256))
    for i in range(1, 10001):
        j = 1 + ((i * a + b) % 254)
        enc[j], enc[j + 1] = enc[j + 1], enc[j]
    dec = [0] * 256
    for i in range(256):
        dec[enc[i]] = i
    return enc, dec


class Reader:
    def __init__(self, data: bytes):
        self.d = data
        self.p = 0

    def u32(self) -> int:
        if self.p + 4 > len(self.d):
            raise ValueError("truncated package metadata")
        v = struct.unpack_from("<I", self.d, self.p)[0]
        self.p += 4
        return v

    def string(self) -> bytes:
        n = self.u32()
        if self.p + n > len(self.d):
            raise ValueError("truncated package metadata")
        s = self.d[self.p:self.p + n]
        self.p += n
        return s

    def skip(self, n: int):
        if self.p + n > len(self.d):
            raise ValueError("truncated package metadata")
        self.p += n


def parse_ged(data: bytes):
    """Return (name, helpfile_offset, helpfile, [(filename, kind)], end)."""
    r = Reader(data)
    if r.u32() != GED_VERSION:
        raise ValueError("not a GED v700 stream")
    r.u32()  # editable
    name = r.string()
    for _ in range(6):  # folder, version, author, date, license, description
        r.string()
    help_off = r.p
    helpfile = r.string()
    r.u32()  # hidden
    for _ in range(r.u32()):
        r.string()
    files = []
    for _ in range(r.u32()):
        if r.u32() != GED_VERSION:
            raise ValueError("bad file entry version")
        filename = r.string()
        r.string()  # origname
        kind = r.u32()
        r.string()  # init
        r.string()  # final
        for _ in range(r.u32()):
            r.u32()
            r.string()
            r.string()
            r.u32()
            r.string()
            r.u32()
            r.u32()
            r.skip(17 * 4)
            r.u32()
        for _ in range(r.u32()):
            r.u32()
            r.string()
            r.string()
            r.u32()
        files.append((filename, kind))
    return name, help_off, helpfile, files, r.p


def expand(gex_bytes: bytes):
    """GEX bytes -> dict of {filename: bytes} for one package."""
    if len(gex_bytes) < 16:
        raise ValueError("file too small")
    magic, version, seed = struct.unpack_from("<III", gex_bytes, 0)
    if magic != GEX_MAGIC:
        raise ValueError("bad magic (not a .gex)")
    if version != GEX_VERSION:
        raise ValueError(f"unsupported package version {version}")

    enc, dec = swap_table(seed)
    body = bytearray(gex_bytes[12:])
    for i in range(1, len(body)):
        body[i] = dec[body[i]]

    name, help_off, helpfile, files, end = parse_ged(bytes(body))
    out = {}

    ged = bytearray(body[:end])
    struct.pack_into("<I", ged, 4, 0)  # installed (non-editable) marker
    if helpfile:
        newname = name + Path(helpfile.decode("utf-8", "replace")).suffix.encode()
        rebuilt = bytes(ged[:help_off]) + struct.pack("<I", len(newname)) + newname
        rebuilt += bytes(ged[help_off + 4 + len(helpfile):])
        ged = bytearray(rebuilt)
    out[name.decode("utf-8", "replace") + ".ged"] = bytes(ged)

    pos = end
    help_block = None
    if helpfile:
        n = struct.unpack_from("<I", body, pos)[0]
        help_block = bytes(body[pos + 4:pos + 4 + n])
        pos += 4 + n

    dat = bytearray(struct.pack("<I", seed))
    loose = {}
    for filename, kind in files:
        n = struct.unpack_from("<I", body, pos)[0]
        block = bytes(body[pos + 4:pos + 4 + n])
        pos += 4 + n
        if kind == KIND_ACTION_LIB:
            loose[filename.decode("utf-8", "replace")] = zlib.decompress(block)
        else:
            dat += struct.pack("<I", n) + block
    if pos != len(body):
        raise ValueError("trailing bytes after payload blocks")

    for i in range(5, len(dat)):
        dat[i] = enc[dat[i]]
    out[name.decode("utf-8", "replace") + ".dat"] = bytes(dat)

    if helpfile:
        ext = Path(helpfile.decode("utf-8", "replace")).suffix
        out[name.decode("utf-8", "replace") + ext] = zlib.decompress(help_block)
    out.update(loose)
    return out


def project_extensions_dir(arg: str) -> Path:
    p = Path(arg)
    if p.suffix.lower() == ".gm80" and p.is_file():
        return p.parent / "extensions"
    if p.name.lower().endswith(".gm80") and p.is_dir():
        return p / "extensions"
    return p


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("project", help="path to the .gm80 project (file or folder)")
    ap.add_argument("--extensions-dir", default=None,
                    help="override the extensions folder to read")
    ap.add_argument("--check", action="store_true",
                    help="report what would change; write nothing")
    args = ap.parse_args()

    ext_dir = Path(args.extensions_dir) if args.extensions_dir \
        else project_extensions_dir(args.project)
    if not ext_dir.is_dir():
        print(f"no extensions folder at {ext_dir}", file=sys.stderr)
        return 1

    packages = sorted(p for p in ext_dir.iterdir()
                      if p.is_file() and p.suffix.lower() == ".gex")
    if not packages:
        print(f"no .gex packages in {ext_dir}")
        return 0

    written = unchanged = 0
    for pkg in packages:
        try:
            files = expand(pkg.read_bytes())
        except Exception as e:
            print(f"FAILED {pkg.name}: {e}", file=sys.stderr)
            continue
        for filename, data in files.items():
            dest = ext_dir / filename
            if dest.is_file() and dest.read_bytes() == data:
                unchanged += 1
                continue
            if not args.check:
                dest.write_bytes(data)
            written += 1
            print(f"{'would write' if args.check else 'wrote'} {filename}")
    print(f"{len(packages)} package(s): {written} file(s) "
          f"{'to change' if args.check else 'written'}, {unchanged} up to date")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""GMGex - 从 .gej / .chs / .ged 生成 GM8 扩展包，或把 .gex 解包。

默认产出 GM8 安装形态（GMSave 工程级扩展包也用这套文件）：
    <name>.ged   扩展元数据，editable=0
    <name>.dat   seed + 逐文件 zlib 块（kind 3 动作库除外），自第 5 字节加密
    <helpfile>   帮助文件，原样（路径取 GED 的 helpfile 字段）
    <file>       kind 3 动作库，原样散放

--gex 额外写出可分发的 <name>.gex 容器。
--unpack 反向：.gex -> 上述文件。
--to-chs 反向：.ged/.gex -> <name>.chs 常量表。

输入：
    .gej   完整元数据（含函数表），载荷按 origname 读盘
    .chs   常量表（GameMaker Constants Changer 格式），函数表恒为 0，
           载荷是空 .gml——等价于那个工具的 AutoGMLFile 临时文件
    .txt   同 .chs，但必须含 "=== Informations ===" 段才认
    .ged   按元数据重打包
    .gex   配 --unpack 或 --to-chs

包名取 GED 的 name 字段（GM8 扩展表、extensions.txt 都按它认包），
输出文件名也由它派生；--name 可覆盖。
"""

import argparse
import datetime
import io
import json
import struct
import sys
import zlib
from pathlib import Path

GEX_MAGIC = 1234321
GEX_VERSION = 701
GED_VERSION = 700
KIND_ACTION_LIB = 3

BAD_NAME_CHARS = '\\/:*?"<>|'


def swap_table(seed: int):
    """GMKrypt substitution table for one seed: (encode, decode)."""
    a = 6 + seed % 250
    b = seed // 250
    enc = list(range(256))
    for i in range(1, 10001):
        j = 1 + (i * a + b) % 254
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
            raise ValueError("GED 元数据被截断")
        v = struct.unpack_from("<I", self.d, self.p)[0]
        self.p += 4
        return v

    def string(self) -> bytes:
        n = self.u32()
        if self.p + n > len(self.d):
            raise ValueError("GED 元数据被截断")
        s = self.d[self.p:self.p + n]
        self.p += n
        return s

    def skip(self, n: int):
        if self.p + n > len(self.d):
            raise ValueError("GED 元数据被截断")
        self.p += n


def parse_ged(data: bytes) -> dict:
    """Parse a GED stream into metadata, files (with constants) and `end`."""
    r = Reader(data)
    if r.u32() != GED_VERSION:
        raise ValueError("不是 GED v700 流")
    editable = r.u32()
    name_off = r.p
    name = r.string().decode("utf-8", "replace")
    folder = r.string().decode("utf-8", "replace")
    version = r.string().decode("utf-8", "replace")
    author = r.string().decode("utf-8", "replace")
    date = r.string().decode("utf-8", "replace")
    license = r.string().decode("utf-8", "replace")
    description = r.string().decode("utf-8", "replace")
    helpfile_off = r.p
    helpfile = r.string().decode("utf-8", "replace")
    hidden = r.u32()
    dependencies = [r.string().decode("utf-8", "replace")
                    for _ in range(r.u32())]
    files = []
    for _ in range(r.u32()):
        if r.u32() != GED_VERSION:
            raise ValueError("文件条目版本不对")
        filename = r.string().decode("utf-8", "replace")
        origname = r.string().decode("utf-8", "replace")
        kind = r.u32()
        init = r.string().decode("utf-8", "replace")
        final = r.string().decode("utf-8", "replace")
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
        constants = []
        for _ in range(r.u32()):
            r.u32()
            cname = r.string().decode("utf-8", "replace")
            cvalue = r.string().decode("utf-8", "replace")
            chidden = r.u32()
            constants.append({"name": cname, "value": cvalue,
                              "hidden": chidden})
        files.append({"filename": filename, "origname": origname,
                      "kind": kind, "init": init, "final": final,
                      "constants": constants})
    return {
        "editable": editable,
        "name": name,
        "name_off": name_off,
        "folder": folder,
        "version": version,
        "author": author,
        "date": date,
        "license": license,
        "description": description,
        "helpfile": helpfile,
        "helpfile_off": helpfile_off,
        "hidden": hidden,
        "dependencies": dependencies,
        "files": files,
        "end": r.p,
    }


def replace_string(data: bytearray, off: int, value: bytes) -> bytearray:
    """Replace a length-prefixed GED string in place."""
    old = struct.unpack_from("<I", data, off)[0]
    return data[:off] + struct.pack("<I", len(value)) + value + data[off + 4 + old:]


def ged_from_gej(gej: dict, name: str) -> bytes:
    buf = io.BytesIO()
    buf.write(b"\xbc\x02\x00\x00\x00\x00\x00\x00")  # version 700, editable 0

    def wint(v: int):
        buf.write(struct.pack("<i", int(v)))

    def wstr(s: str):
        raw = (s or "").encode("utf-8")
        wint(len(raw))
        buf.write(raw)

    wstr(name)
    for key in ("folder", "version", "author", "date", "license", "description"):
        value = gej.get(key) or ""
        if key == "date" and not value:
            value = now_string()  # 与 .chs 一致：缺省取构建时间
        wstr(value)
    wstr(gej.get("helpfile") or "")
    wint(1 if gej.get("hidden") else 0)
    deps = gej.get("dependencies") or []
    wint(len(deps))
    for dep in deps:
        wstr(dep)

    files = gej.get("files") or []
    wint(len(files))
    for fi in files:
        wint(GED_VERSION)
        wstr(fi["filename"])
        wstr(fi["origname"])
        wint(fi["kind"])
        wstr(fi.get("init") or "")
        wstr(fi.get("final") or "")
        funcs = fi.get("functions") or []
        wint(len(funcs))
        for fu in funcs:
            wint(GED_VERSION)
            wstr(fu["name"])
            wstr(fu["extname"])
            wint(fu["calltype"])
            wstr(fu.get("helpline") or "")
            wint(1 if fu.get("hidden") else 0)
            args = fu.get("argtypes")
            wint(len(args) if args is not None else -1)
            for i in range(17):
                wint(args[i] if args and i < len(args) else 0)
            wint(fu["returntype"])
        consts = fi.get("constants") or []
        wint(len(consts))
        for c in consts:
            wint(GED_VERSION)
            wstr(c["name"])
            wstr(c["value"])
            wint(1 if c.get("hidden") else 0)
    return buf.getvalue()


CHS_META_KEYS = ("Name", "Folder", "Version", "Author", "Date", "License",
                 "Description", "Help File")


def _to_int(text: str) -> int:
    """int.TryParse semantics: 0 for anything that does not parse."""
    try:
        return int(text)
    except ValueError:
        return 0


def _resolve(base: Path, name: str) -> Path:
    p = Path(name.replace("\\", "/"))
    return p if p.is_absolute() else base / p


def now_string() -> str:
    """Build timestamp in the Constants Changer's "g" shape (zh-CN locale)."""
    now = datetime.datetime.now()
    return f"{now.year}/{now.month}/{now.day} {now.hour}:{now.minute:02d}"


def parse_chs(path: Path):
    """Parse a Constants Changer .chs/.txt listing into the .gej shape.

    Mirrors that tool's parser: `//` comments, `#` lines skipped, metadata
    keys case-sensitive, `--- name ---` sections (".gml" appended), constant
    lines `name: value`, `+` = previous numeric value + 1 (a non-numeric
    value resets the counter to 0), and `Uses: N` followed by N colon-free
    dependency lines. Missing GMLPath is normal: the payload is an empty
    .gml, which is exactly what the tool's AutoGMLFile temp files produce.
    """
    meta = {k: "" for k in CHS_META_KEYS}
    meta["Date"] = now_string()
    hidden = 0
    uses = 0
    deps = []
    files = []
    cur = None
    prev_num = 0
    mode = 0  # 0 = Informations, 1 = GML Files
    saw_info = False

    for raw in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        cut = line.find("//")
        if cut != -1:
            line = line[:cut].rstrip()
        if not line or line.startswith("#"):
            continue

        if line.startswith("===") and line.endswith("==="):
            section = line.strip("= ").lower()
            if section == "informations":
                mode = 0
                saw_info = True
            elif section == "gml files":
                mode = 1
            continue

        if mode == 1 and line.startswith("---") and line.endswith("---"):
            fname = line.strip("- ")
            if fname:
                if not fname.lower().endswith(".gml"):
                    fname += ".gml"
                cur = {"filename": fname, "origname": "", "kind": 2,
                       "init": "", "final": "", "functions": [],
                       "constants": []}
                files.append(cur)
            continue

        colon = line.find(":")
        if colon != -1:
            key = line[:colon].strip()
            value = line[colon + 1:].strip()
            if mode == 0:
                if key in CHS_META_KEYS:
                    meta[key] = value
                elif key == "Hidden":
                    hidden = _to_int(value)
                elif key == "Uses":
                    uses = max(0, _to_int(value))
                    deps = []
            elif key.lower() == "gmlpath":
                if cur is not None:
                    if value.startswith("rel:\\"):
                        value = str(_resolve(path.parent, value[5:]))
                    cur["origname"] = value
            elif cur is not None:
                if value == "+":
                    prev_num += 1
                    value = str(prev_num)
                else:
                    try:
                        prev_num = int(value)
                    except ValueError:
                        prev_num = 0
                cur["constants"].append({"name": key, "value": value,
                                         "hidden": 0})
        elif mode == 0 and len(deps) < uses:
            deps.append(line)

    return {
        "name": meta["Name"],
        "folder": meta["Folder"],
        "version": meta["Version"],
        "author": meta["Author"],
        "date": meta["Date"],
        "license": meta["License"],
        "description": meta["Description"],
        "helpfile": meta["Help File"],
        "hidden": hidden,
        "dependencies": deps,
        "files": files,
    }, saw_info


def read_payloads(entries, base: Path, missing_ok=False):
    """Load each entry's source file (origname is relative to `base`).

    An empty origname means "no source file": the payload is empty, which is
    how constants packages work. missing_ok also tolerates a non-empty
    origname that no longer exists (stale temp paths in a decompiled .chs).
    """
    payloads = []
    missing = []
    for e in entries:
        if not e["origname"]:
            payloads.append((e["filename"], e["kind"], b""))
            continue
        src = _resolve(base, e["origname"])
        if not src.is_file():
            if missing_ok:
                payloads.append((e["filename"], e["kind"], b""))
                continue
            missing.append(str(src))
            continue
        payloads.append((e["filename"], e["kind"], src.read_bytes()))
    if missing:
        raise FileNotFoundError("找不到载荷文件:\n  " + "\n  ".join(missing))
    return payloads


def read_help(base: Path, helpname: str):
    if not helpname:
        return None
    src = _resolve(base, helpname)
    if not src.is_file():
        raise FileNotFoundError(f"找不到帮助文件: {src}")
    return src.read_bytes()


def zblock(data: bytes) -> bytes:
    comp = zlib.compress(data)
    return struct.pack("<I", len(comp)) + comp


def build_gex(ged: bytes, payloads, helpbytes, seed: int) -> bytes:
    enc, _ = swap_table(seed)
    buf = bytearray()
    buf += struct.pack("<III", GEX_MAGIC, GEX_VERSION, seed)
    buf += ged
    if helpbytes is not None:
        buf += zblock(helpbytes)
    for _, _, data in payloads:
        buf += zblock(data)
    for i in range(13, len(buf)):
        buf[i] = enc[buf[i]]
    return bytes(buf)


def installed_files(ged: bytes, name: str, payloads, helpname: str,
                    helpbytes, seed: int) -> dict:
    """The .ged/.dat/help/lib set GM8's installer would put in extensions/."""
    enc, _ = swap_table(seed)
    out = {f"{name}.ged": ged}

    dat = bytearray(struct.pack("<I", seed))
    for filename, kind, data in payloads:
        if kind == KIND_ACTION_LIB:
            out[filename] = data
            continue
        dat += zblock(data)
    for i in range(5, len(dat)):
        dat[i] = enc[dat[i]]
    out[f"{name}.dat"] = bytes(dat)

    if helpbytes is not None:
        out[helpname.replace("\\", "/")] = helpbytes
    return out


def gex_stream(data: bytes):
    """Validate a .gex and return (seed, decrypted body)."""
    if len(data) < 16:
        raise ValueError("文件太小，不是 .gex")
    magic, version, seed = struct.unpack_from("<III", data, 0)
    if magic != GEX_MAGIC:
        raise ValueError("magic 不对，不是 .gex")
    if version != GEX_VERSION:
        raise ValueError(f"不支持的包版本 {version}")
    _, dec = swap_table(seed)
    body = bytearray(data[12:])
    for i in range(1, len(body)):
        body[i] = dec[body[i]]
    return seed, bytes(body)


def unpack_gex(data: bytes) -> dict:
    seed, body = gex_stream(data)
    enc, _ = swap_table(seed)
    info = parse_ged(body)
    name = info["name"]
    ged = bytearray(body[:info["end"]])
    struct.pack_into("<I", ged, 4, 0)  # installed marker
    if info["helpfile"]:
        # Installed packages carry a bare "<name><ext>" helpfile, not the
        # packager's relative source path.
        suffix = Path(info["helpfile"].replace("\\", "/")).suffix
        ged = replace_string(ged, info["helpfile_off"],
                             (name + suffix).encode("utf-8"))

    pos = info["end"]
    helpbytes = None
    if info["helpfile"]:
        n = struct.unpack_from("<I", body, pos)[0]
        helpbytes = zlib.decompress(bytes(body[pos + 4:pos + 4 + n]))
        pos += 4 + n

    out = {f"{name}.ged": bytes(ged)}
    dat = bytearray(struct.pack("<I", seed))
    for e in info["files"]:
        if pos + 4 > len(body):
            raise ValueError("载荷块被截断")
        n = struct.unpack_from("<I", body, pos)[0]
        block = bytes(body[pos + 4:pos + 4 + n])
        pos += 4 + n
        if e["kind"] == KIND_ACTION_LIB:
            out[e["filename"]] = zlib.decompress(block)
        else:
            dat += struct.pack("<I", n) + block
    if pos != len(body):
        raise ValueError(f"载荷块后还有 {len(body) - pos} 字节未解析")

    for i in range(5, len(dat)):
        dat[i] = enc[dat[i]]
    out[f"{name}.dat"] = bytes(dat)

    if helpbytes is not None:
        suffix = Path(info["helpfile"].replace("\\", "/")).suffix
        out[name + suffix] = helpbytes
    return out


def chs_text(info: dict, name: str) -> str:
    """Render parsed GED metadata in the Constants Changer .chs layout."""
    lines = [
        "=== Informations ===",
        f"Name: {name}",
        f"Folder: {info['folder']}",
        f"Version: {info['version']}",
        f"Author: {info['author']}",
        f"Date: {info['date']}",
        f"License: {info['license']}",
        f"Description: {info['description']}",
        f"Help File: {info['helpfile']}",
        f"Hidden: {info['hidden']}",
        f"Uses: {len(info['dependencies'])}",
    ]
    lines.extend(info["dependencies"])
    lines += ["", "", "=== GML Files ==="]
    for f in info["files"]:
        lines.append(f"--- {f['filename']} ---")
        lines.append(f"GMLPath: {f['origname']}")
        lines.append("")
        for c in f["constants"]:
            lines.append(f"{c['name']}: {c['value']}")
        lines.append("")
    return "\n".join(lines) + "\n"


def write_outputs(files: dict, outdir: Path, check: bool):
    written = unchanged = 0
    for name in files:
        data = files[name]
        dest = outdir / name
        if dest.is_file() and dest.read_bytes() == data:
            unchanged += 1
            print(f"  = {name}  ({len(data)} B, 内容一致)")
            continue
        if not check:
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        written += 1
        print(f"  {'将写' if check else '写入'} {name}  ({len(data)} B)")
    return written, unchanged


def check_name(name: str):
    if not name or not name.strip():
        raise ValueError("包名为空")
    bad = [c for c in BAD_NAME_CHARS if c in name]
    if bad:
        raise ValueError(f"包名含文件名非法字符: {''.join(bad)}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="从 .gej/.ged 生成 GM8 扩展包（.ged/.dat），或解包 .gex。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n"
               "  GMGex.py NatureConstant.chs -o extensions\n"
               "  GMGex.py gm82ui.gej -o dist --gex\n"
               "  GMGex.py GMDirectX9.gex --unpack -o dist\n"
               "  GMGex.py NatureConstant.ged --to-chs -o dist\n")
    ap.add_argument("input",
                    help="输入 .gej/.chs/.txt/.ged（打包），.gex 配 --unpack/--to-chs")
    ap.add_argument("-o", "--out", default=None,
                    help="输出目录（默认：输入文件所在目录）")
    ap.add_argument("--gex", action="store_true",
                    help="额外写出可分发的 <name>.gex")
    ap.add_argument("--unpack", action="store_true",
                    help="把 .gex 解包为 .ged/.dat/帮助/库文件")
    ap.add_argument("--to-chs", action="store_true",
                    help="把 .ged/.gex 反编译为 <name>.chs 常量表")
    ap.add_argument("--name", default=None,
                    help="覆盖包名（GED name 与输出文件名，GM8 按它认包）")
    ap.add_argument("--seed", type=int, default=0,
                    help=".gex/.dat 加密种子（默认 0，与 GM8 自身一致）")
    ap.add_argument("--check", action="store_true",
                    help="只报告将写出的文件，不落盘")
    args = ap.parse_args(argv)

    src = Path(args.input)
    if not src.is_file():
        print(f"输入文件不存在: {src}", file=sys.stderr)
        return 1
    if not 0 <= args.seed <= 0xFFFFFFFF:
        print("--seed 必须在 0..2^32-1", file=sys.stderr)
        return 1

    suffix = src.suffix.lower()
    outdir = Path(args.out) if args.out else src.parent

    try:
        if args.to_chs:
            if args.unpack:
                raise ValueError("--to-chs 与 --unpack 不能同用")
            if args.gex:
                raise ValueError("--to-chs 不产出 .gex")
            if suffix == ".gex":
                _, body = gex_stream(src.read_bytes())
                info = parse_ged(body)
            elif suffix == ".ged":
                info = parse_ged(src.read_bytes())
            else:
                raise ValueError("--to-chs 只接受 .ged / .gex 输入")
            name = args.name or info["name"]
            check_name(name)
            files = {f"{name}.chs": chs_text(info, name).encode("utf-8")}
            print(f"{src.name} -> {name}.chs:")
        elif suffix == ".gex":
            if not args.unpack:
                print("输入是 .gex：解包请加 --unpack", file=sys.stderr)
                return 1
            files = unpack_gex(src.read_bytes())
            print(f"{src.name}:")
        else:
            if args.unpack:
                print("--unpack 只能用于 .gex 输入", file=sys.stderr)
                return 1
            base = src.parent
            missing_ok = False
            if suffix == ".gej":
                gej = json.loads(src.read_text(encoding="utf-8-sig"))
                name = args.name or gej.get("name") or src.stem
                check_name(name)
                ged = ged_from_gej(gej, name)
                entries = gej.get("files") or []
                helpname = gej.get("helpfile") or ""
            elif suffix in (".chs", ".txt"):
                gej, saw_info = parse_chs(src)
                if suffix == ".txt" and not saw_info:
                    raise ValueError(
                        "这个 .txt 里没有 '=== Informations ===' 段，不是常量表")
                name = args.name or gej["name"]
                check_name(name)
                ged = ged_from_gej(gej, name)
                entries = gej["files"]
                helpname = gej["helpfile"]
                missing_ok = True  # 解包出来的 .chs 常带已失效的临时 GMLPath
            elif suffix == ".ged":
                data = bytearray(src.read_bytes())
                info = parse_ged(bytes(data))
                name = args.name or info["name"]
                check_name(name)
                if args.name:
                    data = replace_string(data, info["name_off"],
                                          name.encode("utf-8"))
                struct.pack_into("<I", data, 4, 0)
                ged = bytes(data[:info["end"]])
                entries = info["files"]
                helpname = info["helpfile"]
            else:
                print(f"不认识的输入类型: {suffix}（要 .gej/.chs/.txt/.ged/.gex）",
                      file=sys.stderr)
                return 1

            payloads = read_payloads(entries, base, missing_ok=missing_ok)
            helpbytes = read_help(base, helpname)
            files = installed_files(ged, name, payloads, helpname, helpbytes,
                                    args.seed)
            if args.gex:
                files[f"{name}.gex"] = build_gex(ged, payloads, helpbytes,
                                                 args.seed)
            print(f"{src.name} -> {name}:")
    except Exception as e:
        print(f"失败: {e}", file=sys.stderr)
        return 1

    written, unchanged = write_outputs(files, outdir, args.check)
    print(f"{len(files)} 个文件，{written} 个{'待写' if args.check else '写入'}"
          f"，{unchanged} 个未变")
    if args.check and written:
        print("（--check：没有写盘）")
    return 0


if __name__ == "__main__":
    sys.exit(main())

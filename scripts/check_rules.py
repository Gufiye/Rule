#!/usr/bin/env python3
"""Gufiye/Rule .list 检查：语法/重复为 error，其余 warning。只读，不改文件。"""
import glob
import ipaddress
import re
import sys
from collections import defaultdict

VALID_TYPES = {
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD",
    "IP-CIDR", "IP-CIDR6", "IP-ASN",
}
DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$")
# 已知留作记录的同文件冗余（用户拍板保留），只警告不报错——本就 warning 级，此表仅标注
KNOWN_REDUNDANT_FILES = {"rules/Google.list", "regions/HK.list"}


def check_file(path):
    errors, warnings, entries = [], [], []  # entries: (lineno, type, value, raw)
    data = open(path, "rb").read()
    # 行尾一致性：按 \n 切，统计每行是否以 \r 结尾
    raw_lines = data.split(b"\n")
    if raw_lines and raw_lines[-1] == b"":
        raw_lines.pop()  # 末尾换行
    crlf = [i + 1 for i, l in enumerate(raw_lines) if l.endswith(b"\r")]
    lf = [i + 1 for i, l in enumerate(raw_lines) if not l.endswith(b"\r")]
    if crlf and lf:
        minority = lf if len(lf) < len(crlf) else crlf
        kind = "LF" if len(lf) < len(crlf) else "CRLF"
        warnings.append(f"行尾不一致：{len(crlf)} 行 CRLF / {len(lf)} 行 LF，"
                        f"少数派（{kind}）在第 {minority} 行")

    text = data.decode("utf-8", errors="replace")
    group = []  # 当前组条目 (lineno, type)，组以注释行/空行分隔

    def flush_group():
        # DOMAIN 块位置：组内 DOMAIN 不得夹在 DOMAIN-SUFFIX 中间
        types = [t for _, t in group]
        if "DOMAIN" in types and "DOMAIN-SUFFIX" in types:
            first_sfx = types.index("DOMAIN-SUFFIX")
            last_sfx = len(types) - 1 - types[::-1].index("DOMAIN-SUFFIX")
            bad = [ln for (ln, t), i in zip(group, range(len(group)))
                   if t == "DOMAIN" and first_sfx < i < last_sfx]
            if bad:
                warnings.append(f"DOMAIN 精确条目夹在 DOMAIN-SUFFIX 中间：第 {bad} 行")
        group.clear()

    seen = {}
    for lineno, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            flush_group()
            continue
        parts = [p.strip() for p in s.split(",")]
        if len(parts) < 2 or not parts[1]:
            errors.append(f"第 {lineno} 行语法错误（缺逗号/值为空）：{s}")
            continue
        rtype, value = parts[0].upper(), parts[1].lower()
        if rtype not in VALID_TYPES:
            errors.append(f"第 {lineno} 行规则类型不合法：{parts[0]}")
            continue
        # 值格式
        if rtype in ("DOMAIN", "DOMAIN-SUFFIX"):
            if not DOMAIN_RE.match(value):
                errors.append(f"第 {lineno} 行域名格式可疑：{value}")
        elif rtype in ("IP-CIDR", "IP-CIDR6"):
            try:
                ipaddress.ip_network(value, strict=False)
            except ValueError:
                errors.append(f"第 {lineno} 行 IP-CIDR 格式错误：{value}")
        elif rtype == "IP-ASN":
            if not value.isdigit():
                errors.append(f"第 {lineno} 行 IP-ASN 非数字：{value}")
        # 同文件完全重复
        key = (rtype, value)
        if key in seen:
            errors.append(f"第 {lineno} 行与第 {seen[key]} 行完全重复：{s}")
        else:
            seen[key] = lineno
        entries.append((lineno, rtype, value))
        group.append((lineno, rtype))
    flush_group()

    # 同文件后缀覆盖冗余
    suffixes = {v: ln for ln, t, v in entries if t == "DOMAIN-SUFFIX"}
    for lineno, rtype, value in entries:
        if rtype not in ("DOMAIN", "DOMAIN-SUFFIX"):
            continue
        labels = value.split(".")
        for i in range(1, len(labels)):
            parent = ".".join(labels[i:])
            if parent in suffixes and not (rtype == "DOMAIN-SUFFIX" and parent == value):
                note = "（已知留作记录）" if path in KNOWN_REDUNDANT_FILES else ""
                warnings.append(f"第 {lineno} 行 {rtype},{value} 被同文件第 "
                                f"{suffixes[parent]} 行 DOMAIN-SUFFIX,{parent} 覆盖{note}")
                break
    return errors, warnings, entries


def main(root="."):
    files = sorted(glob.glob(f"{root}/rules/*.list") + glob.glob(f"{root}/regions/*.list"))
    if not files:
        print("未找到 .list 文件"); return 1
    total_err = total_warn = 0
    cross = defaultdict(list)
    print(f"{'文件':28} {'条数':>5} {'error':>6} {'warning':>8}")
    for path in files:
        rel = path[len(root) + 1:] if path.startswith(root + "/") else path
        errors, warnings, entries = check_file(path)
        for lineno, rtype, value in entries:
            cross[(rtype, value)].append(f"{rel}:{lineno}")
        total_err += len(errors); total_warn += len(warnings)
        print(f"{rel:28} {len(entries):>5} {len(errors):>6} {len(warnings):>8}")
        for e in errors:
            print(f"  ERROR {rel} {e}")
        for w in warnings:
            print(f"  WARN  {rel} {w}")
    # 跨文件重复（warning）
    dup = {k: v for k, v in cross.items() if len({x.split(':')[0] for x in v}) > 1}
    if dup:
        print(f"\n跨文件重复 {len(dup)} 条（warning）：")
        for (rtype, value), locs in sorted(dup.items()):
            print(f"  WARN  {rtype},{value} 出现在 {', '.join(locs)}")
        total_warn += len(dup)
    print(f"\n合计：{len(files)} 个文件，error {total_err}，warning {total_warn}")
    return 1 if total_err else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "."))

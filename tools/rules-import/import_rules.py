#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
"""Imports third-party detection data into OpenAV's rule formats (D-284).

Sources (each checked out or downloaded by the caller; nothing is fetched here):

  --reversinglabs DIR   checkout of reversinglabs/reversinglabs-yara-rules (MIT)
  --signature-base DIR  checkout of Neo23x0/signature-base (Detection Rule License 1.1)
  --feodo FILE          abuse.ch Feodo Tracker ipblocklist.txt (CC0)
  --ja3 FILE            abuse.ch SSLBL ja3_fingerprints.csv (CC0)

Outputs (in --out, normally the repository root):

  rules/yara/thirdparty_reversinglabs.yar      YARA rules with OpenAV meta added
  rules/yara/thirdparty_signature_base_N.yar   YARA rules with OpenAV meta added (parts < 4 MiB)
  rules/yara/thirdparty_signature_base_hashes.yar  hash IOCs as YARA hash-module rules
  rules/net/thirdparty_signature_base.txt      C2 domains and addresses
  rules/net/thirdparty_abusech.txt             Feodo C2 addresses and SSLBL JA3 fingerprints

Every imported rule keeps its original meta (author, reference, licence, ...) and gets the six
OpenAV fields appended (`id`, `verdict`, `confidence`, `score`, `attack`, `description`; the
appended values win). The description names the rule's author and source, which the Detection
Rule License asks for in messages based on matches. Rules whose own `license` meta is not one of
the accepted permissive licences are left out, as are global rules (they would gate every other
rule of the bundle). Rules that YARA-X cannot compile are removed afterwards with --drop (the
names reported by `av-cli rules check`).

Usage:  python3 -I tools/rules-import/import_rules.py --reversinglabs RL --signature-base SB \
            --feodo ipblocklist.txt --ja3 ja3_fingerprints.csv --out . [--drop drop.txt]
"""

import argparse
import csv
import ipaddress
import os
import re
import sys

ACCEPTED_LICENCES = (
    "detection rule license 1.1",
    "detection-rule-license",
    "signature-base/blob/master/license",
    "mit",
    "cc by 4.0",
    "creativecommons.org/licenses/by/4.0",
    "open-government-licence/version/3",
)

RULE_HEAD = re.compile(
    r"(?m)^[ \t]*((?:private|global)[ \t]+)*rule[ \t]+([A-Za-z_][A-Za-z0-9_]*)"
)
IMPORT = re.compile(r'(?m)^[ \t]*import[ \t]+"([a-z0-9_]+)"[ \t]*$')
META_STR = re.compile(r'(?m)^[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*"((?:[^"\\]|\\.)*)"')
META_INT = re.compile(r"(?m)^[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*(-?[0-9]+)[ \t]*$")
SECTION = re.compile(r"(?m)^[ \t]*(meta|strings|condition)[ \t]*:")
ATTACK = re.compile(r"\bT[0-9]{4}(?:\.[0-9]{3})?\b")


def strip_comments(text):
    """Removes // and /* */ comments outside strings and regexes (keeps line count)."""
    out = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i : j + 1])
            i = j + 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append("\n" * text.count("\n", i, j))
            i = j
        elif c == "/" and is_regex_start(text, i):
            j = i + 1
            while j < n and text[j] != "/" and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            out.append(text[i : j + 1])
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def is_regex_start(text, i):
    """A `/` starts a regex after `=` (strings section) or the keyword `matches`."""
    k = i - 1
    while k >= 0 and text[k] in " \t":
        k -= 1
    if k >= 0 and text[k] == "=" and (k == 0 or text[k - 1] not in "=!<>"):
        return True
    return text[max(0, k - 6) : k + 1] == "matches"


def rule_body_end(text, start):
    """Index just past the closing brace of the rule whose `{` is at or after `start`."""
    i = text.index("{", start)
    depth, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            i += 1
            while i < n and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
        elif c == "/" and is_regex_start(text, i):
            i += 1
            while i < n and text[i] != "/" and text[i] != "\n":
                i += 2 if text[i] == "\\" else 1
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    raise ValueError("unbalanced rule body")


def split_rules(text):
    """Yields (modifiers, name, rule_text) for every rule of a comment-free file."""
    heads = list(RULE_HEAD.finditer(text))
    for m in heads:
        end = rule_body_end(text, m.end())
        yield (m.group(1) or "").strip(), m.group(2), text[m.start() : end]


def meta_of(rule_text):
    """The rule's string and integer meta as a dict (first occurrence wins), or {}."""
    sections = list(SECTION.finditer(rule_text))
    for idx, s in enumerate(sections):
        if s.group(1) == "meta":
            end = sections[idx + 1].start() if idx + 1 < len(sections) else len(rule_text)
            block = rule_text[s.end() : end]
            meta = {}
            for k, v in META_STR.findall(block):
                meta.setdefault(k.lower(), v)
            for k, v in META_INT.findall(block):
                meta.setdefault(k.lower(), int(v))
            return meta
    return {}


def quote(s):
    """A meta string without escape sequences: yara-x reports escaped meta strings as bytes,
    which OpenAV's meta check refuses. Quotes become `'` and backslashes `/`."""
    s = s.replace('\\"', '"').replace("\\\\", "\\")
    s = re.sub(r"\s+", " ", s).strip()
    return s.replace("\\", "/").replace('"', "'")


def add_meta(rule_text, fields):
    """Appends the OpenAV meta fields at the end of the meta section (or adds one)."""
    lines = "".join(
        f"\n        {k} = {v if isinstance(v, int) else chr(34) + quote(v) + chr(34)}"
        for k, v in fields
    )
    sections = list(SECTION.finditer(rule_text))
    meta = [s for s in sections if s.group(1) == "meta"]
    if meta:
        nxt = [s for s in sections if s.start() > meta[0].start()]
        pos = nxt[0].start() if nxt else rule_text.rindex("}")
        before = rule_text[:pos].rstrip()
        return before + lines + "\n\n    " + rule_text[pos:].lstrip()
    brace = rule_text.index("{")
    return rule_text[: brace + 1] + "\n    meta:" + lines + "\n" + rule_text[brace + 1 :]


def licence_ok(meta):
    lic = str(meta.get("license", "")).lower()
    return lic == "" or any(a in lic for a in ACCEPTED_LICENCES)


def yara_files(root):
    for dirpath, _, files in os.walk(root):
        for f in sorted(files):
            if f.endswith((".yar", ".yara")):
                yield os.path.join(dirpath, f)


def bundle(header, imports, rules):
    head = [header.rstrip(), ""]
    head += [f'import "{m}"' for m in sorted(imports)]
    return "\n".join(head) + "\n\n" + "\n\n".join(rules) + "\n"


def attack_of(meta):
    found = set()
    for k in ("mitre_attack", "attack", "mitre", "technique", "tags"):
        found.update(ATTACK.findall(str(meta.get(k, ""))))
    return ",".join(sorted(found))


def import_reversinglabs(root, drop):
    rules, imports, seen = [], set(), set()
    for path in sorted(yara_files(os.path.join(root, "yara"))):
        text = strip_comments(open(path, encoding="utf-8", errors="replace").read())
        imports.update(IMPORT.findall(text))
        rel = os.path.relpath(path, root).replace(os.sep, "/")
        folder = rel.split("/")[1] if rel.count("/") >= 2 else ""
        for mods, name, body in split_rules(text):
            if "global" in mods or name in drop or name in seen:
                continue
            meta = meta_of(body)
            if not licence_ok(meta):
                continue
            seen.add(name)
            pua = folder == "pua" or str(meta.get("category", "")).upper() == "PUA"
            what = meta.get("description") or f"{meta.get('tc_detection_type', '')} {meta.get('tc_detection_name', '')}"
            rules.append(
                add_meta(
                    body,
                    [
                        ("id", f"RL-{name}"),
                        ("verdict", "suspicious" if pua else "malicious"),
                        ("confidence", 70 if pua else 90),
                        ("score", 50 if pua else 100),
                        ("attack", attack_of(meta)),
                        (
                            "description",
                            f"{what.strip()} (rule {name} by {meta.get('author', 'ReversingLabs')}, "
                            f"ReversingLabs YARA rules, MIT, {rel})",
                        ),
                    ],
                )
            )
    return imports, rules


def import_signature_base(root, drop):
    rules, imports, seen = [], set(), set()
    for path in sorted(yara_files(os.path.join(root, "yara"))):
        text = strip_comments(open(path, encoding="utf-8", errors="replace").read())
        rel = os.path.relpath(path, root).replace(os.sep, "/")
        file_rules = []
        for mods, name, body in split_rules(text):
            if "global" in mods or name in drop or name in seen:
                continue
            meta = meta_of(body)
            if not licence_ok(meta):
                continue
            seen.add(name)
            raw = meta.get("score", 75)
            raw = raw if isinstance(raw, int) else 75
            tool = name.upper().startswith(("HKTL_", "PUA_", "SUSP_", "LOG_", "GEN_"))
            if raw >= 90 and not tool:
                verdict, conf, pts = "malicious", 90, 100
            elif raw >= 75 and not tool:
                verdict, conf, pts = "malicious", 80, raw
            elif raw >= 40:
                verdict, conf, pts = "suspicious", 60, min(raw, 70)
            else:
                verdict, conf, pts = "info", 30, 0
            lic = meta.get("license") or "Detection Rule License 1.1"
            file_rules.append(
                add_meta(
                    body,
                    [
                        ("id", f"SB-{name}"),
                        ("verdict", verdict),
                        ("confidence", conf),
                        ("score", pts),
                        ("attack", attack_of(meta)),
                        (
                            "description",
                            f"{meta.get('description', name)} (rule {name} by "
                            f"{meta.get('author', 'unknown author')}, Neo23x0 signature-base, "
                            f"{lic}, {rel})",
                        ),
                    ],
                )
            )
        if file_rules:
            imports.update(IMPORT.findall(text))
            rules.extend(file_rules)
    return imports, rules


def hash_rules(root):
    """signature-base iocs/hash-iocs.txt as one hash-module rule per indicator."""
    rules, seen = [], set()
    fn = {32: "md5", 40: "sha1", 64: "sha256"}
    for line in open(os.path.join(root, "iocs", "hash-iocs.txt"), encoding="utf-8", errors="replace"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        value, _, comment = line.partition(";")
        value = value.strip().lower()
        if len(value) not in fn or not re.fullmatch(r"[0-9a-f]+", value) or value in seen:
            continue
        seen.add(value)
        algo = fn[len(value)]
        rules.append(
            "rule SB_HASH_{v}\n{{\n    meta:\n        id = \"SB-HASH-{v}\"\n"
            "        verdict = \"malicious\"\n        confidence = 100\n        score = 100\n"
            "        attack = \"\"\n        description = \"Known malicious file ({algo} listed by "
            "Neo23x0 signature-base iocs/hash-iocs.txt: {c}; Detection Rule License 1.1)\"\n"
            "    condition:\n        hash.{algo}(0, filesize) == \"{v}\"\n}}".format(
                v=value, algo=algo, c=quote(comment or "no comment")
            )
        )
    return rules


def net_signature_base(root):
    out = []
    for line in open(os.path.join(root, "iocs", "c2-iocs.txt"), encoding="utf-8", errors="replace"):
        value = line.split(";")[0].strip().lower()
        if not value or value.startswith("#"):
            continue
        try:
            ipaddress.ip_network(value, strict=True)
            out.append(f"cidr          {value:<40} NET-SB-C2-ADDR     40")
            continue
        except ValueError:
            pass
        if re.fullmatch(r"(?=.{1,253}$)([a-z0-9_-]{1,63}\.)+[a-z]{2,63}", value):
            out.append(f"domain        {value:<40} NET-SB-C2-DOMAIN   40")
    return sorted(set(out))


def net_abusech(feodo, ja3):
    out = []
    for line in open(feodo, encoding="utf-8", errors="replace"):
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        try:
            ipaddress.ip_address(value)
        except ValueError:
            continue
        out.append(f"cidr          {value:<40} NET-FEODO-C2       50")
    for row in csv.reader(l for l in open(ja3, encoding="utf-8", errors="replace") if not l.startswith("#")):
        if row and re.fullmatch(r"[0-9a-f]{32}", row[0].strip()):
            out.append(f"ja3           {row[0].strip():<40} NET-SSLBL-JA3      20")
    return sorted(set(out))


# REUSE-IgnoreStart (templates of the generated files' headers)
HEADER_YARA = """// SPDX-License-Identifier: {spdx}
// {copyright}
// Generated by tools/rules-import/import_rules.py from {source} (commit {commit}); do not edit
// by hand. Original rule meta (author, reference, licence) is kept; the OpenAV meta fields are
// appended to every rule (D-284). {terms}
"""

HEADER_NET = """# SPDX-License-Identifier: {spdx}
# {copyright}
# Generated by tools/rules-import/import_rules.py from {source}; do not edit by hand (D-284).
# {terms}
"""
# REUSE-IgnoreEnd


def write_triage(directory, name, imports, rules):
    if directory:
        import json
        with open(os.path.join(directory, name + ".json"), "w", encoding="utf-8") as f:
            json.dump({"imports": sorted(imports), "rules": rules}, f)


def commit_of(root):
    head = os.path.join(root, ".git", "HEAD")
    try:
        ref = open(head).read().strip()
        if ref.startswith("ref: "):
            return open(os.path.join(root, ".git", ref[5:])).read().strip()
        return ref
    except OSError:
        return "unknown"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--reversinglabs", required=True)
    p.add_argument("--signature-base", required=True)
    p.add_argument("--feodo", required=True)
    p.add_argument("--ja3", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--drop", help="file with rule names to leave out, one per line")
    p.add_argument("--triage", help="also write <bundle>.json (imports and rules) into this directory")
    a = p.parse_args()
    drop = set()
    if a.drop:
        drop = {l.strip() for l in open(a.drop) if l.strip() and not l.startswith("#")}
    y = os.path.join(a.out, "rules", "yara")
    n = os.path.join(a.out, "rules", "net")

    imports, rules = import_reversinglabs(a.reversinglabs, drop)
    with open(os.path.join(y, "thirdparty_reversinglabs.yar"), "w", encoding="utf-8") as f:
        f.write(bundle(HEADER_YARA.format(
            spdx="MIT", copyright="SPDX-FileCopyrightText: 2020 ReversingLabs",
            source="https://github.com/reversinglabs/reversinglabs-yara-rules",
            commit=commit_of(a.reversinglabs), terms="Licence: MIT (LICENSES/MIT.txt)."), imports, rules))
    write_triage(a.triage, "thirdparty_reversinglabs", imports, rules)
    print(f"reversinglabs: {len(rules)} rules", file=sys.stderr)

    imports, rules = import_signature_base(a.signature_base, drop)
    # Parts below the 4 MiB rule-file limit of `av-cli rules check` and rule directories; the
    # parts are compiled in order into one namespace, so private rules stay visible.
    parts, cur, size = [], [], 0
    for r in rules:
        if cur and size + len(r) > 3_500_000:
            parts.append(cur)
            cur, size = [], 0
        cur.append(r)
        size += len(r) + 2
    parts.append(cur)
    for old in os.listdir(y):
        if old.startswith("thirdparty_signature_base") and not old.endswith("_hashes.yar"):
            os.remove(os.path.join(y, old))
    for idx, part in enumerate(parts, 1):
      with open(os.path.join(y, f"thirdparty_signature_base_{idx}.yar"), "w", encoding="utf-8") as f:
        f.write(bundle(HEADER_YARA.format(
            spdx="LicenseRef-DRL-1.1 AND MIT AND CC-BY-4.0 AND OGL-UK-3.0",
            copyright="SPDX-FileCopyrightText: Florian Roth and the rule authors named in each rule",
            source="https://github.com/Neo23x0/signature-base",
            commit=commit_of(a.signature_base),
            terms="Licence: Detection Rule License 1.1 (LICENSES/LicenseRef-DRL-1.1.txt); a few rules carry their own licence in their meta (MIT, CC BY 4.0, Open Government Licence v3; texts in LICENSES/)."),
            imports, part))
    write_triage(a.triage, "thirdparty_signature_base", imports, rules)
    print(f"signature-base: {len(rules)} rules", file=sys.stderr)

    rules = [r for r in hash_rules(a.signature_base) if r.split()[1] not in drop]
    with open(os.path.join(y, "thirdparty_signature_base_hashes.yar"), "w", encoding="utf-8") as f:
        f.write(bundle(HEADER_YARA.format(
            spdx="LicenseRef-DRL-1.1", copyright="SPDX-FileCopyrightText: Florian Roth and the signature-base contributors",
            source="https://github.com/Neo23x0/signature-base iocs/hash-iocs.txt",
            commit=commit_of(a.signature_base),
            terms="Licence: Detection Rule License 1.1 (LICENSES/LicenseRef-DRL-1.1.txt)."), {"hash"}, rules))
    write_triage(a.triage, "thirdparty_signature_base_hashes", {"hash"}, rules)
    print(f"signature-base hashes: {len(rules)} rules", file=sys.stderr)

    lines = net_signature_base(a.signature_base)
    with open(os.path.join(n, "thirdparty_signature_base.txt"), "w", encoding="utf-8") as f:
        f.write(HEADER_NET.format(
            spdx="LicenseRef-DRL-1.1", copyright="SPDX-FileCopyrightText: Florian Roth and the signature-base contributors",
            source=f"https://github.com/Neo23x0/signature-base iocs/c2-iocs.txt (commit {commit_of(a.signature_base)})",
            terms="Licence: Detection Rule License 1.1 (LICENSES/LicenseRef-DRL-1.1.txt)."))
        f.write("\n".join(lines) + "\n")
    print(f"signature-base c2: {len(lines)} entries", file=sys.stderr)

    lines = net_abusech(a.feodo, a.ja3)
    with open(os.path.join(n, "thirdparty_abusech.txt"), "w", encoding="utf-8") as f:
        f.write(HEADER_NET.format(
            spdx="CC0-1.0", copyright="SPDX-FileCopyrightText: abuse.ch",
            source="https://feodotracker.abuse.ch/downloads/ipblocklist.txt and https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv",
            terms="Licence: CC0 (abuse.ch terms of use: Feodo Tracker and SSL Blacklist are free to use under CC0)."))
        f.write("\n".join(lines) + "\n")
    print(f"abuse.ch: {len(lines)} entries", file=sys.stderr)


if __name__ == "__main__":
    main()

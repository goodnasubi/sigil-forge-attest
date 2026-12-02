#!/usr/bin/env python3
"""`use` の並びを辞書順にし、使っていない `use` を消すための補助（開発用）。使い方: tools/fixuse.py <sigil の実行ファイル> <sigil/ からの相対のファイル>..."""
import re, subprocess, sys
sigil = sys.argv[1]
for rel in sys.argv[2:]:
    path = "sigil/" + rel
    for _ in range(40):
        lines = open(path, encoding="utf-8").read().split("\n")
        idx = [i for i, l in enumerate(lines) if l.startswith("use ")]
        if idx:
            lines[idx[0]:idx[-1] + 1] = sorted(set(lines[idx[0]:idx[-1] + 1]))
            open(path, "w", encoding="utf-8").write("\n".join(lines))
        r = subprocess.run([sigil, "check", "--root", ".", rel], capture_output=True, text=True, cwd="sigil")
        out = (r.stdout + r.stderr).strip().splitlines()[-1] if (r.stdout + r.stderr).strip() else ""
        m = re.search(r"取り込んだ `([A-Za-z_0-9]+)`", out)
        if not m:
            print(out)
            break
        name = m.group(1)
        lines = open(path, encoding="utf-8").read().split("\n")
        lines = [l for l in lines if not re.match(r"use .*\.%s;$" % re.escape(name), l)]
        open(path, "w", encoding="utf-8").write("\n".join(lines))

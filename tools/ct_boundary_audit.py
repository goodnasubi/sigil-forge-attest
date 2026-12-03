#!/usr/bin/env python3
"""std.crypto の定数時間境界の確認（ADR 0076 決定 7 の段 5。G2 記録の根拠）。

forge-attest は暗号の新しい部品を作らず、`std.crypto` の署名・検証・SHA-256・`Secret`・`ct_eq` だけを使う。
定数時間であるべき計算（秘密鍵を扱う署名・鍵取り込み・公開鍵導出）は std 側の `ct_rules_static`・`ct_rules_clif` が検査する対象で、
本リポジトリの責任は「秘密が std の境界の外へ出ない・秘密に依存した分岐や比較を自前で書かない」ことである。
この検査は、そのことをソースの構造から確かめる（静的・保守的。通らなければ、新しい使い方の追加なので、レビューして表を直す）。

確かめること（sigil/forge/*.sigil）:
  1. 暗号部品の使用箇所の一覧が、下の期待表と完全に一致する（新しい使用は、表の更新とレビューを要する）。
  2. 秘密を持つ型（`Secret`・`EcdsaP256PrivateKey`）を引数・戻り値・局所変数に持つ関数は、表に載せたものだけ。
  3. そうした関数の本体に、比較（== != < > <= >=）・分岐の条件に秘密の名前が現れない、出力（console・emit・format・json_string）がない。
  4. `Secret.expose` と `.to_bytes()`（秘密鍵のバイト列化）は使われない。
  5. 秘密を比較する `==`・`!=` の相手は、公開の値（公開鍵・key_id・ダイジェスト・署名）だけ。公開鍵の照合は `ct_eq` を使う。

使い方: tools/ct_boundary_audit.py
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FORGE = os.path.join(ROOT, "sigil", "forge")

# 暗号部品の使用箇所（ファイル → {トークン: 出現回数}）。コメントと文字列の外の識別子だけを数える。
TOKENS = ["sha256(", "Sha256", "ecdsa_p256_sign", "ecdsa_p256_verify", "ecdsa_p256_public_key", "EcdsaP256PrivateKey",
          "EcdsaP256PublicKey", "EcdsaP256Signature", "Secret", "ct_eq", "hmac_sha256", "expose"]
EXPECTED_USES = {
    "cli.sigil": {"ecdsa_p256_public_key": 1, "ct_eq": 1},
    "keys.sigil": {"EcdsaP256PublicKey": 1},
    "sign.sigil": {"sha256(": 1, "ecdsa_p256_sign": 1, "ecdsa_p256_verify": 1, "EcdsaP256PrivateKey": 1, "EcdsaP256PublicKey": 1, "EcdsaP256Signature": 1},
    "store.sigil": {"Sha256": 1, "Secret": 1, "EcdsaP256PrivateKey": 2},
}
# 秘密を持つ型を引数・戻り値・局所変数に持ってよい関数（ファイル:関数）。
SECRET_FUNCS = {"sign.sigil:sign_message", "store.sigil:load_private_key", "cli.sigil:sign_inner"}
SECRET_TYPES = ["Secret", "EcdsaP256PrivateKey"]
OUTPUT_CALLS = ["console.", "format(", "json_string(", "print", "log(", "File.", "fs.", "Dir.", "net.", "Tcp", "stdout", "stderr"]
# 出力の経路になりうる関数（書き出し・記録）。署名の結果（公開してよい証明）を書くのは正当なので、文に秘密の名前があるときだけ拒否する。
SINK_CALLS = ["emit", "write", "append", "log_line"]
SECRET_NAME = re.compile(r"(?i)\b(secret|scalar|private_key|priv)\b")
COMPARE = re.compile(r"(==|!=|<=|>=|(?<![-=])<(?![-=])|(?<![-=])>(?![-=]))")


def strip(src):
    """行コメントと文字列リテラルの中身を落とす。文字列とコメントは 1 回の走査で扱う（文字列の中の `//` はコメントではない）。"""
    out = []
    for line in src.splitlines():
        res = []
        i = 0
        in_str = False
        while i < len(line):
            c = line[i]
            if in_str:
                if c == "\\":
                    i += 2
                    continue
                if c == '"':
                    in_str = False
                    res.append('"')
            else:
                if c == '"':
                    in_str = True
                    res.append('"')
                elif c == "/" and line[i + 1:i + 2] == "/":
                    break
                else:
                    res.append(c)
            i += 1
        out.append("".join(res))
    return "\n".join(out)


def functions(src):
    """(関数名, 本文) の一覧（`fn` から次の `fn`/`pub fn`/ファイル末まで）。"""
    pat = re.compile(r"^(?:pub )?fn ([A-Za-z0-9_]+)", re.M)
    ms = list(pat.finditer(src))
    out = []
    for i, m in enumerate(ms):
        end = ms[i + 1].start() if i + 1 < len(ms) else len(src)
        out.append((m.group(1), src[m.start():end]))
    return out


def audit(sources):
    """sources: {ファイル名: 本文}。問題の一覧を返す。"""
    problems = []
    seen_uses = {}
    secret_funcs = set()
    for fname in sorted(sources):
        raw = sources[fname]
        src = strip(raw)
        counts = {}
        for t in TOKENS:
            tail = r"" if t.endswith("(") else r"(?![A-Za-z0-9_])"
            n = len(re.findall(r"(?<![A-Za-z0-9_.])" + re.escape(t) + tail, re.sub(r"^use .*$", "", src, flags=re.M)))
            if n:
                counts[t] = n
        if counts:
            seen_uses[fname] = counts
        for name, body in functions(src):
            sig_and_body = body
            if any(re.search(r"(?<![A-Za-z0-9_])" + t + r"(?![A-Za-z0-9_])", sig_and_body) for t in SECRET_TYPES) or "load_private_key(" in sig_and_body:
                secret_funcs.add("%s:%s" % (fname, name))
            if "expose" in re.findall(r"[A-Za-z_]+", body) or re.search(r"\.to_bytes\(\)", body) and "private" in body:
                if "ecdsa_p256_public_key" not in body:
                    problems.append("%s:%s: Secret.expose か秘密鍵のバイト列化がある" % (fname, name))
    # 1. 使用箇所の一覧
    if seen_uses != EXPECTED_USES:
        for f in sorted(set(seen_uses) | set(EXPECTED_USES)):
            if seen_uses.get(f) != EXPECTED_USES.get(f):
                problems.append("暗号部品の使用箇所が期待表と違う: %s 実際=%r 期待=%r（新しい使い方なら、レビューして tools/ct_boundary_audit.py の表を直す）" % (f, seen_uses.get(f), EXPECTED_USES.get(f)))
    # 2. 秘密を持つ型を扱う関数
    if secret_funcs != SECRET_FUNCS:
        problems.append("秘密を持つ型を扱う関数の一覧が期待表と違う: 実際=%r 期待=%r" % (sorted(secret_funcs), sorted(SECRET_FUNCS)))
    # 3. その関数の本体の検査（比較・出力）
    for key in sorted(secret_funcs):
        fname, name = key.split(":")
        src = strip(sources[fname])
        body = dict(functions(src))[name]
        for call in OUTPUT_CALLS:
            if call in body:
                problems.append("%s: 秘密を扱う関数に出力呼び出し %r がある" % (key, call))
        for st in re.split(r"[;{}]", body):
            st = " ".join(st.split())
            if SECRET_NAME.search(st) and any(re.search(r"(?<![A-Za-z0-9_])" + c + r"[A-Za-z0-9_]*\s*\(", st) for c in SINK_CALLS):
                problems.append("%s: 秘密の名前を含む文が書き出し・記録の関数を呼ぶ: %s" % (key, st))
        # 比較は、署名の結果（`Result` の失敗）や長さなど公開の値だけ。秘密の名前（key・secret・scalar・private）が比較の左右にあるものを拒否する。
        # 物理行ではなく文（`;`・`{`・`}` で区切った式）の単位で見る（比較が複数行にまたがっても見逃さない）。関数の先頭（シグネチャ）は除く。
        stmts = re.split(r"[;{}]", body.split("{", 1)[1] if "{" in body else body)
        for st in stmts:
            st = " ".join(st.split())
            if COMPARE.search(st) and re.search(r"(?i)\b(secret|scalar|private_key|priv)\b", st) and "->" not in st:
                problems.append("%s: 秘密の名前を含む比較がある: %s" % (key, st))
            # 分岐の選択子（match・if・while・for）に秘密の名前が現れるのは、std の関数の呼び出し結果（Result）を直接見る場合だけ許す。
            m = re.match(r"(?:\}\s*)?(?:else\s+)?(match|if|while|for)\b(.*)$", st)
            if m and re.search(r"(?i)\b(secret|scalar|private_key|priv)\b", m.group(2)):
                if not re.match(r"^\s*(?:let\s+\w+\s*=\s*)?(?:Ok|Err|Some|None)?\(?\s*(?:sign_message|ecdsa_p256_sign|ecdsa_p256_public_key|load_private_key|EcdsaP256PrivateKey\.from_secret)\(", m.group(2)):
                    problems.append("%s: 秘密の名前を含む分岐の選択子がある: %s" % (key, st))
    # 5. 公開鍵の照合は ct_eq（cli の sign）。
    cli = strip(sources["cli.sigil"])
    if "ct_eq(&entry.public_key, &public_key)" not in cli:
        problems.append("cli.sigil: 署名鍵の公開鍵と信頼束の照合が ct_eq でなくなっている")
    return problems, seen_uses, secret_funcs


def selftest(sources):
    """検査自体の検出力: 壊した複製で、検査が落ちること。"""
    def fails(name, edit):
        mod = dict(sources)
        fname, old, new = edit
        assert old in mod[fname], (name, "元の記述がない")
        mod[fname] = mod[fname].replace(old, new, 1)
        if not audit(mod)[0]:
            print("FAIL: 検査が壊れた複製を検出しない:", name)
            sys.exit(1)
    fails("署名関数に出力を足す", ("sign.sigil", "let sig = ecdsa_p256_sign(&private_key, &message)", "console.log(&private_key);\n  let sig = ecdsa_p256_sign(&private_key, &message)"))
    fails("鍵の読み込みで expose", ("store.sigil", "let secret = Secret.from_bytes(scalar);", "let secret = Secret.from_bytes(scalar);\n  let raw = secret.expose();"))
    fails("新しい HMAC の使用", ("verify.sigil", "pub fn verify(", "pub fn zz(k: &Secret) -> Int\n{\n  let h = hmac_sha256(&k, &Bytes.new());\n  return 0;\n}\n\npub fn verify("))
    fails("公開鍵の照合を == にする", ("cli.sigil", "ct_eq(&entry.public_key, &public_key)", "entry.public_key == public_key"))
    fails("秘密を持つ関数を足す", ("sign.sigil", "pub fn key_id_of(", "pub fn leak(private_key: &EcdsaP256PrivateKey) -> Int\n{\n  return 0;\n}\n\npub fn key_id_of("))
    fails("文字列の中の // の後ろに秘密依存の分岐を隠す", ("store.sigil", "let secret = Secret.from_bytes(scalar);", "let url = \"https://example.com\"; if scalar.get(0).unwrap_or(0) == 0 { return Err(1); }\n  let secret = Secret.from_bytes(scalar);"))
    fails("複数行にまたがる秘密依存の比較", ("store.sigil", "let secret = Secret.from_bytes(scalar);", "if scalar.get(0).unwrap_or(0)\n    == 0 { return Err(1); }\n  let secret = Secret.from_bytes(scalar);"))
    fails("秘密依存の match", ("store.sigil", "let secret = Secret.from_bytes(scalar);", "match scalar.get(0).unwrap_or(0) { 0 => { return Err(1); } _ => {} }\n  let secret = Secret.from_bytes(scalar);"))
    fails("秘密をファイルへ書き出す", ("store.sigil", "let secret = Secret.from_bytes(scalar);", "let _ = write_new(&\"/tmp/leaked-key\", &scalar);\n  let secret = Secret.from_bytes(scalar);"))
    fails("秘密の比較を足す", ("store.sigil", "let secret = Secret.from_bytes(scalar);", "let secret = Secret.from_bytes(scalar);\n  if scalar == secret { return Err(1); }"))


def main():
    sources = {}
    for fname in sorted(os.listdir(FORGE)):
        if fname.endswith(".sigil"):
            sources[fname] = open(os.path.join(FORGE, fname), encoding="utf-8").read()
    problems, seen_uses, secret_funcs = audit(sources)
    if problems:
        for p in problems:
            print("FAIL:", p)
        sys.exit(1)
    selftest(sources)
    print("定数時間境界の確認: 暗号部品の使用箇所 %d ファイル・秘密を持つ型を扱う関数 %d 件が期待表と一致し、秘密の比較・出力・expose がない"
          % (len(seen_uses), len(secret_funcs)) + "（検査自体も、壊した複製 10 通りを検出する）")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""段 2 の試験: 鍵保管・チャンク SHA-256・ローカル CLI（sign / verify / check-deps）の実行試験（ADR 0076 決定 7）。

期待値は、Sigil の実装とは独立に決める（hashlib・cryptography・os.chmod・os.symlink）。
各場面を、評価器（`sigil run --raw-argv`）とネイティブ出力（`sigil build --raw-argv`、Linux x86-64 で cc があるとき）の両方で、別々の作業ディレクトリで実行し、
(1) 期待どおりであること、(2) 両者の結果（終了コード・標準出力・標準エラー・作ったファイルのバイト列）が完全に一致することを確かめる。
確かめること:
  - 0o077 のどのビットでも、鍵は拒否される（0o600・0o400・0o700・0o500 は読める）。シンボリックリンクの鍵・成果物・入力・出力先、途中がリンクのパスは拒否される。
  - 鍵の中身の不正（長さ違い・ゼロ・n 以上のスカラー・hex の文字列）は拒否され、鍵の内容（生・hex・base64・10 進）が、標準出力・標準エラー・レポート・証明のどこにも出ない。
  - チャンクごとの SHA-256 が hashlib と一致する（チャンクの境界の前後・空・0 バイト・大きいもの）。
  - sign の出力は Python が独立に作った証明（RFC 6979 の決定的な署名）とバイト単位で一致し、Python の検証が通る。verify の正常・改ざん・未署名・warn・時刻・失効の各場面。
  - 鍵ローテーション（重複期間 → verify_only → 失効 → 信頼束から外す）の往復。
  - 終了コード（0・1・2）と構造化レポート JSON のスキーマ、check-deps、引数の誤り、出力の排他的な作成。
使い方: tools/cli_e2e.py <sigil の実行ファイル> [--no-native] [--only 場面名]
"""
import base64
import concurrent.futures as cf
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import traceback

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SIG_ROOT = os.path.join(ROOT, "sigil")
CLI_FILE = os.path.join(SIG_ROOT, "forge", "cli.sigil")
STORETEST = os.path.join(SIG_ROOT, "forgetest", "storetest.sigil")

N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
PREFIX = b"sigil-forge-attest-v1\n"
T0 = 1780000000
DAY = 86400
YEAR = 365 * DAY
COMMIT = "b" * 40


class Fail(Exception):
    pass


def check(cond, msg):
    if not cond:
        raise Fail(msg)


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Key:
    def __init__(self, label, scope, status="active", nb=None, na=None, d=None, base=T0):
        self.d = d if d is not None else int.from_bytes(hashlib.sha256(("forge-attest-e2e-key:" + label).encode()).digest(), "big") % (N - 1) + 1
        self.priv = ec.derive_private_key(self.d, ec.SECP256R1())
        self.pub = self.priv.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        self.kid = hashlib.sha256(self.pub).hexdigest()[:32]
        self.scope, self.status = scope, status
        self.nb = base - YEAR if nb is None else nb
        self.na = base + YEAR if na is None else na

    def raw(self):
        return self.d.to_bytes(32, "big")

    def sign(self, msg):
        return self.priv.sign(msg, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)).hex()

    def entry(self):
        return {"key_id": self.kid, "public_key": self.pub.hex(), "scope": self.scope, "not_before": self.nb, "not_after": self.na, "status": self.status}

    def verify(self, sig_hex, msg):
        self.priv.public_key().verify(bytes.fromhex(sig_hex), msg, ec.ECDSA(hashes.SHA256()))


def bundle_bytes(keys):
    return canon({"version": "v1", "keys": [k.entry() for k in keys]})


def revs_bytes(revs, signer, tamper=False):
    p = {"revocations": revs}
    e = {"version": "v1", "alg": "ecdsa-p256-sha256", "key_id": signer.kid, "payload": p, "signature": signer.sign(PREFIX + canon(p))}
    if tamper:
        e["payload"] = {"revocations": revs + [{"key_id": "c" * 32, "revoked_at": 1, "reason": "x"}]}
    return canon(e)


def dep(name, source="goodnasubi/sigil", pin="v1.2.3", label=None):
    return {"name": name, "source": source, "pin": pin, "sha256": sha(("dep:" + (label or name)).encode())}


def payload_of(artifact, name, version="1.0.0", kind="native-binary", built="2026-05-27T12:00:00Z", repo="goodnasubi/sigil-forge-attest", commit=COMMIT, deps=()):
    return {"artifact_kind": kind, "artifact_name": name, "artifact_version": version, "artifact_sha256": sha(artifact), "built_at": built,
            "source_repo": repo, "source_commit": commit, "dependencies": [dict(d) for d in deps]}


def attest_bytes(p, key):
    return canon({"version": "v1", "alg": "ecdsa-p256-sha256", "key_id": key.kid, "payload": p, "signature": key.sign(PREFIX + canon(p))})


def lock_bytes(deps):
    return canon({"version": "v1", "entries": [{"name": d["name"], "sha256": d["sha256"]} for d in deps]})


def allow_bytes(deps):
    return canon({"version": "v1", "entries": [{"name": d["name"], "source_prefix": d["source"], "pins": [d["pin"]]} for d in deps]})


def policy_warn(declared_at, expires_at, reason="migration"):
    return canon({"version": "v1", "mode": "warn", "declared_at": declared_at, "expires_at": expires_at, "reason": reason})


def rfc3339(secs):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(secs))


class Res:
    def __init__(self, rc, out, err):
        self.rc, self.out, self.err = rc, out, err

    def report(self):
        check(self.out.endswith("\n"), "標準出力が改行で終わらない: %r" % self.out)
        check(self.out.count("\n") == 1, "標準出力が 1 行でない: %r" % self.out)
        return json.loads(self.out)


class Env:
    """1 つの実行方式（評価器かネイティブ）の作業ディレクトリと、実行の記録。"""

    def __init__(self, mode, sigil, cli_exe, w):
        self.mode, self.sigil, self.cli_exe, self.w = mode, sigil, cli_exe, w
        self.trace = []
        self.secrets = []   # 標準出力・標準エラー・ファイルに出てはいけない鍵の内容

    def path(self, name):
        return os.path.join(self.w, name)

    def write(self, name, data, mode=0o644):
        p = self.path(name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
        os.chmod(p, mode)
        return p

    def read(self, name):
        with open(self.path(name), "rb") as f:
            return f.read()

    def exists(self, name):
        return os.path.lexists(self.path(name))

    def run(self, *args, tag=""):
        if self.mode == "eval":
            cmd = [self.sigil, "run", "--root", SIG_ROOT, "--raw-argv", CLI_FILE, "main"] + list(args)
        else:
            cmd = [self.cli_exe] + list(args)
        r = subprocess.run(cmd, cwd=self.w, capture_output=True, text=True, timeout=900)
        res = Res(r.returncode, r.stdout, r.stderr)
        self.trace.append({"tag": tag, "args": list(args), "rc": res.rc, "out": res.out, "err": res.err})
        for s in self.secrets:
            for needle in leak_needles(s):
                check(needle not in res.out.encode("latin-1", "replace") and needle not in res.err.encode("latin-1", "replace"),
                      "秘密が標準出力・標準エラーに出た: %r（%s）" % (args[:2], tag))
        return res

    def call(self, fn, *args):
        """forgetest.storetest の関数（Sigil）を呼ぶ。"""
        if self.mode == "eval":
            cmd = [self.sigil, "run", "--root", SIG_ROOT, STORETEST, fn] + [str(a) for a in args]
        else:
            cmd = [self.native_store[fn]] + [str(a) for a in args]
        r = subprocess.run(cmd, cwd=self.w, capture_output=True, text=True, timeout=900)
        check(r.returncode == 0, "%s が異常終了した: %s %s" % (fn, r.stdout, r.stderr))
        out = r.stdout.strip()
        if out.startswith('"') and out.endswith('"'):
            out = json.loads(out)
        self.trace.append({"tag": fn, "args": [str(a).replace(self.w, "<w>") for a in args], "out": out})
        return out


def leak_needles(raw32):
    """32 バイトの鍵が、標準出力・標準エラー・ファイルのどこかに、そのまま・hex・base64・10 進で出ていないことを確かめるための探索語。"""
    d = int.from_bytes(raw32, "big")
    return [raw32, raw32.hex().encode(), raw32.hex().upper().encode(), base64.b64encode(raw32), base64.urlsafe_b64encode(raw32), str(d).encode()]


# ---------------------------------------------------------------------------------------------------------------------------------------
# 固定の部品

class Fx:
    """鍵・信頼束・失効一覧・成果物・ロック表・許可表を作業ディレクトリに置く。"""

    def __init__(self, env, base=T0):
        self.env, self.base = env, base
        self.ci = Key("ci", "ci-build", base=base)
        self.ci2 = Key("ci2", "ci-build", base=base)
        self.old = Key("old", "ci-build", base=base)
        self.rel = Key("release", "release", base=base)
        self.pol = Key("policy", "policy-sign", base=base, na=base + 10 * YEAR)
        self.stranger = Key("stranger", "ci-build", base=base)
        self.art = b"artifact-bytes-" + b"x" * 100
        self.deps = [dep("alpha"), dep("beta", source="goodnasubi/sigil-hourglass-time", pin="a" * 40)]
        env.write("art.bin", self.art)
        for name, k in (("ci.key", self.ci), ("ci2.key", self.ci2), ("old.key", self.old), ("rel.key", self.rel), ("pol.key", self.pol), ("stranger.key", self.stranger)):
            env.write(name, k.raw(), 0o600)
        env.secrets = [k.raw() for k in (self.ci, self.ci2, self.old, self.rel, self.pol, self.stranger)]
        self.set_bundle([self.ci, self.ci2, self.old, self.rel, self.pol])
        self.set_revs([])
        env.write("lock.json", lock_bytes(self.deps))
        env.write("allow.json", allow_bytes(self.deps))

    def set_bundle(self, keys):
        self.env.write("bundle.json", bundle_bytes(keys))

    def set_revs(self, revs, tamper=False):
        self.env.write("revs.json", revs_bytes(revs, self.pol, tamper))

    def tm(self, lo=None, hi=None):
        lo = self.base if lo is None else lo
        return ["--time-lower", str(lo), "--time-upper", str(self.base + 1 if hi is None else hi)]

    def sign_args(self, key="ci.key", out="out.attest.json", artifact="art.bin", deps=None, extra=(), time_args=None):
        a = ["sign", "--key", key, "--trust-bundle", "bundle.json", "--revocations", "revs.json", "--artifact", artifact, "--out", out,
             "--kind", "native-binary", "--version", "1.0.0", "--built-at", "2026-05-27T12:00:00Z", "--source-repo", "goodnasubi/sigil-forge-attest", "--source-commit", COMMIT]
        for d in (self.deps if deps is None else deps):
            a += ["--dep", ",".join([d["name"], d["source"], d["pin"], d["sha256"]])]
        return a + list(extra) + (self.tm() if time_args is None else time_args)

    def verify_args(self, attest="out.attest.json", artifact="art.bin", measured=None, extra=(), time_args=None, with_attest=True):
        a = ["verify", "--artifact", artifact, "--trust-bundle", "bundle.json", "--revocations", "revs.json", "--lock", "lock.json", "--allowlist", "allow.json"]
        if with_attest:
            a += ["--attest", attest]
        for d in (self.deps if measured is None else measured):
            a += ["--measured", "%s:%s" % (d["name"], d["sha256"])]
        return a + list(extra) + (self.tm() if time_args is None else time_args)

    def expected_attest(self, key, deps=None, artifact=None, name="art.bin"):
        return attest_bytes(payload_of(self.art if artifact is None else artifact, name, deps=self.deps if deps is None else deps), key)


def expect_report(res, rc, verdict, code, reason=None, action=None, key_id=None, mode="enforce", failures=None, warn_expired=False, name="art.bin", size=None, sha_hex=None, times=None):
    check(res.rc == rc, "終了コードが違う: 実際 %d 期待 %d（標準出力 %r 標準エラー %r）" % (res.rc, rc, res.out, res.err))
    rep = res.report()
    check(rep["schema_version"] == "1" and rep["command"] == "verify", "レポートの版・コマンドが違う: %r" % rep)
    check(rep["result"] == {"code": code, "name": verdict}, "結果が違う: %r（期待 %s）" % (rep["result"], verdict))
    if reason is not None:
        check(rep["reason"] == reason, "理由が違う: %r（期待 %d）" % (rep["reason"], reason))
    if action is not None:
        check(rep["action"] == action, "動作が違う: %r（期待 %s）" % (rep["action"], action))
    if key_id is not None:
        check(rep["key_id"] == key_id, "key_id が違う: %r" % rep["key_id"])
    check(rep["policy_mode"] == mode, "モードが違う: %r" % rep["policy_mode"])
    check(rep["warn_expired"] == warn_expired, "warn_expired が違う: %r" % rep["warn_expired"])
    check(rep["dependency_failures"] == (failures or []), "依存の失敗が違う: %r" % rep["dependency_failures"])
    if rep["artifact"] is not None:
        check(rep["artifact"]["name"] == name, "成果物の名前が違う: %r" % rep["artifact"])
        if size is not None:
            check(rep["artifact"]["size"] == size, "成果物の大きさが違う")
        if sha_hex is not None:
            check(rep["artifact"]["sha256"] == sha_hex, "成果物の SHA-256 が違う")
    if times is not None:
        check(rep["verified_at"] == {"lower": rfc3339(times[0]), "upper": rfc3339(times[1])}, "検証時刻が違う: %r" % rep["verified_at"])
    check(res.err == "", "標準エラーに出力がある: %r" % res.err)
    return rep


def expect_error(res, why=None):
    check(res.rc == 2, "終了コードが 2 でない: %d（%r %r）" % (res.rc, res.out, res.err))
    check(res.out == "", "実行エラーなのに標準出力がある: %r" % res.out)
    check(res.err.startswith("forge-attest: "), "標準エラーの形が違う: %r" % res.err)
    if why:
        check(why in res.err, "標準エラーに %r がない: %r" % (why, res.err))


# ---------------------------------------------------------------------------------------------------------------------------------------
# 場面（env: Env）

def s_sign_verify(env):
    fx = Fx(env)
    r = env.run(*fx.sign_args(), tag="sign")
    check(r.rc == 0, "sign が失敗した: %r %r" % (r.out, r.err))
    want = fx.expected_attest(fx.ci)
    check(env.read("out.attest.json") == want, "sign の出力が、Python が独立に作った証明と一致しない")
    check(r.out == "signed key_id=%s sha256=%s size=%d\n" % (fx.ci.kid, sha(fx.art), len(fx.art)), "sign の標準出力が違う: %r" % r.out)
    e = json.loads(want)
    fx.ci.verify(e["signature"], PREFIX + canon(e["payload"]))
    r = env.run(*fx.verify_args(), tag="verify")
    rep = expect_report(r, 0, "Verified", 1, reason=0, action="pass", key_id=fx.ci.kid, size=len(fx.art), sha_hex=sha(fx.art), times=(T0, T0 + 1))
    # --report は標準出力と同じ内容をファイルへ（排他的に作る）。
    r2 = env.run(*fx.verify_args(extra=["--report", "r1.json"]), tag="verify+report")
    check(r2.rc == 0 and env.read("r1.json") == r2.out.encode(), "--report の内容が標準出力と違う")
    r3 = env.run(*fx.verify_args(extra=["--report", "r1.json"]), tag="verify+report-exists")
    check(r3.rc == 2 and "report file" in r3.err and "already exist" in r3.err, "既存のレポートの上書きを拒否しない: %r" % r3.err)
    check(env.read("r1.json") == r2.out.encode(), "既存のレポートが書き換わった")
    check(r3.out == "", "レポートを書けないのに標準出力へ結果を出した: %r" % r3.out)
    r4 = env.run(*fx.verify_args(extra=["--report", "nodir/r.json"]), tag="verify+report-unwritable")
    check(r4.rc == 2 and r4.out == "", "書けないレポートの場合に標準出力が空でない: %r" % r4.out)
    # 名前にコロンを含む依存（npm:foo）: 実測は最後のコロンで分ける。
    cdeps = [dep("npm:foo", source="npmjs/org"), dep("beta", source="goodnasubi/sigil-hourglass-time", pin="a" * 40)]
    env.write("lock.json", lock_bytes(cdeps))
    env.write("allow.json", allow_bytes(cdeps))
    r5 = env.run(*fx.sign_args(out="colon.attest.json", deps=cdeps), tag="sign colon dep")
    check(r5.rc == 0, "コロンを含む名前の依存の署名に失敗した: %r" % r5.err)
    expect_report(env.run(*fx.verify_args(attest="colon.attest.json", measured=cdeps), tag="verify colon dep"), 0, "Verified", 1, key_id=fx.ci.kid)
    r6 = env.run("check-deps", "--lock", "lock.json", "--allowlist", "allow.json", "--attest", "colon.attest.json", "--measured", "npm:foo:" + cdeps[0]["sha256"],
                 "--measured", "beta:" + cdeps[1]["sha256"], tag="check-deps colon dep")
    check(r6.rc == 0, "check-deps がコロンを含む名前の実測を読めない: %r %r" % (r6.out, r6.err))
    env.write("lock.json", lock_bytes(fx.deps))
    env.write("allow.json", allow_bytes(fx.deps))
    # 秘密がファイルにも出ていない。
    for name in ("out.attest.json", "r1.json"):
        for s in env.secrets:
            for needle in leak_needles(s):
                check(needle not in env.read(name), "秘密が %s に出た" % name)
    # 名前の既定は成果物のファイル名。--name で変えられる。
    r = env.run(*fx.sign_args(out="named.attest.json", extra=["--name", "my-app"]), tag="sign --name")
    check(r.rc == 0 and env.read("named.attest.json") == fx.expected_attest(fx.ci, name="my-app"), "--name の署名が一致しない")
    # 依存なし・1 件・複数の署名と検証。
    r = env.run(*fx.sign_args(out="nodeps.attest.json", deps=[]), tag="sign no deps")
    check(r.rc == 0, "依存なしの署名に失敗した")
    r = env.run(*fx.verify_args(attest="nodeps.attest.json", measured=[]), tag="verify no deps")
    check(r.rc == 1, "ロック表にある依存が宣言にないのに通った")
    rep = r.report()
    check(rep["result"]["name"] == "UnverifiedDependency" and rep["reason"] == 55, "依存なしの証明の結果が違う: %r" % rep)


def s_tamper(env):
    fx = Fx(env)
    check(env.run(*fx.sign_args(), tag="sign").rc == 0, "sign が失敗した")
    # 成果物の改ざん（1 バイト）。
    env.write("tampered.bin", fx.art[:-1] + b"Y")
    expect_report(env.run(*fx.verify_args(artifact="tampered.bin"), tag="artifact"), 1, "InvalidSignature", 5, reason=32, action="block", key_id=fx.ci.kid, name="tampered.bin")
    # 証明のペイロードの改ざん（版を書き換える。署名は元のまま）。
    e = json.loads(env.read("out.attest.json"))
    e["payload"]["artifact_version"] = "9.9.9"
    env.write("payload.attest.json", canon(e))
    expect_report(env.run(*fx.verify_args(attest="payload.attest.json"), tag="payload"), 1, "InvalidSignature", 5, reason=31, action="block", key_id=fx.ci.kid)
    # 署名の改ざん（最後の 1 文字）。
    e = json.loads(env.read("out.attest.json"))
    s = e["signature"]
    e["signature"] = s[:-1] + ("0" if s[-1] != "0" else "1")
    env.write("sig.attest.json", canon(e))
    r = env.run(*fx.verify_args(attest="sig.attest.json"), tag="signature")
    check(r.rc == 1 and r.report()["result"]["name"] == "InvalidSignature", "署名の改ざんを検出しない: %r" % r.out)
    # 信頼束にない鍵（Python が署名した証明）。
    env.write("stranger.attest.json", attest_bytes(payload_of(fx.art, "art.bin", deps=fx.deps), fx.stranger))
    expect_report(env.run(*fx.verify_args(attest="stranger.attest.json"), tag="stranger"), 1, "InvalidSignature", 5, reason=30, action="block", key_id=fx.stranger.kid)
    # 別の用途（policy-sign）の鍵で署名した証明は、成果物には使えない。
    env.write("pol.attest.json", attest_bytes(payload_of(fx.art, "art.bin", deps=fx.deps), fx.pol))
    expect_report(env.run(*fx.verify_args(attest="pol.attest.json"), tag="scope"), 1, "InvalidSignature", 5, reason=33, action="block", key_id=fx.pol.kid)
    # 証明が JSON でない・大きすぎる（入力の上限 256 KiB を超える）。
    env.write("junk.attest.json", b"not json")
    r = env.run(*fx.verify_args(attest="junk.attest.json"), tag="junk")
    check(r.rc == 1 and r.report()["result"]["name"] == "InvalidSignature", "壊れた証明を拒否しない")
    env.write("huge.attest.json", b" " * (256 * 1024 + 1))
    expect_error(env.run(*fx.verify_args(attest="huge.attest.json"), tag="huge"), "attest file")
    # 署名できなかった鍵（stranger.key）は信頼束にない。
    r = env.run(*fx.sign_args(key="stranger.key", out="s.attest.json"), tag="sign stranger")
    expect_error(r, "not in the trust bundle")
    check(not env.exists("s.attest.json"), "拒否した署名の出力ファイルができている")


def s_unsigned_warn(env):
    fx = Fx(env)
    expect_report(env.run(*fx.verify_args(with_attest=False), tag="unsigned"), 1, "Unsigned", 2, reason=0, action="block", key_id="")
    env.write("warn.json", policy_warn(T0 - DAY, T0 + 30 * DAY))
    expect_report(env.run(*fx.verify_args(with_attest=False, extra=["--policy", "warn.json"]), tag="unsigned warn"), 0, "Unsigned", 2, reason=0, action="pass_warn", mode="warn")
    # warn の期限が切れていれば enforce に戻る。
    env.write("warn_old.json", policy_warn(T0 - 40 * DAY, T0 - 10 * DAY))
    expect_report(env.run(*fx.verify_args(with_attest=False, extra=["--policy", "warn_old.json"]), tag="warn expired"), 1, "Unsigned", 2, reason=0, action="block", mode="enforce", warn_expired=True)
    # 壊れたポリシー → PolicyError（遮断）。
    env.write("bad_policy.json", b"warn")
    expect_report(env.run(*fx.verify_args(with_attest=False, extra=["--policy", "bad_policy.json"]), tag="bad policy"), 1, "PolicyError", 7, reason=11, action="block")
    # warn でも、署名の改ざん・失効鍵は遮断される。
    check(env.run(*fx.sign_args(), tag="sign").rc == 0, "sign が失敗した")
    env.write("tampered.bin", fx.art[:-1] + b"Z")
    r = env.run(*fx.verify_args(artifact="tampered.bin", extra=["--policy", "warn.json"]), tag="warn tampered")
    check(r.rc == 1 and r.report()["action"] == "block", "warn で改ざんが通った: %r" % r.out)
    # warn で、依存の不一致（実測がない）は警告つきで通る。
    expect_report(env.run(*fx.verify_args(measured=[], extra=["--policy", "warn.json"]), tag="warn dep"), 0, "UnverifiedDependency", 3, reason=54, action="pass_warn", mode="warn",
                  failures=[{"code": 4, "name": "alpha"}])


def s_perm_cli(env):
    fx = Fx(env)
    for mode, ok in ((0o600, True), (0o400, True), (0o640, False), (0o604, False), (0o666, False)):
        os.chmod(env.path("ci.key"), mode)
        out = "p%o.attest.json" % mode
        r = env.run(*fx.sign_args(out=out), tag="sign mode %o" % mode)
        if ok:
            check(r.rc == 0 and env.exists(out), "0o%o の鍵で署名できない: %r" % (mode, r.err))
        else:
            expect_error(r, "permissions that are too open")
            check(not env.exists(out), "権限の緩い鍵で、出力ファイルができた")


def s_symlinks_cli(env):
    fx = Fx(env)
    os.symlink("ci.key", env.path("link.key"))
    expect_error(env.run(*fx.sign_args(key="link.key"), tag="key symlink"), "cannot be opened")
    os.makedirs(env.path("real"), exist_ok=True)
    os.symlink("real", env.path("linkdir"))
    shutil.copy(env.path("ci.key"), env.path("real/ci.key"))
    os.chmod(env.path("real/ci.key"), 0o600)
    r = env.run(*fx.sign_args(key="real/ci.key", out="o1.json"), tag="key in real dir")
    check(r.rc == 0, "通常のサブディレクトリの鍵が読めない: %r" % r.err)
    expect_error(env.run(*fx.sign_args(key="linkdir/ci.key", out="o2.json"), tag="key via symlink dir"), "cannot be opened")
    os.symlink("art.bin", env.path("link.bin"))
    expect_error(env.run(*fx.sign_args(artifact="link.bin", out="o3.json"), tag="artifact symlink"), "artifact")
    r = env.run(*fx.sign_args(out="ok.attest.json"), tag="sign")
    check(r.rc == 0, "sign が失敗した")
    os.symlink("ok.attest.json", env.path("link.attest.json"))
    expect_error(env.run(*fx.verify_args(attest="link.attest.json"), tag="attest symlink"), "attest file")
    os.symlink("bundle.json", env.path("link.bundle.json"))
    a = fx.verify_args(attest="ok.attest.json")
    a[a.index("--trust-bundle") + 1] = "link.bundle.json"
    expect_error(env.run(*a, tag="bundle symlink"), "trust-bundle file")
    # 出力先がシンボリックリンクなら、リンク先を作らず・上書きしない。
    env.write("victim.txt", b"victim")
    os.symlink("victim.txt", env.path("link.out.json"))
    expect_error(env.run(*fx.sign_args(out="link.out.json"), tag="out symlink"), "output file")
    check(env.read("victim.txt") == b"victim", "リンク先が書き換わった")
    os.symlink("nowhere.json", env.path("dangling.out.json"))
    expect_error(env.run(*fx.sign_args(out="dangling.out.json"), tag="out dangling symlink"), "output file")
    check(not env.exists("nowhere.json"), "ぶら下がったリンクの先ができた")
    # 出力先が既存のファイルなら、上書きしない。
    env.write("existing.json", b"keep")
    expect_error(env.run(*fx.sign_args(out="existing.json"), tag="out exists"), "output file")
    check(env.read("existing.json") == b"keep", "既存の出力が書き換わった")
    # 鍵がディレクトリ・ない。
    expect_error(env.run(*fx.sign_args(key="real"), tag="key is dir"), "key file")
    expect_error(env.run(*fx.sign_args(key="nokey"), tag="key missing"), "cannot be opened")


def not_exists(env, name):
    return not env.exists(name)


def s_key_content(env):
    fx = Fx(env)
    cases = {
        "len31": hashlib.sha256(b"a").digest()[:31],
        "len33": hashlib.sha256(b"b").digest() + b"\x01",
        "empty": b"",
        "hex_text": hashlib.sha256(b"c").hexdigest().encode(),
        "zero": b"\x00" * 32,
        "order_n": N.to_bytes(32, "big"),
        "above_n": (N + 1).to_bytes(32, "big"),
        "all_ff": b"\xff" * 32,
    }
    for name, content in cases.items():
        env.write(name + ".key", content, 0o600)
        env.secrets.append(content if len(content) == 32 else hashlib.sha256(content).digest())
    env.write("nminus1.key", (N - 1).to_bytes(32, "big"), 0o600)
    env.write("one.key", (1).to_bytes(32, "big"), 0o600)
    for name in cases:
        r = env.run(*fx.sign_args(key=name + ".key", out=name + ".out"), tag="sign " + name)
        expect_error(r, "key file")
        check(not env.exists(name + ".out"), "不正な鍵で出力ができた: " + name)
        for content in (cases[name],):
            if len(content) >= 8:
                for needle in (content, content.hex().encode(), base64.b64encode(content)):
                    check(needle not in (r.out + r.err).encode("latin-1", "replace"), "不正な鍵の内容が出力に出た: " + name)
    # スカラーとして有効な境界（1 と n-1）は、鍵として読める（信頼束にはないので sign は拒否されるが、鍵のエラーではない）。
    for name in ("nminus1", "one"):
        r = env.run(*fx.sign_args(key=name + ".key", out=name + ".out"), tag="sign " + name)
        expect_error(r, "not in the trust bundle")


def s_store_keys(env):
    fx = Fx(env)
    d = env.path("keys")
    os.makedirs(d)
    names = []
    good = fx.ci.raw()
    for mode in (0o600, 0o400, 0o700, 0o500, 0o200, 0o100, 0o000, 0o040, 0o020, 0o010, 0o004, 0o002, 0o001, 0o640, 0o644, 0o660, 0o666, 0o770, 0o777, 0o601, 0o610, 0o620):
        n = "k%03o" % mode
        p = os.path.join(d, n)
        with open(p, "wb") as f:
            f.write(good)
        os.chmod(p, mode)
        names.append(n)
    # 0o000・0o100・0o200 などは、自分でも読めないことがある（root では読める）。期待は「下位 6 ビットが 0 か」だけで決めるが、読めない場合は 1（開けない）になる。
    os.symlink("k600", os.path.join(d, "klink"))
    os.mkdir(os.path.join(d, "kdir"))
    with open(os.path.join(d, "kempty"), "wb"):
        pass
    os.chmod(os.path.join(d, "kempty"), 0o600)
    names += ["klink", "kdir", "kempty", "kmissing"]
    out = env.call("key_codes", d, ",".join(names))
    got = dict(item.split("=", 1) for item in out.split(","))
    for n in names:
        if n.startswith("k") and n[1:].isdigit() and len(n) == 4:
            mode = int(n[1:], 8)
            if mode % 64 != 0:
                # 所有者が読めない権限（0o040 など）は、root 以外では権限の判定より前に開けず（err:1）、読める場合（root・所有者の読み取りあり）は err:2。どちらも拒否。
                if os.access(os.path.join(d, n), os.R_OK):
                    check(got[n] == "err:2", "0o%o の鍵が権限で拒否されない: %s" % (mode, got[n]))
                else:
                    check(got[n] in ("err:1", "err:2"), "0o%o の鍵が拒否されない: %s" % (mode, got[n]))
            elif os.access(os.path.join(d, n), os.R_OK):
                check(got[n] == "ok:" + fx.ci.kid, "0o%o の鍵が読めない: %s" % (mode, got[n]))
            else:
                check(got[n] == "err:1", "読めない鍵の結果が違う: %s %s" % (n, got[n]))
    check(got["klink"] == "err:1", "シンボリックリンクの鍵が拒否されない: %s" % got["klink"])
    check(got["kdir"] in ("err:3", "err:1"), "ディレクトリの鍵が拒否されない: %s" % got["kdir"])
    check(got["kempty"] == "err:5", "空の鍵が拒否されない: %s" % got["kempty"])
    check(got["kmissing"] == "err:1", "ない鍵の結果が違う: %s" % got["kmissing"])
    check(good.hex() not in out, "鍵の内容が結果に出た")


def s_store_hash(env):
    d = env.path("blobs")
    os.makedirs(d)
    sizes = [0, 1, 2, 3, 6, 7, 8, 13, 14, 15, 21, 63, 64, 65, 127, 128, 129, 200]
    names = []
    for n in sizes:
        data = bytes((i * 7 + n) % 256 for i in range(n))
        with open(os.path.join(d, "b%d" % n), "wb") as f:
            f.write(data)
        names.append("b%d" % n)
    for chunk in (1, 7, 64):
        use = names if chunk > 1 else [x for x in names if int(x[1:]) <= 65]
        out = env.call("hash_codes", d, ",".join(use), chunk)
        got = dict(item.split("=", 1) for item in out.split(","))
        for x in use:
            data = open(os.path.join(d, x), "rb").read()
            check(got[x] == "%s:%d" % (sha(data), len(data)), "チャンク %d の SHA-256 が違う: %s %s" % (chunk, x, got[x]))
    # 大きい（複数の 64 KiB チャンク）。
    big = {}
    for n in (65535, 65536, 65537, 131072, 150001):
        data = hashlib.sha256(str(n).encode()).digest() * (n // 32 + 1)
        data = data[:n]
        with open(os.path.join(d, "big%d" % n), "wb") as f:
            f.write(data)
        big["big%d" % n] = data
    os.symlink("b64", os.path.join(d, "hlink"))
    os.mkdir(os.path.join(d, "hdir"))
    out = env.call("hash_codes", d, ",".join(list(big) + ["hlink", "hdir", "hmissing"]), 65536)
    got = dict(item.split("=", 1) for item in out.split(","))
    for x, data in big.items():
        check(got[x] == "%s:%d" % (sha(data), len(data)), "大きいファイルの SHA-256 が違う: %s %s" % (x, got[x]))
    check(got["hlink"] == "err:1", "シンボリックリンクの成果物が拒否されない: %s" % got["hlink"])
    check(got["hdir"] in ("err:3", "err:1"), "ディレクトリの成果物が拒否されない: %s" % got["hdir"])
    check(got["hmissing"] == "err:1", "ない成果物の結果が違う: %s" % got["hmissing"])
    # 上限（4 GiB）を超える疎なファイルは、読む前に拒否される。
    try:
        with open(os.path.join(d, "sparse"), "wb") as f:
            f.truncate(4294967296 + 1)
        out = env.call("hash_codes", d, "sparse", 65536)
        check(out == "sparse=err:4", "上限を超える成果物が拒否されない: %s" % out)
    except OSError:
        pass


def s_rotation(env):
    fx = Fx(env)
    art = fx.art
    # 1. 旧鍵（ci）だけが active。
    fx.set_bundle([fx.ci, fx.pol])
    check(env.run(*fx.sign_args(out="a_old.json"), tag="sign old").rc == 0, "旧鍵の署名に失敗した")
    expect_report(env.run(*fx.verify_args(attest="a_old.json"), tag="verify old"), 0, "Verified", 1, key_id=fx.ci.kid)
    # 2. 重複期間: 新鍵（ci2）を active で追加。どちらでも署名・検証できる。
    fx.set_bundle([fx.ci, fx.ci2, fx.pol])
    check(env.run(*fx.sign_args(key="ci2.key", out="a_new.json"), tag="sign new").rc == 0, "新鍵の署名に失敗した")
    check(env.read("a_new.json") == fx.expected_attest(fx.ci2), "新鍵の署名が Python の独立計算と違う")
    check(env.run(*fx.sign_args(out="a_old2.json"), tag="sign old in overlap").rc == 0, "重複期間に旧鍵で署名できない")
    for a, k in (("a_old.json", fx.ci), ("a_new.json", fx.ci2), ("a_old2.json", fx.ci)):
        expect_report(env.run(*fx.verify_args(attest=a), tag="overlap " + a), 0, "Verified", 1, key_id=k.kid)
    # 3. 旧鍵を verify_only に落とす: 新規署名は新鍵だけ。既存の成果物の検証は旧鍵でも続く。
    fx.ci.status = "verify_only"
    fx.set_bundle([fx.ci, fx.ci2, fx.pol])
    r = env.run(*fx.sign_args(out="a_old3.json"), tag="sign verify_only")
    expect_error(r, "verify_only keys cannot sign")
    check(not env.exists("a_old3.json"), "verify_only の鍵で出力ができた")
    check(env.run(*fx.sign_args(key="ci2.key", out="a_new2.json"), tag="sign new 2").rc == 0, "新鍵の署名に失敗した")
    for a, k in (("a_old.json", fx.ci), ("a_new.json", fx.ci2), ("a_new2.json", fx.ci2)):
        expect_report(env.run(*fx.verify_args(attest=a), tag="verify_only " + a), 0, "Verified", 1, key_id=k.kid)
    # 4. 旧鍵を失効する（署名つきの失効一覧）: 旧鍵の証明は全件拒否。新鍵は通る。旧鍵では署名もできない。
    fx.set_revs([{"key_id": fx.ci.kid, "revoked_at": T0 - 100, "reason": "key compromised"}])
    for a in ("a_old.json", "a_old2.json"):
        expect_report(env.run(*fx.verify_args(attest=a), tag="revoked " + a), 1, "RevokedKey", 6, reason=60, action="block", key_id=fx.ci.kid)
    expect_report(env.run(*fx.verify_args(attest="a_new.json"), tag="revoked: new ok"), 0, "Verified", 1, key_id=fx.ci2.kid)
    fx.ci.status = "active"
    fx.set_bundle([fx.ci, fx.ci2, fx.pol])
    expect_error(env.run(*fx.sign_args(out="a_rev.json"), tag="sign revoked"), "revoked")
    # 5. 失効一覧の署名が壊れている・署名者が policy-sign でない → 検証器全体が fail-closed（新鍵の証明も通らない）。
    fx.set_revs([{"key_id": fx.ci.kid, "revoked_at": T0 - 100, "reason": "x"}], tamper=True)
    expect_report(env.run(*fx.verify_args(attest="a_new.json"), tag="tampered revocations"), 1, "PolicyError", 7, reason=14, action="block")
    env.write("revs.json", revs_bytes([], fx.ci))
    expect_report(env.run(*fx.verify_args(attest="a_new.json"), tag="revocations signer scope"), 1, "PolicyError", 7, reason=14, action="block")
    env.write("revs.json", b"not json")
    expect_report(env.run(*fx.verify_args(attest="a_new.json"), tag="revocations garbage"), 1, "PolicyError", 7, reason=14, action="block")
    os.remove(env.path("revs.json"))
    expect_error(env.run(*fx.verify_args(attest="a_new.json"), tag="revocations missing"), "revocations file")
    fx.set_revs([])
    # 6. 旧鍵を信頼束から外す: 旧鍵の証明は、未知の鍵として拒否される。
    fx.set_bundle([fx.ci2, fx.pol])
    expect_report(env.run(*fx.verify_args(attest="a_old.json"), tag="old removed"), 1, "InvalidSignature", 5, reason=30, action="block", key_id=fx.ci.kid)
    expect_report(env.run(*fx.verify_args(attest="a_new.json"), tag="new still ok"), 0, "Verified", 1, key_id=fx.ci2.kid)
    # 7. 有効期間: 新鍵の期間を過ぎた時刻で検証すると ExpiredKey（誤差区間の全体が期間内でなければならない）。
    late = fx.ci2.na + 10
    expect_report(env.run(*fx.verify_args(attest="a_new.json", time_args=["--time-lower", str(late), "--time-upper", str(late + 1)]), tag="expired"), 1, "ExpiredKey", 4, reason=40, action="block", key_id=fx.ci2.kid)
    edge = fx.ci2.na - 1
    expect_report(env.run(*fx.verify_args(attest="a_new.json", time_args=["--time-lower", str(edge), "--time-upper", str(edge + 1)]), tag="edge ok"), 0, "Verified", 1)
    expect_report(env.run(*fx.verify_args(attest="a_new.json", time_args=["--time-lower", str(edge), "--time-upper", str(edge + 2)]), tag="straddle"), 1, "ExpiredKey", 4, reason=40)
    env.write("warn.json", policy_warn(T0 - DAY, T0 + 30 * DAY))
    expect_report(env.run(*fx.verify_args(attest="a_new.json", time_args=["--time-lower", str(late), "--time-upper", str(late + 1)], extra=["--policy", "warn.json"]), tag="expired warn"), 1, "ExpiredKey", 4,
                  action="block", mode="enforce", warn_expired=True)
    # 署名側も、期間外の鍵では署名しない。
    expect_error(env.run(*fx.sign_args(key="ci2.key", out="late.json", time_args=["--time-lower", str(late), "--time-upper", str(late + 1)]), tag="sign expired"), "validity period")
    _ = art


def s_time_args(env):
    fx = Fx(env)
    base = fx.sign_args(time_args=[])
    expect_error(env.run(*base, tag="sign no time"), "time is unavailable")
    check(env.run(*fx.sign_args(), tag="sign").rc == 0, "sign が失敗した")
    v = fx.verify_args(time_args=[])
    expect_error(env.run(*v, tag="verify no time"), "time is unavailable")
    expect_error(env.run(*fx.verify_args(time_args=["--time-lower", str(T0)]), tag="only lower"), "--time-upper")
    expect_error(env.run(*fx.verify_args(time_args=["--time-lower", "10", "--time-upper", "5"]), tag="lower > upper"), "interval is invalid")
    expect_error(env.run(*fx.verify_args(time_args=["--time-lower", "x", "--time-upper", "5"]), tag="not a number"), "non-negative integer")
    expect_error(env.run(*fx.verify_args(time_args=["--time-lower", "-1", "--time-upper", "5"]), tag="negative"), "non-negative integer")
    expect_error(env.run(*fx.verify_args(time_args=["--time-lower", str(T0), "--time-upper", str(T0), "--clock-error", "5"]), tag="both"), "not both")
    expect_error(env.run(*fx.verify_args(time_args=["--clock-error", "100000"]), tag="clock-error too large"), "at most 3600")
    expect_error(env.run(*fx.verify_args(time_args=["--clock-error", "abc"]), tag="clock-error nan"), "non-negative integer")


def s_clock_error(env):
    now = int(time.time())
    fx = Fx(env, base=now)
    check(env.run(*fx.sign_args(time_args=["--clock-error", "5"]), tag="sign clock").rc == 0, "--clock-error の署名に失敗した")
    check(env.read("out.attest.json") == fx.expected_attest(fx.ci), "--clock-error の署名が一致しない")
    r = env.run(*fx.verify_args(time_args=["--clock-error", "5"]), tag="verify clock")
    check(r.rc == 0, "--clock-error の検証に失敗した: %r %r" % (r.out, r.err))
    rep = r.report()
    lo, hi = rep["verified_at"]["lower"], rep["verified_at"]["upper"]
    check(lo <= hi and lo >= rfc3339(now - 5 - 60) and hi <= rfc3339(int(time.time()) + 5 + 60), "壁時計の区間が違う: %r" % rep["verified_at"])
    # 正規化: 検証時刻は実行ごとに違うので、記録から落として、両方式の比較に使う。
    env.trace[-1]["out"] = "(wall-clock report)"


def s_check_deps(env):
    fx = Fx(env)
    deps = fx.deps

    def dep_flags(ds):
        a = []
        for d in ds:
            a += ["--dep", ",".join([d["name"], d["source"], d["pin"], d["sha256"]])]
        return a

    def cd(extra, ds=None, measured=None, lock="lock.json", allow="allow.json"):
        a = ["check-deps", "--lock", lock, "--allowlist", allow] + (dep_flags(deps if ds is None else ds) if ds != "none" else []) + list(extra)
        for d in (deps if measured is None else measured):
            a += ["--measured", "%s:%s" % (d["name"], d["sha256"])]
        return a

    def cd_report(res, rc, verdict, code, reason, failures=None):
        check(res.rc == rc, "check-deps の終了コードが違う: %d（%r %r）" % (res.rc, res.out, res.err))
        rep = res.report()
        check(rep["command"] == "check-deps" and rep["artifact"] is None and rep["verified_at"] is None and rep["key_id"] == "", "check-deps のレポートの形が違う: %r" % rep)
        check(rep["result"] == {"code": code, "name": verdict} and rep["reason"] == reason, "結果が違う: %r" % rep)
        check(rep["dependency_failures"] == (failures or []), "依存の失敗が違う: %r" % rep["dependency_failures"])
        check(rep["action"] == ("pass" if rc == 0 else "block") and rep["policy_mode"] == "enforce", "動作・モードが違う: %r" % rep)
        check(res.err == "", "標準エラーがある: %r" % res.err)

    cd_report(env.run(*cd([]), tag="--dep ok"), 0, "Verified", 1, 0)
    check(env.run(*fx.sign_args(), tag="sign").rc == 0, "sign が失敗した")
    cd_report(env.run(*cd(["--attest", "out.attest.json"], ds="none"), tag="--attest ok"), 0, "Verified", 1, 0)
    # 許可表にない（code 1）。
    evil = dep("evil", source="evil/org")
    cd_report(env.run(*cd([], ds=deps + [evil], measured=deps + [evil]), tag="not allowed"), 1, "UnverifiedDependency", 3, 51, [{"code": 1, "name": "evil"}])
    # ロック表にない（2）。
    extra = dep("gamma", source="goodnasubi/sigil", pin="v1.2.3")
    env.write("allow2.json", allow_bytes(deps + [extra]))
    cd_report(env.run(*cd([], ds=deps + [extra], measured=deps + [extra], allow="allow2.json"), tag="not in lock"), 1, "UnverifiedDependency", 3, 52, [{"code": 2, "name": "gamma"}])
    # ロック表のハッシュと違う（3）。
    bad = dict(deps[0], sha256=sha(b"other"))
    cd_report(env.run(*cd([], ds=[bad, deps[1]], measured=[bad, deps[1]]), tag="lock mismatch"), 1, "UnverifiedDependency", 3, 53, [{"code": 3, "name": "alpha"}])
    # 実測がない・違う（4）。
    cd_report(env.run(*cd([], measured=[deps[1]]), tag="measured missing"), 1, "UnverifiedDependency", 3, 54, [{"code": 4, "name": "alpha"}])
    cd_report(env.run(*cd([], measured=[dict(deps[0], sha256=sha(b"x")), deps[1]]), tag="measured mismatch"), 1, "UnverifiedDependency", 3, 54, [{"code": 4, "name": "alpha"}])
    # 壊れた表 → PolicyError 15。
    env.write("badallow.json", b"[]")
    cd_report(env.run(*cd([], allow="badallow.json"), tag="bad allowlist"), 1, "PolicyError", 7, 15)
    env.write("badlock.json", canon({"version": "v1", "entries": [{"name": "x"}]}))
    cd_report(env.run(*cd([], lock="badlock.json"), tag="bad lock"), 1, "PolicyError", 7, 15)
    # 引数の誤り。
    expect_error(env.run(*cd(["--attest", "out.attest.json"]), tag="both"), "not both")
    expect_error(env.run(*cd([], ds="none"), tag="neither"), "--attest or at least one --dep")
    expect_error(env.run("check-deps", "--lock", "nolock.json", "--allowlist", "allow.json", "--dep", "a,b,c,d"), "lock file")
    expect_error(env.run(*cd([], measured=[]) + ["--measured", "alpha"]), "name:sha256")
    expect_error(env.run(*cd([]) + ["--measured", "alpha:ABC"]), "name:sha256")
    expect_error(env.run("check-deps", "--lock", "lock.json", "--allowlist", "allow.json", "--dep", "only,three,fields"), "--dep must be")
    expect_error(env.run("check-deps", "--lock", "lock.json", "--allowlist", "allow.json", "--attest", "art.bin"), "valid v1 attestation")
    # --report に同じ内容が書かれる。
    r = env.run(*cd(["--report", "cd.json"]), tag="report")
    check(r.rc == 0 and env.read("cd.json") == r.out.encode(), "check-deps の --report が違う")


def s_args(env):
    fx = Fx(env)
    for a in ([], ["frobnicate"], ["sign", "--nope", "1"], ["sign", "--key"], ["verify", "extra"], ["verify", "--artifact", "a", "--artifact", "b"], ["check-deps", "--lock"], ["sign", "-key", "x"], ["--help"]):
        r = env.run(*a, tag="args " + " ".join(a))
        check(r.rc == 2 and r.out == "" and r.err.startswith("forge-attest: usage:"), "引数の誤りの結果が違う: %r → %d %r %r" % (a, r.rc, r.out, r.err))
    # 必須の旗がない。
    a = fx.sign_args()
    i = a.index("--kind")
    expect_error(env.run(*(a[:i] + a[i + 2:]), tag="no kind"), "--kind")
    # 欄の値が不正（形式）→ 厳格な読み取りで拒否。何も書かない。
    for flag, value in (("--version", "has space"), ("--built-at", "yesterday"), ("--source-commit", "XYZ"), ("--kind", "")):
        a = fx.sign_args(out="bad.json")
        a[a.index(flag) + 1] = value
        r = env.run(*a, tag="bad " + flag)
        expect_error(r)
        check(not env.exists("bad.json"), "不正な欄で出力ができた: " + flag)
    a = fx.sign_args(out="bad.json", deps=[])
    r = env.run(*(a + ["--dep", "x,y"]), tag="bad dep arity")
    expect_error(r, "--dep must be")


def s_secrets(env):
    """鍵の内容が、成功・失敗のどの出力にも（標準出力・標準エラー・レポート・証明・作ったファイル）出ない。"""
    fx = Fx(env)
    outs = []
    r = env.run(*fx.sign_args(out="s.json"), tag="sign")
    outs.append(r.out + r.err)
    r = env.run(*fx.verify_args(attest="s.json"), tag="verify")
    outs.append(r.out + r.err)
    os.chmod(env.path("ci.key"), 0o644)
    r = env.run(*fx.sign_args(out="s2.json"), tag="sign loose")
    outs.append(r.out + r.err)
    check(r.rc == 2, "権限の緩い鍵を拒否しない")
    for s in env.secrets:
        for needle in leak_needles(s):
            for o in outs:
                check(needle not in o.encode("latin-1", "replace"), "秘密が出力に出た")
            check(needle not in env.read("s.json"), "秘密が証明に出た")


SCENARIOS = {
    "sign_verify": s_sign_verify, "tamper": s_tamper, "unsigned_warn": s_unsigned_warn, "perm_cli": s_perm_cli, "symlinks_cli": s_symlinks_cli,
    "key_content": s_key_content, "store_keys": s_store_keys, "store_hash": s_store_hash, "rotation": s_rotation, "time_args": s_time_args,
    "clock_error": s_clock_error, "check_deps": s_check_deps, "args": s_args, "secrets": s_secrets,
}
STORE_FNS = ("key_codes", "hash_codes")


def run_scenario(name, mode, sigil, cli_exe, native_store):
    w = tempfile.mkdtemp(prefix="forge-e2e-%s-%s-" % (name, mode))
    env = Env(mode, sigil, cli_exe, w)
    env.native_store = native_store
    try:
        SCENARIOS[name](env)
        return name, mode, None, env.trace
    except BaseException:
        return name, mode, traceback.format_exc(), env.trace
    finally:
        shutil.rmtree(w, ignore_errors=True)


def main():
    argv = sys.argv[1:]
    if not argv:
        print(__doc__)
        return 2
    sigil = os.path.abspath(argv[0])
    native = "--no-native" not in argv
    only = argv[argv.index("--only") + 1] if "--only" in argv else None
    tmp = tempfile.mkdtemp(prefix="forge-e2e-build-")
    cli_exe, native_store = None, {}
    try:
        if native:
            cli_exe = os.path.join(tmp, "forge_attest")
            r = subprocess.run([sigil, "build", "--root", SIG_ROOT, "--raw-argv", CLI_FILE, "main", "-o", cli_exe], capture_output=True, text=True)
            if r.returncode != 0:
                print("FAIL: CLI のネイティブ出力のビルド\n" + r.stdout + r.stderr)
                return 1
            for fn in STORE_FNS:
                exe = os.path.join(tmp, "store_" + fn)
                r = subprocess.run([sigil, "build", "--root", SIG_ROOT, STORETEST, fn, "-o", exe], capture_output=True, text=True)
                if r.returncode != 0:
                    print("FAIL: %s のネイティブ出力のビルド\n%s%s" % (fn, r.stdout, r.stderr))
                    return 1
                native_store[fn] = exe
        names = [only] if only else list(SCENARIOS)
        modes = ["eval"] + (["native"] if native else [])
        jobs = [(n, m) for n in names for m in modes]
        results = {}
        with cf.ThreadPoolExecutor(max_workers=max(1, min(4, os.cpu_count() or 1))) as ex:
            futs = [ex.submit(run_scenario, n, m, sigil, cli_exe, native_store) for n, m in jobs]
            for f in cf.as_completed(futs):
                n, m, err, trace = f.result()
                results[(n, m)] = (err, trace)
                print(("ok:   " if err is None else "FAIL: ") + "%s（%s）" % (n, "評価器" if m == "eval" else "ネイティブ"), flush=True)
        failed = False
        for (n, m), (err, trace) in sorted(results.items()):
            if err:
                failed = True
                print("---- %s（%s）\n%s" % (n, m, err))
        if not failed and native:
            for n in names:
                a, b = results[(n, "eval")][1], results[(n, "native")][1]
                if a != b:
                    failed = True
                    for i, (x, y) in enumerate(zip(a, b)):
                        if x != y:
                            print("FAIL: %s: 評価器とネイティブの結果が違う（%d 番目）\n  評価器:   %r\n  ネイティブ: %r" % (n, i, x, y))
                            break
                    else:
                        print("FAIL: %s: 評価器とネイティブで、実行の回数が違う（%d と %d）" % (n, len(a), len(b)))
        if failed:
            return 1
        total = sum(len(results[(n, "eval")][1]) for n in names)
        print("ok: 段 2 の実行試験: %d 場面・%d 回の実行を、%s で通し、結果が一致した" % (len(names), total, "評価器とネイティブの両方" if native else "評価器"))
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())

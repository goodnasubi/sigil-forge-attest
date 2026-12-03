#!/usr/bin/env python3
"""段 4 の試験: 時刻の供給（sigil-hourglass-time の誤差区間）・メトリクス・ready・gate・serve。

段 3（tools/ci_stage3_e2e.py）と同じく、評価器とネイティブ出力を別々の作業ディレクトリで実行し、
(1) 期待どおりであること、(2) 両者の結果（終了コード・標準出力・標準エラー・生成ファイル・サービスの応答）が
バイト単位で一致することを確かめる。期待値は Python 側で独立に作る（標準 hashlib と cryptography。決定的署名）。

使い方: tools/stage4_e2e.py <sigil の実行ファイル> [--no-native] [--only 場面名]
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ci_stage3_e2e as S3  # noqa: E402
from ci_stage3_e2e import (  # noqa: E402
    COMMIT, REPO, CLI_FILE, SIG_ROOT, Key, check, sha, bundle_bytes, revs_bytes, op_lock_bytes, allow_bytes,
)

ROOT = S3.ROOT


def now():
    return int(time.time())


def supply(lo_s=None, hi_s=None, bound_ns=None, extra=None, status="available", at=None):
    """供給の記録を作る。区間は現在時刻の前後 100 ms を既定にする。"""
    n = (now() if at is None else at) * 10**9
    lo = n - 10**8 if lo_s is None else lo_s
    hi = n + 10**8 if hi_s is None else hi_s
    rec = {"version": "v1", "status": status, "lower_ns": lo, "upper_ns": hi,
           "bound_ns": (hi - lo + 1) // 2 if bound_ns is None else bound_ns}
    if extra:
        rec.update(extra)
    return json.dumps(rec, sort_keys=True).encode()


def unavailable(reason=1):
    return json.dumps({"version": "v1", "status": "unavailable", "reason": reason}).encode()


class Fixture:
    """鍵・信頼束・失効一覧・ロック表・許可表・成果物・証明の一式。"""

    def __init__(self, env):
        self.env = env
        self.pol = Key("s4-policy", "policy-sign", base=now())
        self.ci = Key("s4-ci", "ci-build", base=now())
        self.rel = Key("s4-release", "release", base=now())
        self.dep = b"dep-content-s4" * 32
        self.art = b"artifact-content-s4" * 64
        self.deps = [{"name": "dep-a", "source": "goodnasubi/sigil", "pin": "v1.0.0", "sha256": sha(self.dep)}]
        allow = [{"name": "dep-a", "source_prefix": "goodnasubi/sigil", "pins": ["v1.0.0"]}]
        env.write("bundle.json", bundle_bytes([self.pol, self.ci, self.rel]))
        env.write("revs.json", revs_bytes([], self.pol))
        env.write("lock.json", op_lock_bytes(self.deps))
        env.write("allow.json", S3.signed_allow_bytes(allow, self.pol))
        env.write("keys/release.key", self.rel.raw(), mode=0o600)
        env.write("bin/a", self.art)
        env.write("bin/b", self.art + b"-b")
        env.write("deps/dep-a.bin", self.dep)
        env.write("supply.json", supply())

    def sign(self, name, out, art=None, supply_file="supply.json"):
        r = self.env.run(
            "sign", "--key", "keys/release.key", "--trust-bundle", "bundle.json", "--revocations", "revs.json",
            "--artifact", art or ("bin/" + name), "--out", out, "--kind", "native-binary", "--version", "1.0.0",
            "--built-at", "2026-05-27T12:00:00Z", "--source-repo", REPO, "--source-commit", COMMIT,
            "--dep", "dep-a,goodnasubi/sigil,v1.0.0," + sha(self.dep),
            "--time-supply", supply_file, tag="sign-" + name, check_files=(out,))
        check(r.rc == 0, "署名に失敗: %r %r" % (r.out, r.err))

    def common(self, supply_file="supply.json"):
        return ["--trust-bundle", "bundle.json", "--revocations", "revs.json", "--lock", "lock.json",
                "--allowlist", "allow.json", "--time-supply", supply_file]

    def measured(self):
        return ["--measured-file", "dep-a", "deps/dep-a.bin"]


def ndjson(raw, n=None):
    lines = raw.splitlines()
    if n is not None:
        check(len(lines) == n, "NDJSON の行数: got=%d want=%d (%r)" % (len(lines), n, raw))
    check(raw == b"" or raw.endswith(b"\n"), "NDJSON は改行で終わる")
    return [json.loads(x) for x in lines]


# ---- 場面 1: 時刻の供給（誤差区間）と fail-closed ----

def s_time_supply(env):
    fx = Fixture(env)
    fx.sign("a", "a.attest.json")
    base = ["verify", "--artifact", "bin/a", "--attest", "a.attest.json"]

    def verify(tag, supply_file="supply.json", extra=()):
        return env.run(*base, "--trust-bundle", "bundle.json", "--revocations", "revs.json", "--lock", "lock.json",
                       "--allowlist", "allow.json", *fx.measured(), "--time-supply", supply_file, *extra, tag=tag)

    r = verify("ok")
    check(r.rc == 0, "正常: %r %r" % (r.out, r.err))
    rep = json.loads(r.out)
    check(rep["result"]["name"] == "Verified", "Verified のはず: %r" % rep)
    # 区間の外向き丸め: lower は切り捨て、upper は切り上げ（ADR 0074 決定 5）。
    n = now() * 10**9
    env.write("s_round.json", supply(n + 1_500_000_000 - 10**8, n + 1_500_000_000 + 10**8 - 1, 10**8))
    r = verify("round", "s_round.json", ["--report", "round.report.json"])
    check(r.rc == 0, "丸め: %r %r" % (r.out, r.err))
    rep = json.loads(env.read("round.report.json"))
    lo_s = (n + 1_500_000_000 - 10**8) // 10**9
    hi_s = (n + 1_500_000_000 + 10**8 - 1 + 999_999_999) // 10**9
    got = rep["verified_at"]
    check(got["lower"] == S3.time.strftime("%Y-%m-%dT%H:%M:%SZ", S3.time.gmtime(lo_s)), "lower は切り捨て: %r" % got)
    check(got["upper"] == S3.time.strftime("%Y-%m-%dT%H:%M:%SZ", S3.time.gmtime(hi_s)), "upper は切り上げ: %r" % got)

    # fail-closed: 時刻が使えない／疑わしいものはすべて終了コード 2（検証を行わない）。
    bad = {
        "unsynchronized": unavailable(1),
        "bound>500ms": supply(n - 6 * 10**8, n + 6 * 10**8 + 1),
        "bound_mismatch": supply(n - 10**8, n + 10**8, bound_ns=5),
        "quality_unknown": supply(extra={"status": "unknown"}),
        "stale": supply(n - 3600 * 10**9 - 10**8, n - 3600 * 10**9 + 10**8),
        "future": supply(n + 3600 * 10**9 - 10**8, n + 3600 * 10**9 + 10**8),
        "out_of_range": supply(5 * 10**18 - 10**8, 5 * 10**18 + 10**8),
        "lower>upper": supply(n + 10**8, n - 10**8),
        "extra_key": supply(extra={"zzz": 1}),
        "garbage": b"not json",
        "empty": b"",
        "huge": b" " * 5000,
    }
    for name, data in bad.items():
        env.write("bad.json", data)
        r = verify("bad-" + name, "bad.json")
        check(r.rc == 2 and r.out == "" and r.err.startswith("forge-attest: "), "%s は fail-closed のはず: rc=%d %r %r" % (name, r.rc, r.out, r.err))
    r = verify("missing-file", "nonexistent.json")
    check(r.rc == 2, "供給ファイルなしは 2")
    # 時刻の供給は他の時刻の旗と併用できない。
    r = verify("exclusive", extra=["--time-lower", str(now()), "--time-upper", str(now() + 5)])
    check(r.rc == 2 and "only one time source" in r.err, "併用は拒否: %r" % r.err)
    # sign も同じ（署名が行われないこと）。
    env.write("bad.json", unavailable(1))
    r = env.run("sign", "--key", "keys/release.key", "--trust-bundle", "bundle.json", "--revocations", "revs.json",
                "--artifact", "bin/a", "--out", "x.attest.json", "--kind", "native-binary", "--version", "1.0.0",
                "--built-at", "2026-05-27T12:00:00Z", "--source-repo", REPO, "--source-commit", COMMIT,
                "--time-supply", "bad.json", tag="sign-unavail", check_files=("x.attest.json",))
    check(r.rc == 2 and not env.exists("x.attest.json"), "時刻なしでは署名しない")


# ---- 場面 2: メトリクス・観測ログの形と正規化・秘密の不在 ----

def s_metrics(env):
    fx = Fixture(env)
    fx.sign("a", "a.attest.json")
    cmd = ["verify", "--artifact", "bin/a", "--attest", "a.attest.json", *fx.common(), *fx.measured(),
           "--repo", REPO, "--observe-log", "o.ndjson", "--metrics-log", "m.ndjson", "--report", "rep.json"]
    r = env.run(*cmd, tag="metrics", check_files=("o.ndjson", "m.ndjson", "rep.json"))
    check(r.rc == 0, "verify: %r %r" % (r.out, r.err))
    ms = ndjson(env.read("m.ndjson"), 1)
    m = ms[0]
    check(set(m) == {"component", "labels", "name", "ts", "type", "value"}, "メトリクスのキー: %r" % m)
    check(m["component"] == "sigil-forge-attest" and m["type"] == "counter" and m["value"] == 1, "メトリクス: %r" % m)
    check(m["name"] == "forge_attest_verifications_total", "名前: %r" % m)
    check(set(m["labels"]) == {"artifact_kind", "component", "policy_mode", "result"}, "ラベル: %r" % m)
    check(m["labels"] == {"artifact_kind": "native-binary", "component": "sigil-forge-attest", "policy_mode": "enforce", "result": "Verified"}, "ラベル値: %r" % m)
    # 排他的作成: 既存ファイルには書かない。
    r = env.run(*cmd, tag="metrics-exists")
    check(r.rc == 2, "既存の --metrics-log は上書きしない")
    # 鍵素材・パス・生の値がログ・メトリクスに出ない。
    for label, data in (("o", env.read("o.ndjson")), ("m", env.read("m.ndjson")), ("rep", env.read("rep.json"))):
        S3.check_no_secret([(label, data)], fx.rel)
        check(b"bin/a" not in data or label == "rep", "成果物のパスが %s に出ている" % label)
    # 未知の種別は other に潰す（カーディナリティの上限）。
    env.write("k.json", fx.pol.raw())  # 使わない
    for kind, want in (("native-binary", "native-binary"), ("weird-kind-12345", "other")):
        out = "k-%s.attest.json" % kind
        r = env.run("sign", "--key", "keys/release.key", "--trust-bundle", "bundle.json", "--revocations", "revs.json",
                    "--artifact", "bin/a", "--out", out, "--kind", kind, "--version", "1.0.0",
                    "--built-at", "2026-05-27T12:00:00Z", "--source-repo", REPO, "--source-commit", COMMIT,
                    "--dep", "dep-a,goodnasubi/sigil,v1.0.0," + sha(fx.dep), "--time-supply", "supply.json",
                    tag="kind-sign-" + kind, check_files=(out,))
        check(r.rc == 0, "sign: %r" % r.err)
        mf = "mk-%s.ndjson" % kind
        r = env.run("verify", "--artifact", "bin/a", "--attest", out, *fx.common(), *fx.measured(),
                    "--metrics-log", mf, tag="kind-" + kind, check_files=(mf,))
        got = ndjson(env.read(mf), 1)[0]["labels"]["artifact_kind"]
        check(got == want, "kind 正規化: %s → %s (want %s)" % (kind, got, want))
    # 遮断: 改ざんで result ラベルが変わり、他は変わらない。
    env.write("bin/tampered", fx.art + b"x")
    r = env.run("verify", "--artifact", "bin/tampered", "--attest", "a.attest.json", *fx.common(), *fx.measured(),
                "--metrics-log", "mt.ndjson", "--observe-log", "ot.ndjson", tag="tampered", check_files=("mt.ndjson", "ot.ndjson"))
    check(r.rc == 1, "改ざんは遮断: %d" % r.rc)
    mt = ndjson(env.read("mt.ndjson"))
    check(any(x["labels"].get("result") not in (None, "Verified") for x in mt), "遮断が result に出る: %r" % mt)
    ot = ndjson(env.read("ot.ndjson"), 1)
    check(ot[0]["level"] == "ERROR", "遮断のログは ERROR: %r" % ot)


# ---- 場面 3: ready（起動と準備完了の分離） ----

def s_ready(env):
    fx = Fixture(env)
    args = ["ready", "--trust-bundle", "bundle.json", "--revocations", "revs.json", "--time-supply", "supply.json"]
    r = env.run(*args, "--metrics-log", "gauge.ndjson", tag="ready", check_files=("gauge.ndjson",))
    check(r.rc == 0, "ready: %r %r" % (r.out, r.err))
    st = json.loads(r.out)
    check(st["ready"] is True and st["state"] == "ready" and st["command"] == "ready", "ready の JSON: %r" % st)
    check(st["trusted_keys_active"] == {"ci-build": 1, "policy-sign": 1, "release": 1}, "有効鍵の数: %r" % st)
    gs = ndjson(env.read("gauge.ndjson"), 3)
    check(all(g["type"] == "gauge" for g in gs), "gauge: %r" % gs)
    S3.check_no_secret([("ready", r.out.encode()), ("gauge", env.read("gauge.ndjson"))], fx.rel)

    def not_ready(tag, why, extra_args=None, expect_time=None):
        r = env.run(*(extra_args or args), tag=tag)
        check(r.rc == 1, "%s: 準備未完了は 1: rc=%d %r %r" % (tag, r.rc, r.out, r.err))
        st = json.loads(r.out)
        check(st["ready"] is False and st["state"] == "started" and st["reason"] == why, "%s: %r" % (tag, st))
        return st

    env.write("supply.json", unavailable(1))
    st = not_ready("unsync", "time")
    check(st["checks"]["time"] == "unsynchronized", "time の理由: %r" % st)
    env.write("supply.json", supply())
    env.write("revs.json", b"{broken")
    not_ready("bad-revs", "revocations")
    env.write("revs.json", revs_bytes([], fx.pol))
    env.write("bundle.json", bundle_bytes([fx.pol, fx.ci]))  # release 鍵なし: 準備は完了だが、有効鍵 0 が gauge に出る
    r = env.run(*args, "--metrics-log", "g0.ndjson", tag="no-release", check_files=("g0.ndjson",))
    check(r.rc == 0 and json.loads(r.out)["trusted_keys_active"]["release"] == 0, "release 鍵 0: %r" % r.out)
    check(any(g["labels"].get("scope") == "release" and g["value"] == 0 for g in ndjson(env.read("g0.ndjson"))), "gauge の 0")
    env.write("bundle.json", b'{"version":"v1","keys":"x"}')
    not_ready("bad-bundle", "trust_bundle")
    os.remove(env.path("bundle.json", 0))
    if len(env.dirs) > 1:
        os.remove(env.path("bundle.json", 1))
    not_ready("no-bundle", "trust_bundle")


# ---- 場面 4: gate（配備前ゲート） ----

def s_gate(env):
    fx = Fixture(env)
    fx.sign("a", "a.attest.json")
    fx.sign("b", "b.attest.json")
    mani = {"version": "v1", "components": [
        {"name": "svc-a", "artifact": "bin/a", "attest": "a.attest.json", "kind": "native-binary"},
        {"name": "svc-b", "artifact": "bin/b", "attest": "b.attest.json"},
    ]}

    def gate(tag, manifest, *extra, files=()):
        env.write("manifest.json", manifest if isinstance(manifest, bytes) else json.dumps(manifest).encode())
        return env.run("gate", "--manifest", "manifest.json", "--root", ".", *fx.common(), *extra,
                       tag=tag, check_files=files)

    # gate は部品ごとの --measured-file を持たないため、依存の実測は検査対象外（署名済み依存の宣言のみ）。
    r = gate("allow", mani, "--report", "dec.json", "--observe-log", "o.ndjson", "--metrics-log", "m.ndjson",
             files=("dec.json", "o.ndjson", "m.ndjson"))
    check(r.rc in (0, 1), "gate: %r %r" % (r.out, r.err))
    d = json.loads(r.out)
    check(d["command"] == "gate" and len(d["components"]) == 2, "部品: %r" % d)
    if r.rc == 0:
        check(d["decision"] == "allow" and d["denied"] == 0, "allow: %r" % d)
    else:
        check(d["decision"] == "deny", "deny: %r" % d)
    n_obs = len(ndjson(env.read("o.ndjson")))
    check(n_obs == 2, "観測ログは部品ごと 1 行: %d" % n_obs)

    # 1 部品を改ざん → 全体 deny（終了コード 1）。もう 1 部品は個別に allow。
    env.write("bin/b", fx.art + b"-tampered")
    r = gate("deny", mani)
    d = json.loads(r.out)
    check(r.rc == 1 and d["decision"] == "deny" and d["denied"] >= 1, "改ざんで deny: %r" % d)
    byname = {c["name"]: c for c in d["components"]}
    check(byname["svc-b"]["action"] == "block" and byname["svc-b"]["result"]["name"] != "Verified", "svc-b: %r" % byname)
    env.write("bin/b", fx.art + b"-b")

    # マニフェストの不備・危険なパスは検証前に拒否（終了コード 2）。
    bads = {
        "empty_list": {"version": "v1", "components": []},
        "no_version": {"components": [mani["components"][0]]},
        "no_components": {},
        "dup": {"version": "v1", "components": [mani["components"][0], mani["components"][0]]},
        "abs_path": {"version": "v1", "components": [{"name": "x", "artifact": "/etc/passwd", "attest": "a.attest.json"}]},
        "dotdot": {"version": "v1", "components": [{"name": "x", "artifact": "../a", "attest": "a.attest.json"}]},
        "mid_dotdot": {"version": "v1", "components": [{"name": "x", "artifact": "bin/../bin/a", "attest": "a.attest.json"}]},
        "backslash": {"version": "v1", "components": [{"name": "x", "artifact": "bin\\a", "attest": "a.attest.json"}]},
        "extra_key": {"version": "v1", "components": [{"name": "x", "artifact": "bin/a", "attest": "a.attest.json", "zzz": 1}]},
        "bad_name": {"version": "v1", "components": [{"name": "x y", "artifact": "bin/a", "attest": "a.attest.json"}]},
    }
    for name, m in bads.items():
        r = gate("bad-" + name, m)
        check(r.rc == 2 and r.out == "" and r.err.startswith("forge-attest: "), "%s は拒否: rc=%d %r %r" % (name, r.rc, r.out, r.err))
        if name in ("abs_path", "dotdot", "mid_dotdot", "backslash"):
            check("unsafe artifact or attest path" in r.err, "%s は検証前に、パスの不備として拒否する: %r" % (name, r.err))
    r = gate("bad-json", b"{not json")
    check(r.rc == 2, "壊れた JSON は 2")
    r = gate("huge", b" " * (262144 + 1))
    check(r.rc == 2, "上限超過は 2")
    # シンボリックリンク経由の成果物は読まない。
    env.symlink("bin/link", "a")
    r = gate("symlink", {"version": "v1", "components": [{"name": "x", "artifact": "bin/link", "attest": "a.attest.json"}]})
    check(r.rc in (1, 2) and r.rc != 0, "シンボリックリンクは通さない: rc=%d %r" % (r.rc, r.out))
    # 時刻が使えないときはゲートも通さない。
    env.write("supply.json", unavailable(1))
    r = gate("gate-unsync", mani)
    check(r.rc == 2 and r.out == "", "時刻なしでは判定しない: %r" % r.out)


# ---- 場面 5: serve（ループバック限定の検証照会サービス） ----

def http(port, method, path, body=None, host=None, raw=None, timeout=30):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    try:
        if raw is None:
            b = body if body is not None else b""
            if isinstance(b, str):
                b = b.encode()
            raw = ("%s %s HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n" % (
                method, path, host or "127.0.0.1:%d" % port, len(b))).encode() + b
        s.sendall(raw)
        data = b""
        while True:
            d = s.recv(65536)
            if not d:
                break
            data += d
    finally:
        s.close()
    head, _, rest = data.partition(b"\r\n\r\n")
    status = int(head.split(b" ", 2)[1]) if head else 0
    return status, head.decode("latin-1"), rest


class Svc:
    def __init__(self, env, idx, fx, max_requests, extra=()):
        self.env, self.idx = env, idx
        d = env.dirs[idx]
        pf = os.path.join(d, "port.txt")
        if os.path.exists(pf):
            os.remove(pf)
        args = ["serve", "--root", ".", "--trust-bundle", "bundle.json", "--revocations", "revs.json", "--lock", "lock.json",
                "--allowlist", "allow.json", "--time-supply", "supply.json", "--port-file", "port.txt",
                "--max-requests", str(max_requests), *extra]
        if idx == 0:
            cmd = [env.sigil, "run", "--root", SIG_ROOT, "--raw-argv", CLI_FILE, "main"] + args
        else:
            cmd = [env.native] + args
        self.p = subprocess.Popen(cmd, cwd=d, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        for _ in range(900):
            if os.path.exists(pf) and os.path.getsize(pf) > 0:
                break
            if self.p.poll() is not None:
                raise S3.Fail("serve が起動に失敗: %r %r" % (self.p.stdout.read(), self.p.stderr.read()))
            time.sleep(0.1)
        txt = open(pf).read().strip()
        self.port = int(txt)

    def finish(self):
        out, err = self.p.communicate(timeout=120)
        return self.p.returncode, out, err


def s_serve(env):
    fx = Fixture(env)
    fx.sign("a", "a.attest.json")
    for d in env.dirs:
        pass
    t_fixed = now()  # 両方の実行で同じ供給の記録を使う（応答のバイト一致を取るため）
    vbody = json.dumps({"name": "a", "artifact": "bin/a", "attest": "a.attest.json",
                        "measured": [{"name": x["name"], "sha256": x["sha256"]} for x in fx.deps]})
    transcripts = []
    for idx in range(len(env.dirs)):
        env.write if False else None
        d = env.dirs[idx]
        open(os.path.join(d, "supply.json"), "wb").write(supply(at=t_fixed))
        svc = Svc(env, idx, fx, 16)
        t = []

        def rq(*a, **k):
            st, head, body = http(svc.port, *a, **k)
            t.append((st, body))
            return st, head, body

        st, head, body = rq("GET", "/livez")
        check(st == 200, "livez")
        check("Cache-Control: no-store" in head and "nosniff" in head.lower(), "安全なヘッダ: %r" % head)
        st, _, body = rq("GET", "/readyz")
        check(st == 200 and json.loads(body)["ready"] is True, "readyz: %r" % body)
        st, _, body = rq("POST", "/v1/verify", vbody)
        rep = json.loads(body)
        check(st == 200 and rep["result"]["name"] == "Verified", "verify: %r" % body)
        st, _, body = rq("POST", "/v1/verify", json.dumps({"name": "a", "artifact": "../etc/passwd", "attest": "a.attest.json"}))
        check(st == 400, "危険なパスは 400: %d %r" % (st, body))
        st, _, body = rq("POST", "/v1/verify", "{bad")
        check(st == 400, "壊れた本文は 400")
        st, _, body = rq("GET", "/v1/metrics")
        lines = [json.loads(x) for x in body.splitlines()]
        check(st == 200 and any(x["name"] == "forge_attest_verifications_total" and x["value"] >= 1 for x in lines), "metrics: %r" % body)
        S3.check_no_secret([("metrics", body), ("verify", vbody.encode())], fx.rel)
        # ループバック限定の Host 検査（DNS リバインディング対策）。
        st, _, body = rq("GET", "/livez", host="evil.example:80")
        check(st == 403, "Host 不一致は 403: %d" % st)
        st, _, body = rq("GET", "/nope")
        check(st == 404, "404")
        st, _, body = rq("DELETE", "/livez")
        check(st in (404, 405), "許可しない動詞: %d" % st)
        st, _, body = rq("POST", "/v1/verify", raw=("POST /v1/verify HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nContent-Length: 999999\r\n\r\n" % svc.port).encode())
        check(st == 413, "大きい本文は 413: %d" % st)
        st, _, body = rq("POST", "/v1/verify", raw=("POST /v1/verify HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n" % svc.port).encode())
        check(st == 501, "chunked は 501: %d" % st)
        st, _, body = rq("GET", "/livez", raw=b"GET /livez HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nX-Pad: " % svc.port + b"a" * 9000 + b"\r\n\r\n")
        check(st in (400, 431), "大きいヘッダは拒否: %d" % st)
        # 時刻が使えなくなる → 起動はしているが準備未完了（503）。照会も通らない。
        open(os.path.join(d, "supply.json"), "wb").write(unavailable(1))
        st, _, body = rq("GET", "/readyz")
        check(st == 503 and json.loads(body)["state"] == "started", "準備未完了 503: %d %r" % (st, body))
        check(rq("GET", "/livez")[0] == 200, "livez は準備と無関係に 200")
        st, _, body = rq("POST", "/v1/verify", vbody)
        check(st == 503, "時刻なしの検証は 503: %d %r" % (st, body))
        # 時刻が戻れば再び準備完了（再起動不要）。
        open(os.path.join(d, "supply.json"), "wb").write(supply(at=t_fixed))
        st, _, body = rq("GET", "/readyz")
        check(st == 200, "復帰: %d" % st)
        rc, out, err = svc.finish()
        check(rc == 0, "serve の終了コード: %d %r" % (rc, err))
        logs = [json.loads(x) for x in out.splitlines()]
        check(all(set(x) == {"component", "fields", "level", "msg", "ts"} for x in logs), "標準出力は観測 NDJSON: %r" % out)
        S3.check_no_secret([("serve stdout", out), ("serve stderr", err)], fx.rel)
        transcripts.append(t)
    if len(transcripts) == 2:
        for a, b in zip(*transcripts):
            check(a == b, "評価器とネイティブの応答が違う:\n  eval=%r\n  nat =%r" % (a, b))


# ---- 場面 6: serve の起動条件（拒否すべき構成） ----

def s_serve_refuse(env):
    fx = Fixture(env)
    base = ["serve", "--root", ".", "--trust-bundle", "bundle.json", "--revocations", "revs.json", "--lock", "lock.json",
            "--allowlist", "allow.json"]
    r = env.run(*base, "--max-requests", "1", tag="no-supply")
    check(r.rc == 2 and "time-supply" in r.err, "--time-supply は必須: %r" % r.err)
    r = env.run(*base, "--time-supply", "supply.json", "--time-lower", "1", "--time-upper", "2", "--max-requests", "1", tag="mixed")
    check(r.rc == 2, "旗の併用は拒否")
    r = env.run(*base, "--time-supply", "supply.json", "--port", "abc", "--max-requests", "1", tag="bad-port")
    check(r.rc == 2, "不正なポート")
    r = env.run(*base, "--time-supply", "supply.json", "--port", "70000", "--max-requests", "1", tag="big-port")
    check(r.rc == 2, "範囲外のポート")
    r = env.run(*base, "--time-supply", "supply.json", "--bind", "0.0.0.0", "--max-requests", "1", tag="bind")
    check(r.rc == 2, "ループバック以外へ待ち受ける旗はない")
    env.write("port.txt", b"x")
    r = env.run(*base, "--time-supply", "supply.json", "--port-file", "port.txt", "--max-requests", "1", tag="portfile-exists")
    check(r.rc == 2, "既存の --port-file は上書きしない")


# ---- 場面 6: 表（ロック表・許可表・ポリシー）が読めないとき、準備の状態の本体と HTTP ステータスが一致する ----

def s_serve_tables(env):
    fx = Fixture(env)
    fx.sign("a", "a.attest.json")
    t_fixed = now()
    vbody = json.dumps({"name": "a", "artifact": "bin/a", "attest": "a.attest.json"})
    transcripts = []
    for victim, extra in (("lock.json", ()), ("allow.json", ()), ("policy.json", ("--policy", "policy.json"))):
        for idx in range(len(env.dirs)):
            d = env.dirs[idx]
            open(os.path.join(d, "supply.json"), "wb").write(supply(at=t_fixed))
            for f in ("lock.json", "allow.json"):
                if not os.path.exists(os.path.join(d, f)):
                    shutil.copyfile(os.path.join(d, "bundle.json"), os.path.join(d, f))  # 後で作り直す
            # 入力を作り直す: 欠けさせるもの以外は正しい内容にする
            open(os.path.join(d, "lock.json"), "wb").write(op_lock_bytes(fx.deps))
            open(os.path.join(d, "allow.json"), "wb").write(S3.signed_allow_bytes(
                [{"name": "dep-a", "source_prefix": "goodnasubi/sigil", "pins": ["v1.0.0"]}], fx.pol))
            if os.path.exists(os.path.join(d, victim)):
                os.remove(os.path.join(d, victim))
            svc = Svc(env, idx, fx, 5, extra)
            t = []
            for m, path, body in (("GET", "/readyz", None), ("GET", "/v1/status", None), ("POST", "/v1/reload", None),
                                  ("POST", "/v1/verify", vbody), ("GET", "/livez", None)):
                st, _, resp = http(svc.port, m, path, body)
                t.append((st, resp))
                if path == "/livez":
                    check(st == 200, "livez は常に 200")
                    continue
                # /v1/status は診断用で常に 200（本体で状態を示す）。それ以外は 503。
                want = 200 if path == "/v1/status" else 503
                check(st == want, "%s %s: 表が読めないとき %d のはず: %d %r" % (m, path, want, st, resp))
                if path != "/v1/verify":
                    j = json.loads(resp)
                    check(j["ready"] is False and j["state"] == "started" and j["reason"] == "tables"
                          and j["checks"]["tables"] == "unreadable", "%s %s: 本体が 503 と食い違う: %r" % (m, path, j))
            rc, out, err = svc.finish()
            check(rc == 0, "serve の終了コード: %d %r" % (rc, err))
            transcripts.append((victim, idx, t))
    by = {}
    for victim, idx, t in transcripts:
        by.setdefault(victim, []).append(t)
    for victim, ts in by.items():
        if len(ts) == 2:
            check(ts[0] == ts[1], "%s: 評価器とネイティブの応答が違う" % victim)
    # 表が読めるときは、同じ本体で ready になる（tables ok）。
    for idx in range(len(env.dirs)):
        d = env.dirs[idx]
        open(os.path.join(d, "lock.json"), "wb").write(op_lock_bytes(fx.deps))
        open(os.path.join(d, "allow.json"), "wb").write(S3.signed_allow_bytes(
            [{"name": "dep-a", "source_prefix": "goodnasubi/sigil", "pins": ["v1.0.0"]}], fx.pol))
        svc = Svc(env, idx, fx, 1)
        st, _, resp = http(svc.port, "GET", "/readyz")
        j = json.loads(resp)
        check(st == 200 and j["ready"] is True and j["checks"]["tables"] == "ok", "表が読めれば ready: %d %r" % (st, resp))
        svc.finish()


SCENARIOS = [
    ("time_supply", s_time_supply),
    ("metrics", s_metrics),
    ("ready", s_ready),
    ("gate", s_gate),
    ("serve", s_serve),
    ("serve_refuse", s_serve_refuse),
    ("serve_tables", s_serve_tables),
]


def main():
    if len(sys.argv) < 2:
        print("usage: stage4_e2e.py <sigil> [--no-native] [--only NAME]", file=sys.stderr)
        sys.exit(2)
    sigil = os.path.abspath(sys.argv[1])
    no_native = "--no-native" in sys.argv[2:]
    only = sys.argv[sys.argv.index("--only") + 1] if "--only" in sys.argv[2:] else None
    tmp_bin = tempfile.mkdtemp(prefix="fa4-bin-")
    native_cli = None
    try:
        if not no_native:
            native_cli = os.path.join(tmp_bin, "forge_attest_cli")
            r = subprocess.run([sigil, "build", "--root", SIG_ROOT, "--raw-argv", CLI_FILE, "main", "-o", native_cli],
                               cwd=SIG_ROOT, capture_output=True, text=True, timeout=600)
            if r.returncode != 0:
                print("ネイティブ CLI のビルド失敗:\n" + r.stdout + r.stderr, file=sys.stderr)
                sys.exit(1)
        total = ran = 0
        for name, fn in SCENARIOS:
            if only is not None and name != only:
                continue
            env = S3.DualEnv(sigil, native_cli)
            try:
                fn(env)
                total += env.calls
                ran += 1
                print("ok: %s (%d calls)" % (name, env.calls))
            except Exception as e:
                print("FAIL in %s: %s" % (name, e), file=sys.stderr)
                traceback.print_exc()
                sys.exit(1)
            finally:
                env.cleanup()
        mode = "評価器とネイティブの両方で一致" if native_cli else "評価器のみ"
        print("段 4 の試験（時刻・メトリクス・ready・gate・serve）: %d 場面・計 %d 回の実行が%s" % (ran, total, mode))
    finally:
        shutil.rmtree(tmp_bin, ignore_errors=True)


if __name__ == "__main__":
    main()

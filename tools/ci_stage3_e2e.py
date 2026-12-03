#!/usr/bin/env python3
"""段 3 の試験: 依存ロック表・許可表の実運用形式、CI 3 段階（依存チェック→隔離署名→検証ゲート）と隔離構成、
warn → enforce 段階移行（期限切れ自動 enforce 化含む）、および sigil-argus-observe 契約（決定 4.2）の観測出力試験。

段 2（tools/cli_e2e.py）と同じく、評価器（sigil run --raw-argv）とネイティブ出力（sigil build --raw-argv）の
両方で別々の作業ディレクトリで実行し、(1) 期待どおりであること、(2) 両者の結果（終了コード・標準出力・標準エラー・
生成ファイル）がバイト単位で完全に一致することを確かめる。

使い方: tools/ci_stage3_e2e.py <sigil の実行ファイル> [--no-native] [--only 場面名]
"""
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import traceback

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SIG_ROOT = os.environ.get("FORGE_SIG_ROOT") or os.path.join(ROOT, "sigil")  # 変異試験は壊した複製を指す
CLI_FILE = os.path.join(SIG_ROOT, "forge", "cli.sigil")
PIPELINE_TEMPLATE = os.path.join(ROOT, "templates", "ci", "forge-attest-pipeline.yml")
CONFIG_TEMPLATE_DIR = os.path.join(ROOT, "templates", "config")

N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
PREFIX = b"sigil-forge-attest-v1\n"
T0 = 1780000000
DAY = 86400
YEAR = 365 * DAY
COMMIT = "a" * 40
REPO = "goodnasubi/sigil-forge-attest"
RFC3339_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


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
    def __init__(self, label, scope, status="active", nb=None, na=None, base=T0):
        self.d = int.from_bytes(hashlib.sha256(("forge-attest-stage3-key:" + label).encode()).digest(), "big") % (N - 1) + 1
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
        return {
            "key_id": self.kid,
            "public_key": self.pub.hex(),
            "scope": self.scope,
            "not_before": self.nb,
            "not_after": self.na,
            "status": self.status,
        }


def bundle_bytes(keys):
    return canon({"version": "v1", "keys": [k.entry() for k in keys]})


def revs_bytes(revs, signer):
    p = {"revocations": revs}
    return canon({
        "version": "v1",
        "alg": "ecdsa-p256-sha256",
        "key_id": signer.kid,
        "payload": p,
        "signature": signer.sign(PREFIX + canon(p)),
    })


def op_lock_bytes(deps):
    return canon({
        "version": "v1",
        "entries": [
            {"name": d["name"], "source": d["source"], "pin": d["pin"], "sha256": d["sha256"]}
            for d in deps
        ],
    })


def allow_bytes(entries):
    return canon({"version": "v1", "entries": entries})


def signed_allow_bytes(entries, signer, tamper=False):
    p = {"entries": entries}
    sig = signer.sign(PREFIX + canon(p))
    if tamper:
        p = {"entries": entries + [{"name": "tampered", "source_prefix": "evil/repo", "pins": ["v0.0.1"]}]}
    return canon({
        "version": "v1",
        "alg": "ecdsa-p256-sha256",
        "key_id": signer.kid,
        "payload": p,
        "signature": sig,
    })


def policy_enforce():
    return canon({"version": "v1", "mode": "enforce"})


def policy_warn(declared_at, expires_at, reason="stage3-migration"):
    return canon({
        "version": "v1",
        "mode": "warn",
        "declared_at": declared_at,
        "expires_at": expires_at,
        "reason": reason,
    })


class Result:
    def __init__(self, rc, out, err):
        self.rc, self.out, self.err = rc, out, err


class DualEnv:
    """評価器とネイティブ出力を別々の作業ディレクトリで実行し、全結果の完全一致を確かめる。"""

    def __init__(self, sigil, native_cli):
        self.sigil = sigil
        self.native = native_cli
        self.dirs = [tempfile.mkdtemp(prefix="fa3-eval-")]
        if native_cli is not None:
            self.dirs.append(tempfile.mkdtemp(prefix="fa3-nat-"))
        self.calls = 0

    def cleanup(self):
        for d in self.dirs:
            shutil.rmtree(d, ignore_errors=True)

    def path(self, rel, idx=0):
        return os.path.join(self.dirs[idx], rel)

    def write(self, rel, data, mode=None):
        for d in self.dirs:
            p = os.path.join(d, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(data)
            if mode is not None:
                os.chmod(p, mode)

    def copy_between(self, src_rel, dst_rel):
        for d in self.dirs:
            sp = os.path.join(d, src_rel)
            dp = os.path.join(d, dst_rel)
            os.makedirs(os.path.dirname(dp), exist_ok=True)
            shutil.copyfile(sp, dp)

    def symlink(self, rel, target):
        for d in self.dirs:
            p = os.path.join(d, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            os.symlink(target, p)

    def read(self, rel, idx=0):
        with open(os.path.join(self.dirs[idx], rel), "rb") as f:
            return f.read()

    def exists(self, rel, idx=0):
        return os.path.exists(os.path.join(self.dirs[idx], rel))

    def _exec(self, idx, args, cwd_sub=None):
        cwd = self.dirs[idx] if cwd_sub is None else os.path.join(self.dirs[idx], cwd_sub)
        if idx == 0:
            cmd = [self.sigil, "run", "--root", SIG_ROOT, "--raw-argv", CLI_FILE, "main"] + list(args)
        else:
            cmd = [self.native] + list(args)
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=600)
        return Result(p.returncode, p.stdout, p.stderr)

    def run(self, *args, cwd_sub=None, tag="", check_files=()):
        self.calls += 1
        r0 = self._exec(0, args, cwd_sub=cwd_sub)
        if len(self.dirs) > 1:
            r1 = self._exec(1, args, cwd_sub=cwd_sub)
            check(r0.rc == r1.rc, "[%s] 評価器とネイティブの終了コードが違う: %d vs %d (%r vs %r)" % (tag, r0.rc, r1.rc, r0.err, r1.err))
            check(r0.out == r1.out, "[%s] 評価器とネイティブの標準出力が違う:\n  eval=%r\n  nat =%r" % (tag, r0.out, r1.out))
            check(r0.err == r1.err, "[%s] 評価器とネイティブの標準エラーが違う:\n  eval=%r\n  nat =%r" % (tag, r0.err, r1.err))
            for rel in check_files:
                e0, e1 = self.exists(rel, 0), self.exists(rel, 1)
                check(e0 == e1, "[%s] ファイル %s の有無が違う: %s vs %s" % (tag, rel, e0, e1))
                if e0:
                    check(self.read(rel, 0) == self.read(rel, 1), "[%s] ファイル %s の内容が違う" % (tag, rel))
        return r0


def parse_report(res, expected_rc, expected_cmd, expected_result, expected_action, expected_mode="enforce", expected_warn_expired=False):
    check(res.rc == expected_rc, "終了コードが違う: got=%d want=%d out=%r err=%r" % (res.rc, expected_rc, res.out, res.err))
    check(res.err == "", "正常・遮断で標準エラーが出た: %r" % res.err)
    lines = res.out.splitlines()
    check(len(lines) == 1, "レポートは 1 行 JSON のはず: %r" % res.out)
    rep = json.loads(lines[0])
    check(rep["schema_version"] == "1", "schema_version 不正: %r" % rep)
    check(rep["command"] == expected_cmd, "command 不正: %r" % rep)
    check(rep["result"]["name"] == expected_result, "result 不正: got=%r want=%r" % (rep["result"], expected_result))
    check(rep["action"] == expected_action, "action 不正: got=%r want=%r" % (rep["action"], expected_action))
    check(rep["policy_mode"] == expected_mode, "policy_mode 不正: got=%r want=%r" % (rep["policy_mode"], expected_mode))
    check(rep["warn_expired"] is expected_warn_expired, "warn_expired 不正: %r" % rep)
    return rep


def parse_observe_ndjson(raw_bytes, expected_lines=1):
    check(raw_bytes.endswith(b"\n"), "NDJSON は改行で終わる必要がある")
    raw_lines = raw_bytes.splitlines()
    check(len(raw_lines) == expected_lines, "NDJSON 行数が違う: got=%d want=%d (%r)" % (len(raw_lines), expected_lines, raw_bytes))
    objs = []
    req_fields = {"artifact_kind", "artifact_name", "artifact_sha256", "dep_name", "event", "key_id", "policy_mode", "repo", "result"}
    for line in raw_lines:
        check(len(line) + 1 <= 65536, "NDJSON 1 行が 64 KiB を超えている")
        obj = json.loads(line.decode("utf-8"))
        check(set(obj.keys()) == {"component", "fields", "level", "msg", "ts"}, "NDJSON 必須キー不正: %r" % obj)
        check(obj["component"] == "sigil-forge-attest", "component 不正: %r" % obj)
        check(RFC3339_RE.match(obj["ts"]) is not None, "ts が UTC RFC 3339 ではない: %r" % obj["ts"])
        check(obj["level"] in ("INFO", "WARN", "ERROR"), "level 不正: %r" % obj["level"])
        check(isinstance(obj["msg"], str) and len(obj["msg"]) > 0 and "\n" not in obj["msg"], "msg 不正: %r" % obj["msg"])
        check(set(obj["fields"].keys()) == req_fields, "fields キー不正: %r" % obj["fields"])
        objs.append(obj)
    return objs


def check_no_secret(blobs, key):
    raw = key.raw()
    needles = [
        raw,
        raw.hex().encode(),
        raw.hex().upper().encode(),
        base64.b64encode(raw),
    ]
    for label, data in blobs:
        if isinstance(data, str):
            data = data.encode("utf-8", errors="replace")
        for n in needles:
            check(n not in data, "秘密鍵の情報が %s に漏えいしている" % label)


# ---- 場面 1: 依存ロック表・許可表の実運用形式とビルド前検出 ----

def s_operational_formats(env):
    # テンプレートのサンプル設定ファイルがそのまま実運用形式で検証に通ること。
    with open(os.path.join(CONFIG_TEMPLATE_DIR, "dep-lock.json"), "rb") as f:
        env.write("tpl/dep-lock.json", f.read())
    with open(os.path.join(CONFIG_TEMPLATE_DIR, "dep-allowlist.json"), "rb") as f:
        env.write("tpl/dep-allowlist.json", f.read())
    with open(os.path.join(CONFIG_TEMPLATE_DIR, "policy-enforce.json"), "rb") as f:
        env.write("tpl/policy-enforce.json", f.read())
    env.write("tpl/empty.bin", b"")
    r = env.run(
        "check-deps",
        "--lock", "tpl/dep-lock.json",
        "--allowlist", "tpl/dep-allowlist.json",
        "--policy", "tpl/policy-enforce.json",
        "--measured-file", "sigil-codec", "tpl/empty.bin",
        "--time-lower", str(T0), "--time-upper", str(T0 + 5),
        "--repo", REPO,
        "--report", "tpl/rep.json",
        "--observe-log", "tpl/obs.ndjson",
        tag="template-config",
        check_files=("tpl/rep.json", "tpl/obs.ndjson"),
    )
    parse_report(r, 0, "check-deps", "Verified", "pass", "enforce", False)
    obs = parse_observe_ndjson(env.read("tpl/obs.ndjson"), 1)
    check(obs[0]["level"] == "INFO" and obs[0]["fields"]["event"] == "dep_check" and obs[0]["fields"]["result"] == "Verified", "tpl obs 不正")

    # 実運用依存ファイル 2 件を用意。
    dep_a_bytes = b"sigil-codec-source-v1.2.3" * 200
    dep_b_bytes = b"sigil-net-source-v2.0.0" * 100
    env.write("deps/dep-a.tar", dep_a_bytes)
    env.write("deps/dep-b.tar", dep_b_bytes)
    env.write("deps/dep-a-tampered.tar", dep_a_bytes + b"!")
    env.symlink("deps/dep-a-link.tar", "dep-a.tar")

    deps = [
        {"name": "dep-a", "source": "goodnasubi/sigil", "pin": "v1.2.3", "sha256": sha(dep_a_bytes)},
        {"name": "dep-b", "source": "goodnasubi/sigil/net", "pin": "v2.0.0", "sha256": sha(dep_b_bytes)},
    ]
    allow_entries = [
        {"name": "dep-a", "source_prefix": "goodnasubi/sigil", "pins": ["v1.2.3"]},
        {"name": "dep-b", "source_prefix": "goodnasubi/sigil", "pins": ["v2.0.0", "v2.0.1"]},
    ]
    env.write("op/dep-lock.json", op_lock_bytes(deps))
    env.write("op/dep-allowlist.json", allow_bytes(allow_entries))

    # 1. 実運用ロック表 + --measured-file でのビルド前チェック正常通過（時刻フラグなしでも観測ログは実時刻になる）。
    t_before = int(time.time())
    r = env.run(
        "check-deps",
        "--lock", "op/dep-lock.json",
        "--allowlist", "op/dep-allowlist.json",
        "--measured-file", "dep-a", "deps/dep-a.tar",
        "--measured-file", "dep-b", "deps/dep-b.tar",
        "--repo", REPO,
        "--observe-log", "op/ok.ndjson",
        tag="op-ok",
    )
    t_after = int(time.time())
    parse_report(r, 0, "check-deps", "Verified", "pass")
    lo_ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t_before - 5))
    hi_ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t_after + 5))
    obs_eval = parse_observe_ndjson(env.read("op/ok.ndjson", 0), 1)[0]
    check(
        obs_eval["ts"] != "1970-01-01T00:00:00Z" and lo_ts <= obs_eval["ts"] <= hi_ts,
        "時刻フラグなし check-deps の観測時刻が実時刻ではない: got=%r range=[%s, %s]" % (obs_eval["ts"], lo_ts, hi_ts),
    )
    check(obs_eval["level"] == "INFO" and obs_eval["fields"]["event"] == "dep_check" and obs_eval["fields"]["repo"] == REPO, "op-ok obs 不正: %r" % obs_eval)
    if len(env.dirs) > 1:
        obs_nat = parse_observe_ndjson(env.read("op/ok.ndjson", 1), 1)[0]
        check(
            obs_nat["ts"] != "1970-01-01T00:00:00Z" and lo_ts <= obs_nat["ts"] <= hi_ts,
            "時刻フラグなし check-deps（ネイティブ）の観測時刻が実時刻ではない: got=%r range=[%s, %s]" % (obs_nat["ts"], lo_ts, hi_ts),
        )
        check(
            {k: v for k, v in obs_eval.items() if k != "ts"} == {k: v for k, v in obs_nat.items() if k != "ts"},
            "op-ok の観測ログ（ts 以外）が評価器とネイティブで違う: %r vs %r" % (obs_eval, obs_nat),
        )

    # 2. symlink の --measured-file は実行エラー（終了コード 2）で拒否される。
    r = env.run(
        "check-deps",
        "--lock", "op/dep-lock.json",
        "--allowlist", "op/dep-allowlist.json",
        "--measured-file", "dep-a", "deps/dep-a-link.tar",
        "--measured-file", "dep-b", "deps/dep-b.tar",
        tag="op-symlink",
    )
    check(r.rc == 2 and "symlink" in r.err, "symlink の --measured-file が拒否されない: %d %r" % (r.rc, r.err))

    # 3. 許可表外の依存（slopsquatting / 接頭辞偽装 org-evil）のビルド前検出。
    evil_deps = [
        {"name": "dep-a", "source": "goodnasubi-evil/sigil", "pin": "v1.2.3", "sha256": sha(dep_a_bytes)},
        deps[1],
    ]
    env.write("op/evil-lock.json", op_lock_bytes(evil_deps))
    r = env.run(
        "check-deps",
        "--lock", "op/evil-lock.json",
        "--allowlist", "op/dep-allowlist.json",
        "--measured-file", "dep-a", "deps/dep-a.tar",
        "--measured-file", "dep-b", "deps/dep-b.tar",
        "--time-lower", str(T0), "--time-upper", str(T0 + 5),
        "--repo", REPO,
        "--observe-log", "op/evil.ndjson",
        tag="op-untrusted-source",
        check_files=("op/evil.ndjson",),
    )
    rep = parse_report(r, 1, "check-deps", "UnverifiedDependency", "block")
    check(rep["dependency_failures"] == [{"code": 1, "name": "dep-a"}], "許可表外失敗詳細が違う: %r" % rep)
    obs = parse_observe_ndjson(env.read("op/evil.ndjson"), 1)
    check(obs[0]["level"] == "ERROR" and obs[0]["fields"]["dep_name"] == "dep-a" and obs[0]["fields"]["result"] == "UnverifiedDependency", "evil obs 不正")

    # 4. ハッシュ不一致（実測ファイル改ざん）のビルド前検出。
    r = env.run(
        "check-deps",
        "--lock", "op/dep-lock.json",
        "--allowlist", "op/dep-allowlist.json",
        "--measured-file", "dep-a", "deps/dep-a-tampered.tar",
        "--measured-file", "dep-b", "deps/dep-b.tar",
        "--time-lower", str(T0), "--time-upper", str(T0 + 5),
        "--repo", REPO,
        "--observe-log", "op/hash-mismatch.ndjson",
        tag="op-hash-mismatch",
        check_files=("op/hash-mismatch.ndjson",),
    )
    rep = parse_report(r, 1, "check-deps", "UnverifiedDependency", "block")
    check(rep["dependency_failures"] == [{"code": 4, "name": "dep-a"}], "ハッシュ不一致失敗詳細が違う: %r" % rep)
    obs = parse_observe_ndjson(env.read("op/hash-mismatch.ndjson"), 1)
    check(obs[0]["level"] == "ERROR" and obs[0]["fields"]["dep_name"] == "dep-a", "hash mismatch obs 不正")

    # 5. 署名付き許可表（policy-sign 鍵）の正常・否定試験。
    pol_key = Key("policy-main", "policy-sign")
    pol_revoked = Key("policy-revoked", "policy-sign")
    pol_expired = Key("policy-expired", "policy-sign", nb=T0 - 2 * YEAR, na=T0 - 10)
    ci_key = Key("ci-signer", "ci-build")
    env.write("op/trust-bundle.json", bundle_bytes([pol_key, pol_revoked, pol_expired, ci_key]))
    env.write("op/revocations.json", revs_bytes([{"key_id": pol_revoked.kid, "revoked_at": T0 - 100, "reason": "compromised"}], pol_key))
    env.write("op/allow-signed.json", signed_allow_bytes(allow_entries, pol_key))
    env.write("op/allow-tampered.json", signed_allow_bytes(allow_entries, pol_key, tamper=True))
    env.write("op/allow-wrong-scope.json", signed_allow_bytes(allow_entries, ci_key))
    env.write("op/allow-revoked.json", signed_allow_bytes(allow_entries, pol_revoked))
    env.write("op/allow-expired.json", signed_allow_bytes(allow_entries, pol_expired))

    # 署名付き許可表（正常）
    r = env.run(
        "check-deps",
        "--lock", "op/dep-lock.json",
        "--allowlist", "op/allow-signed.json",
        "--trust-bundle", "op/trust-bundle.json",
        "--revocations", "op/revocations.json",
        "--time-lower", str(T0), "--time-upper", str(T0 + 5),
        "--measured-file", "dep-a", "deps/dep-a.tar",
        "--measured-file", "dep-b", "deps/dep-b.tar",
        tag="signed-allow-ok",
    )
    parse_report(r, 0, "check-deps", "Verified", "pass")

    # 信頼束なしで署名付き許可表を渡す → fail-closed (PolicyError 15)
    r = env.run(
        "check-deps",
        "--lock", "op/dep-lock.json",
        "--allowlist", "op/allow-signed.json",
        "--measured-file", "dep-a", "deps/dep-a.tar",
        "--measured-file", "dep-b", "deps/dep-b.tar",
        tag="signed-allow-no-trust",
    )
    rep = parse_report(r, 1, "check-deps", "PolicyError", "block")
    check(rep["reason"] == 15, "信頼束なし署名付き許可表は PolicyError 15 のはず: %r" % rep)

    # 改ざん・scope 不一致・失効鍵・期限切れ鍵の署名付き許可表はすべて fail-closed (PolicyError 15)
    for bad_file, name in (
        ("op/allow-tampered.json", "tampered"),
        ("op/allow-wrong-scope.json", "wrong-scope"),
        ("op/allow-revoked.json", "revoked"),
        ("op/allow-expired.json", "expired"),
    ):
        r = env.run(
            "check-deps",
            "--lock", "op/dep-lock.json",
            "--allowlist", bad_file,
            "--trust-bundle", "op/trust-bundle.json",
            "--revocations", "op/revocations.json",
            "--time-lower", str(T0), "--time-upper", str(T0 + 5),
            "--measured-file", "dep-a", "deps/dep-a.tar",
            "--measured-file", "dep-b", "deps/dep-b.tar",
            tag="signed-allow-" + name,
        )
        rep = parse_report(r, 1, "check-deps", "PolicyError", "block")
        check(rep["reason"] == 15, "署名付き許可表否定 (%s) の reason 不正: %r" % (name, rep))

    # コロンを含む依存名（pkg:core）とコロンを含むファイルパス（out/deps/pkg:core・deps/v1:2/pkg:core）を
    # --measured-file <name> <path> の分離引数で曖昧さなく扱えること（check-deps と verify の両方）。
    colon_dep = b"colon-dep-payload-v1" * 16
    colon_tampered = b"colon-dep-payload-tampered" * 16
    colon_app = b"colon-app-binary-v1" * 32
    colon_name = "pkg:core"
    colon_lock = op_lock_bytes([
        {"name": colon_name, "source": "goodnasubi/sigil", "pin": "v1.0.0", "sha256": sha(colon_dep)},
    ])
    colon_allow = allow_bytes([
        {"name": colon_name, "source_prefix": "goodnasubi/sigil", "pins": ["v1.0.0"]},
    ])
    env.write("colon/dep-lock.json", colon_lock)
    env.write("colon/dep-allowlist.json", colon_allow)
    env.write("colon/out/deps/pkg:core", colon_dep)
    env.write("colon/out/deps/v1:2/pkg:core:tampered", colon_tampered)
    env.write("colon/app.bin", colon_app)
    env.write("colon/ci.key", ci_key.raw(), mode=0o600)

    r = env.run(
        "check-deps",
        "--lock", "colon/dep-lock.json",
        "--allowlist", "colon/dep-allowlist.json",
        "--measured-file", colon_name, "colon/out/deps/pkg:core",
        tag="colon-check-deps-ok",
    )
    parse_report(r, 0, "check-deps", "Verified", "pass")

    r = env.run(
        "check-deps",
        "--lock", "colon/dep-lock.json",
        "--allowlist", "colon/dep-allowlist.json",
        "--measured-file", colon_name, "colon/out/deps/v1:2/pkg:core:tampered",
        tag="colon-check-deps-tampered",
    )
    rep = parse_report(r, 1, "check-deps", "UnverifiedDependency", "block")
    check(rep["dependency_failures"] == [{"code": 4, "name": colon_name}], "コロン付き依存の改ざん理由が不正: %r" % rep)

    r = env.run(
        "sign",
        "--key", "colon/ci.key",
        "--trust-bundle", "op/trust-bundle.json",
        "--revocations", "op/revocations.json",
        "--artifact", "colon/app.bin",
        "--out", "colon/app.attest.json",
        "--kind", "native-binary",
        "--version", "1.0.0",
        "--built-at", "2026-05-27T12:00:00Z",
        "--source-repo", REPO,
        "--source-commit", COMMIT,
        "--dep", colon_name + ",goodnasubi/sigil,v1.0.0," + sha(colon_dep),
        "--time-lower", str(T0), "--time-upper", str(T0 + 5),
        tag="colon-sign",
        check_files=("colon/app.attest.json",),
    )
    check(r.rc == 0, "コロン付き依存の sign 失敗: %d %r" % (r.rc, r.err))

    r = env.run(
        "verify",
        "--artifact", "colon/app.bin",
        "--attest", "colon/app.attest.json",
        "--trust-bundle", "op/trust-bundle.json",
        "--revocations", "op/revocations.json",
        "--lock", "colon/dep-lock.json",
        "--allowlist", "colon/dep-allowlist.json",
        "--measured-file", colon_name, "colon/out/deps/pkg:core",
        "--time-lower", str(T0), "--time-upper", str(T0 + 5),
        tag="colon-verify-ok",
    )
    parse_report(r, 0, "verify", "Verified", "pass")

    # --measured-file の引数不足（1 値のみ）や空文字の name / path は終了コード 2 で拒否される。
    r = env.run(
        "check-deps",
        "--lock", "colon/dep-lock.json",
        "--allowlist", "colon/dep-allowlist.json",
        "--measured-file", colon_name,
        tag="measured-file-missing-path",
    )
    check(r.rc == 2 and r.out == "", "--measured-file のパス欠落が終了コード 2 にならない: %d %r" % (r.rc, r.out))

    r = env.run(
        "check-deps",
        "--lock", "colon/dep-lock.json",
        "--allowlist", "colon/dep-allowlist.json",
        "--measured-file", "", "colon/out/deps/pkg:core",
        tag="measured-file-empty-name",
    )
    check(r.rc == 2 and r.out == "", "--measured-file の空名が終了コード 2 にならない: %d %r" % (r.rc, r.out))

    r = env.run(
        "check-deps",
        "--lock", "colon/dep-lock.json",
        "--allowlist", "colon/dep-allowlist.json",
        "--measured-file", colon_name, "",
        tag="measured-file-empty-path",
    )
    check(r.rc == 2 and r.out == "", "--measured-file の空パスが終了コード 2 にならない: %d %r" % (r.rc, r.out))


# ---- 場面 2: 模擬 CI 3 段階・隔離構成・異常検出・観測出力 ----

def verify_workflow_template():
    with open(PIPELINE_TEMPLATE, encoding="utf-8") as f:
        text = f.read()
    # 4 ジョブの定義を抽出し、隔離原則を静的検査する。
    jobs = {}
    cur = None
    for line in text.splitlines():
        m = re.match(r"^  ([a-z0-9-]+):\s*$", line)
        if m:
            cur = m.group(1)
            jobs[cur] = []
        elif cur is not None:
            jobs[cur].append(line)
    for j in ("dep-check", "build", "sign-artifact", "verify-gate"):
        check(j in jobs, "ワークフロー雛形にジョブ %s がない" % j)
    for non_sign in ("dep-check", "build", "verify-gate"):
        body = "\n".join(jobs[non_sign])
        check("FORGE_ATTEST_SIGNING_KEY" not in body, "非署名ジョブ %s に署名鍵シークレットが含まれている" % non_sign)
        check("release-signing" not in body, "非署名ジョブ %s に保護環境が含まれている" % non_sign)
        check("forge-attest sign" not in body, "非署名ジョブ %s が sign を呼んでいる" % non_sign)
    dep_body = "\n".join(jobs["dep-check"])
    check("--trust-bundle trust-bundle.json" in dep_body and "--revocations revocations.json" in dep_body, "dep-check が公開の信頼束と失効一覧を渡していない")
    check("--clock-error" in dep_body, "dep-check が時刻誤差フラグを渡していない")
    check('--measured-file "${name}" "out/deps/${name}"' in dep_body and '"${MEASURED_ARGS[@]}"' in dep_body, "dep-check が --measured-file を分離引数で渡していない")
    check("name: fetched-deps" in dep_body, "dep-check が取得済み依存をアップロードしていない")
    build_body = "\n".join(jobs["build"])
    check("name: fetched-deps" in build_body, "build が取得済み依存を受け取っていない")
    check("out/artifacts/build-deps.json" in build_body, "build が依存メタデータを成果物と一緒に保存していない")
    sign_body = "\n".join(jobs["sign-artifact"])
    check("github.event_name != 'pull_request'" in sign_body, "sign-artifact に PR 除外条件がない")
    check("environment: release-signing" in sign_body, "sign-artifact に保護環境がない")
    check("chmod 600" in sign_body, "sign-artifact に鍵権限 600 設定がない")
    check("trap 'rm -rf" in sign_body, "sign-artifact に一時鍵の確実な削除 trap がない")
    check("unset SIGNING_KEY_B64" in sign_body, "sign-artifact で環境変数から鍵を消していない")
    check("out/artifacts/build-deps.json" in sign_body and "--dep" in sign_body and '"${DEP_ARGS[@]}"' in sign_body, "sign-artifact がビルド依存メタデータを --dep で渡していない")
    verify_body = "\n".join(jobs["verify-gate"])
    check("name: fetched-deps" in verify_body, "verify-gate が取得済み依存を受け取っていない")
    check('--measured-file "${name}" "out/deps/${name}"' in verify_body and '"${MEASURED_ARGS[@]}"' in verify_body, "verify-gate が --measured-file を分離引数で渡していない")


def s_ci_three_stages_and_isolation(env):
    verify_workflow_template()

    pol_key = Key("ci-policy", "policy-sign")
    rel_key = Key("ci-release", "release")
    revoked_rel_key = Key("ci-release-revoked", "release")
    dep_bytes = b"trusted-dependency-content-v1" * 64
    app_bytes = b"compiled-native-binary-payload-v1.0.0" * 128

    deps = [{"name": "dep-a", "source": "goodnasubi/sigil", "pin": "v1.0.0", "sha256": sha(dep_bytes)}]
    allow_entries = [{"name": "dep-a", "source_prefix": "goodnasubi/sigil", "pins": ["v1.0.0"]}]

    bundle = bundle_bytes([pol_key, rel_key, revoked_rel_key])
    revs = revs_bytes([{"key_id": revoked_rel_key.kid, "revoked_at": T0 - 60, "reason": "leaked"}], pol_key)
    lock = op_lock_bytes(deps)
    allow_signed = signed_allow_bytes(allow_entries, pol_key)

    # --- 経路 A: 保護ブランチ／リリースの CI 3 段階（各段階を独立ディレクトリで隔離） ---
    # 段階 1: dep-check（鍵なし）
    env.write("ci-main/stage1-depcheck/dep-lock.json", lock)
    env.write("ci-main/stage1-depcheck/dep-allowlist.json", allow_signed)
    env.write("ci-main/stage1-depcheck/trust-bundle.json", bundle)
    env.write("ci-main/stage1-depcheck/revocations.json", revs)
    env.write("ci-main/stage1-depcheck/deps/dep-a.bin", dep_bytes)
    r1 = env.run(
        "check-deps",
        "--lock", "dep-lock.json",
        "--allowlist", "dep-allowlist.json",
        "--trust-bundle", "trust-bundle.json",
        "--revocations", "revocations.json",
        "--time-lower", str(T0), "--time-upper", str(T0 + 5),
        "--measured-file", "dep-a", "deps/dep-a.bin",
        "--repo", REPO,
        "--report", "dep-check.report.json",
        "--observe-log", "dep-check.ndjson",
        cwd_sub="ci-main/stage1-depcheck",
        tag="ci-main-stage1",
        check_files=("ci-main/stage1-depcheck/dep-check.report.json", "ci-main/stage1-depcheck/dep-check.ndjson"),
    )
    parse_report(r1, 0, "check-deps", "Verified", "pass")
    obs1 = parse_observe_ndjson(env.read("ci-main/stage1-depcheck/dep-check.ndjson"), 1)
    check(obs1[0]["level"] == "INFO" and obs1[0]["fields"]["event"] == "dep_check" and obs1[0]["fields"]["repo"] == REPO, "stage1 obs 不正")

    # 段階 2: 隔離署名ジョブ（0600 鍵はここだけに存在）
    env.write("ci-main/stage2-sign/app.bin", app_bytes)
    env.write("ci-main/stage2-sign/trust-bundle.json", bundle)
    env.write("ci-main/stage2-sign/revocations.json", revs)
    env.write("ci-main/stage2-sign/signing.key", rel_key.raw(), mode=0o600)
    r2 = env.run(
        "sign",
        "--key", "signing.key",
        "--trust-bundle", "trust-bundle.json",
        "--revocations", "revocations.json",
        "--artifact", "app.bin",
        "--out", "app.attest.json",
        "--kind", "native-binary",
        "--version", "1.0.0",
        "--built-at", "2026-05-27T12:00:00Z",
        "--source-repo", REPO,
        "--source-commit", COMMIT,
        "--dep", "dep-a,goodnasubi/sigil,v1.0.0," + sha(dep_bytes),
        "--time-lower", str(T0), "--time-upper", str(T0 + 5),
        "--observe-log", "sign.ndjson",
        cwd_sub="ci-main/stage2-sign",
        tag="ci-main-stage2",
        check_files=("ci-main/stage2-sign/app.attest.json", "ci-main/stage2-sign/sign.ndjson"),
    )
    check(r2.rc == 0 and rel_key.kid in r2.out, "stage2 sign 失敗: %d %r %r" % (r2.rc, r2.out, r2.err))
    obs2 = parse_observe_ndjson(env.read("ci-main/stage2-sign/sign.ndjson"), 1)
    check(obs2[0]["level"] == "INFO" and obs2[0]["fields"]["event"] == "artifact_sign" and obs2[0]["fields"]["key_id"] == rel_key.kid, "stage2 obs 不正")

    # 段階 3: 検証ゲート（成果物と *.attest.json のみ受け渡し、鍵は渡さない）
    env.copy_between("ci-main/stage2-sign/app.bin", "ci-main/stage3-verify/app.bin")
    env.copy_between("ci-main/stage2-sign/app.attest.json", "ci-main/stage3-verify/app.attest.json")
    env.write("ci-main/stage3-verify/trust-bundle.json", bundle)
    env.write("ci-main/stage3-verify/revocations.json", revs)
    env.write("ci-main/stage3-verify/dep-lock.json", lock)
    env.write("ci-main/stage3-verify/dep-allowlist.json", allow_signed)
    env.write("ci-main/stage3-verify/deps/dep-a.bin", dep_bytes)
    check(not env.exists("ci-main/stage3-verify/signing.key"), "verify ジョブに鍵が存在してはならない")

    r3 = env.run(
        "verify",
        "--artifact", "app.bin",
        "--attest", "app.attest.json",
        "--trust-bundle", "trust-bundle.json",
        "--revocations", "revocations.json",
        "--lock", "dep-lock.json",
        "--allowlist", "dep-allowlist.json",
        "--measured-file", "dep-a", "deps/dep-a.bin",
        "--time-lower", str(T0), "--time-upper", str(T0 + 5),
        "--report", "verify.report.json",
        "--observe-log", "verify.ndjson",
        cwd_sub="ci-main/stage3-verify",
        tag="ci-main-stage3",
        check_files=("ci-main/stage3-verify/verify.report.json", "ci-main/stage3-verify/verify.ndjson"),
    )
    rep3 = parse_report(r3, 0, "verify", "Verified", "pass")
    check(rep3["key_id"] == rel_key.kid and rep3["artifact"]["sha256"] == sha(app_bytes), "stage3 report 不正")
    obs3 = parse_observe_ndjson(env.read("ci-main/stage3-verify/verify.ndjson"), 1)
    check(
        obs3[0]["level"] == "INFO"
        and obs3[0]["fields"]["event"] == "artifact_verify"
        and obs3[0]["fields"]["artifact_kind"] == "native-binary"
        and obs3[0]["fields"]["repo"] == REPO
        and obs3[0]["fields"]["key_id"] == rel_key.kid,
        "stage3 obs 不正: %r" % obs3,
    )
    # 秘密鍵が全出力・レポート・観測ログ・証明に一切漏れていないことを確認。
    check_no_secret([
        ("stage2 stdout", r2.out),
        ("stage2 stderr", r2.err),
        ("stage2 attest", env.read("ci-main/stage2-sign/app.attest.json")),
        ("stage2 obs", env.read("ci-main/stage2-sign/sign.ndjson")),
        ("stage3 stdout", r3.out),
        ("stage3 report", env.read("ci-main/stage3-verify/verify.report.json")),
        ("stage3 obs", env.read("ci-main/stage3-verify/verify.ndjson")),
    ], rel_key)

    # --- 経路 B: PR ジョブの鍵隔離確認と未署名検出 ---
    env.write("ci-pr/app.bin", app_bytes)
    env.write("ci-pr/trust-bundle.json", bundle)
    env.write("ci-pr/revocations.json", revs)
    env.write("ci-pr/dep-lock.json", lock)
    env.write("ci-pr/dep-allowlist.json", allow_signed)
    env.write("ci-pr/deps/dep-a.bin", dep_bytes)
    check(not env.exists("ci-pr/signing.key"), "PR ジョブに署名鍵が存在してはならない")

    # PR ジョブから万が一 sign を呼んでも鍵不在で終了コード 2 で拒否される。
    r_pr_sign = env.run(
        "sign",
        "--key", "signing.key",
        "--trust-bundle", "trust-bundle.json",
        "--revocations", "revocations.json",
        "--artifact", "app.bin",
        "--out", "app.attest.json",
        "--kind", "native-binary",
        "--version", "0.0.0-pr",
        "--built-at", "2026-05-27T12:00:00Z",
        "--source-repo", REPO,
        "--source-commit", COMMIT,
        "--time-lower", str(T0), "--time-upper", str(T0 + 5),
        cwd_sub="ci-pr",
        tag="ci-pr-no-key-sign",
    )
    check(r_pr_sign.rc == 2 and not env.exists("ci-pr/app.attest.json"), "PR ジョブで鍵不在の sign が拒否されない")

    # PR の未署名成果物を enforce 検証ゲートに通すと Unsigned で遮断され、観測ログが出る。
    r_pr_ver = env.run(
        "verify",
        "--artifact", "app.bin",
        "--trust-bundle", "trust-bundle.json",
        "--revocations", "revocations.json",
        "--lock", "dep-lock.json",
        "--allowlist", "dep-allowlist.json",
        "--measured-file", "dep-a", "deps/dep-a.bin",
        "--kind", "native-binary",
        "--repo", REPO,
        "--time-lower", str(T0), "--time-upper", str(T0 + 5),
        "--observe-log", "unsigned.ndjson",
        cwd_sub="ci-pr",
        tag="ci-pr-unsigned-enforce",
        check_files=("ci-pr/unsigned.ndjson",),
    )
    parse_report(r_pr_ver, 1, "verify", "Unsigned", "block")
    obs_u = parse_observe_ndjson(env.read("ci-pr/unsigned.ndjson"), 1)
    check(
        obs_u[0]["level"] == "ERROR"
        and obs_u[0]["fields"]["result"] == "Unsigned"
        and obs_u[0]["fields"]["artifact_kind"] == "native-binary"
        and obs_u[0]["fields"]["repo"] == REPO,
        "unsigned obs 不正: %r" % obs_u,
    )

    # --- 経路 C: 成果物改ざんと失効鍵の検出 ---
    env.write("ci-main/stage3-verify/app-tampered.bin", app_bytes + b"tamper")
    r_tamp = env.run(
        "verify",
        "--artifact", "app-tampered.bin",
        "--attest", "app.attest.json",
        "--trust-bundle", "trust-bundle.json",
        "--revocations", "revocations.json",
        "--lock", "dep-lock.json",
        "--allowlist", "dep-allowlist.json",
        "--measured-file", "dep-a", "deps/dep-a.bin",
        "--time-lower", str(T0), "--time-upper", str(T0 + 5),
        "--observe-log", "tampered.ndjson",
        cwd_sub="ci-main/stage3-verify",
        tag="ci-tampered",
        check_files=("ci-main/stage3-verify/tampered.ndjson",),
    )
    parse_report(r_tamp, 1, "verify", "InvalidSignature", "block")
    obs_t = parse_observe_ndjson(env.read("ci-main/stage3-verify/tampered.ndjson"), 1)
    check(obs_t[0]["level"] == "ERROR" and obs_t[0]["fields"]["result"] == "InvalidSignature", "tampered obs 不正")


# ---- 場面 3: warn → enforce 段階移行（段階 A〜C・期限切れ自動 enforce 化） ----

def s_warn_to_enforce_migration(env):
    pol_key = Key("mig-policy", "policy-sign")
    rel_key = Key("mig-release", "release")
    expired_key = Key("mig-expired", "release", nb=T0 - 2 * YEAR, na=T0 - 10)
    revoked_key = Key("mig-revoked", "release")

    dep_bytes = b"dep-content-mig" * 32
    app_bytes = b"app-content-mig" * 64
    deps = [{"name": "dep-a", "source": "goodnasubi/sigil", "pin": "v1.0.0", "sha256": sha(dep_bytes)}]
    evil_deps = [{"name": "evil-dep", "source": "unknown/pkg", "pin": "v0.1.0", "sha256": sha(dep_bytes)}]
    allow_entries = [{"name": "dep-a", "source_prefix": "goodnasubi/sigil", "pins": ["v1.0.0"]}]

    env.write("mig/trust-bundle.json", bundle_bytes([pol_key, rel_key, expired_key, revoked_key]))
    env.write("mig/revocations.json", revs_bytes([{"key_id": revoked_key.kid, "revoked_at": T0 - 50, "reason": "compromised"}], pol_key))
    env.write("mig/dep-lock.json", op_lock_bytes(deps))
    env.write("mig/evil-lock.json", op_lock_bytes(evil_deps))
    env.write("mig/dep-allowlist.json", allow_bytes(allow_entries))
    env.write("mig/dep-a.bin", dep_bytes)
    env.write("mig/app.bin", app_bytes)
    env.write("mig/app-tampered.bin", app_bytes + b"X")

    # 期限付き warn（T0 〜 T0 + 30日）と enforce ポリシー。
    warn_exp = T0 + 30 * DAY
    env.write("mig/policy-warn.json", policy_warn(T0, warn_exp, "stage-a migration"))
    env.write("mig/policy-enforce.json", policy_enforce())

    # 正常署名・期限切れ鍵署名・失効鍵署名を Python で独立生成。
    p = {
        "artifact_kind": "native-binary",
        "artifact_name": "app.bin",
        "artifact_version": "1.0.0",
        "artifact_sha256": sha(app_bytes),
        "built_at": "2026-05-27T12:00:00Z",
        "source_repo": REPO,
        "source_commit": COMMIT,
        "dependencies": deps,
    }
    def make_att(k):
        return canon({"version": "v1", "alg": "ecdsa-p256-sha256", "key_id": k.kid, "payload": p, "signature": k.sign(PREFIX + canon(p))})
    env.write("mig/ok.attest.json", make_att(rel_key))
    env.write("mig/expired.attest.json", make_att(expired_key))
    env.write("mig/revoked.attest.json", make_att(revoked_key))

    # --- 段階 A（期限内 warn）---
    # A-1: 未署名成果物 → pass_warn (rc=0), WARN
    r = env.run(
        "verify", "--artifact", "app.bin", "--trust-bundle", "trust-bundle.json", "--revocations", "revocations.json",
        "--lock", "dep-lock.json", "--allowlist", "dep-allowlist.json", "--policy", "policy-warn.json",
        "--measured-file", "dep-a", "dep-a.bin", "--kind", "native-binary", "--repo", REPO,
        "--time-lower", str(T0 + 10), "--time-upper", str(T0 + 20),
        "--observe-log", "a-unsigned.ndjson",
        cwd_sub="mig", tag="stage-a-unsigned", check_files=("mig/a-unsigned.ndjson",),
    )
    parse_report(r, 0, "verify", "Unsigned", "pass_warn", "warn", False)
    obs = parse_observe_ndjson(env.read("mig/a-unsigned.ndjson"), 1)
    check(obs[0]["level"] == "WARN" and obs[0]["fields"]["policy_mode"] == "warn", "stage-a unsigned obs 不正")

    # A-2: 出所不明依存（check-deps）→ pass_warn (rc=0), WARN
    r = env.run(
        "check-deps", "--lock", "evil-lock.json", "--allowlist", "dep-allowlist.json", "--policy", "policy-warn.json",
        "--measured-file", "evil-dep", "dep-a.bin", "--repo", REPO,
        "--time-lower", str(T0 + 10), "--time-upper", str(T0 + 20),
        "--observe-log", "a-evildep.ndjson",
        cwd_sub="mig", tag="stage-a-evildep", check_files=("mig/a-evildep.ndjson",),
    )
    parse_report(r, 0, "check-deps", "UnverifiedDependency", "pass_warn", "warn", False)
    obs = parse_observe_ndjson(env.read("mig/a-evildep.ndjson"), 1)
    check(obs[0]["level"] == "WARN" and obs[0]["fields"]["dep_name"] == "evil-dep", "stage-a evildep obs 不正")

    # A-3: 期限切れ鍵 → pass_warn (rc=0), WARN
    r = env.run(
        "verify", "--artifact", "app.bin", "--attest", "expired.attest.json",
        "--trust-bundle", "trust-bundle.json", "--revocations", "revocations.json",
        "--lock", "dep-lock.json", "--allowlist", "dep-allowlist.json", "--policy", "policy-warn.json",
        "--measured-file", "dep-a", "dep-a.bin",
        "--time-lower", str(T0 + 10), "--time-upper", str(T0 + 20),
        cwd_sub="mig", tag="stage-a-expired-key",
    )
    parse_report(r, 0, "verify", "ExpiredKey", "pass_warn", "warn", False)

    # A-4: warn でも改ざん（InvalidSignature）と失効鍵（RevokedKey）は即時遮断 (rc=1, ERROR)
    r = env.run(
        "verify", "--artifact", "app-tampered.bin", "--attest", "ok.attest.json",
        "--trust-bundle", "trust-bundle.json", "--revocations", "revocations.json",
        "--lock", "dep-lock.json", "--allowlist", "dep-allowlist.json", "--policy", "policy-warn.json",
        "--measured-file", "dep-a", "dep-a.bin",
        "--time-lower", str(T0 + 10), "--time-upper", str(T0 + 20),
        "--observe-log", "a-tampered.ndjson",
        cwd_sub="mig", tag="stage-a-tampered-blocks", check_files=("mig/a-tampered.ndjson",),
    )
    parse_report(r, 1, "verify", "InvalidSignature", "block", "warn", False)
    obs = parse_observe_ndjson(env.read("mig/a-tampered.ndjson"), 1)
    check(obs[0]["level"] == "ERROR", "warn 中でも改ざんは ERROR のはず")

    r = env.run(
        "verify", "--artifact", "app.bin", "--attest", "revoked.attest.json",
        "--trust-bundle", "trust-bundle.json", "--revocations", "revocations.json",
        "--lock", "dep-lock.json", "--allowlist", "dep-allowlist.json", "--policy", "policy-warn.json",
        "--measured-file", "dep-a", "dep-a.bin",
        "--time-lower", str(T0 + 10), "--time-upper", str(T0 + 20),
        "--observe-log", "a-revoked.ndjson",
        cwd_sub="mig", tag="stage-a-revoked-blocks", check_files=("mig/a-revoked.ndjson",),
    )
    parse_report(r, 1, "verify", "RevokedKey", "block", "warn", False)
    obs = parse_observe_ndjson(env.read("mig/a-revoked.ndjson"), 1)
    check(obs[0]["level"] == "ERROR", "warn 中でも失効鍵は ERROR のはず")

    # --- 期限切れ時の自動 enforce 化（同じ policy-warn.json で時刻を expires_at 以降へ）---
    r = env.run(
        "verify", "--artifact", "app.bin", "--trust-bundle", "trust-bundle.json", "--revocations", "revocations.json",
        "--lock", "dep-lock.json", "--allowlist", "dep-allowlist.json", "--policy", "policy-warn.json",
        "--measured-file", "dep-a", "dep-a.bin", "--kind", "native-binary", "--repo", REPO,
        "--time-lower", str(warn_exp), "--time-upper", str(warn_exp + 5),
        "--observe-log", "expired-warn-verify.ndjson",
        cwd_sub="mig", tag="warn-expired-verify", check_files=("mig/expired-warn-verify.ndjson",),
    )
    parse_report(r, 1, "verify", "Unsigned", "block", "enforce", True)
    obs = parse_observe_ndjson(env.read("mig/expired-warn-verify.ndjson"), 2)
    check(obs[0]["level"] == "WARN" and "expired" in obs[0]["msg"], "warn 期限切れ 1 行目は WARN のはず: %r" % obs[0])
    check(obs[1]["level"] == "ERROR" and obs[1]["fields"]["policy_mode"] == "enforce" and obs[1]["fields"]["result"] == "Unsigned", "warn 期限切れ 2 行目は ERROR enforce のはず: %r" % obs[1])

    r = env.run(
        "check-deps", "--lock", "evil-lock.json", "--allowlist", "dep-allowlist.json", "--policy", "policy-warn.json",
        "--measured-file", "evil-dep", "dep-a.bin", "--repo", REPO,
        "--time-lower", str(warn_exp), "--time-upper", str(warn_exp + 5),
        "--observe-log", "expired-warn-deps.ndjson",
        cwd_sub="mig", tag="warn-expired-deps", check_files=("mig/expired-warn-deps.ndjson",),
    )
    parse_report(r, 1, "check-deps", "UnverifiedDependency", "block", "enforce", True)
    obs = parse_observe_ndjson(env.read("mig/expired-warn-deps.ndjson"), 2)
    check(obs[0]["level"] == "WARN" and obs[1]["level"] == "ERROR" and obs[1]["fields"]["dep_name"] == "evil-dep", "check-deps warn 期限切れ obs 不正")

    # --- 段階 B（保護ブランチ enforce / 開発 PR 期限内 warn）---
    r_prot = env.run(
        "verify", "--artifact", "app.bin", "--trust-bundle", "trust-bundle.json", "--revocations", "revocations.json",
        "--lock", "dep-lock.json", "--allowlist", "dep-allowlist.json", "--policy", "policy-enforce.json",
        "--measured-file", "dep-a", "dep-a.bin",
        "--time-lower", str(T0 + 10), "--time-upper", str(T0 + 20),
        cwd_sub="mig", tag="stage-b-protected-enforce",
    )
    parse_report(r_prot, 1, "verify", "Unsigned", "block", "enforce", False)
    r_dev = env.run(
        "verify", "--artifact", "app.bin", "--trust-bundle", "trust-bundle.json", "--revocations", "revocations.json",
        "--lock", "dep-lock.json", "--allowlist", "dep-allowlist.json", "--policy", "policy-warn.json",
        "--measured-file", "dep-a", "dep-a.bin",
        "--time-lower", str(T0 + 10), "--time-upper", str(T0 + 20),
        cwd_sub="mig", tag="stage-b-dev-warn",
    )
    parse_report(r_dev, 0, "verify", "Unsigned", "pass_warn", "warn", False)

    # --- 段階 C（全面 enforce: ポリシー省略の既定 enforce で署名済みのみ通過）---
    r_c_ok = env.run(
        "verify", "--artifact", "app.bin", "--attest", "ok.attest.json",
        "--trust-bundle", "trust-bundle.json", "--revocations", "revocations.json",
        "--lock", "dep-lock.json", "--allowlist", "dep-allowlist.json",
        "--measured-file", "dep-a", "dep-a.bin",
        "--time-lower", str(T0 + 10), "--time-upper", str(T0 + 20),
        cwd_sub="mig", tag="stage-c-default-enforce-ok",
    )
    parse_report(r_c_ok, 0, "verify", "Verified", "pass", "enforce", False)
    r_c_block = env.run(
        "verify", "--artifact", "app.bin",
        "--trust-bundle", "trust-bundle.json", "--revocations", "revocations.json",
        "--lock", "dep-lock.json", "--allowlist", "dep-allowlist.json",
        "--measured-file", "dep-a", "dep-a.bin",
        "--time-lower", str(T0 + 10), "--time-upper", str(T0 + 20),
        cwd_sub="mig", tag="stage-c-default-enforce-block",
    )
    parse_report(r_c_block, 1, "verify", "Unsigned", "block", "enforce", False)


SCENARIOS = [
    ("operational_formats", s_operational_formats),
    ("ci_three_stages_and_isolation", s_ci_three_stages_and_isolation),
    ("warn_to_enforce_migration", s_warn_to_enforce_migration),
]


def main():
    if len(sys.argv) < 2:
        print("usage: ci_stage3_e2e.py <sigil> [--no-native] [--only NAME]", file=sys.stderr)
        sys.exit(2)
    sigil = os.path.abspath(sys.argv[1])
    no_native = "--no-native" in sys.argv[2:]
    only = None
    if "--only" in sys.argv[2:]:
        idx = sys.argv.index("--only")
        only = sys.argv[idx + 1]

    tmp_bin = tempfile.mkdtemp(prefix="fa3-bin-")
    native_cli = None
    try:
        if not no_native:
            native_cli = os.path.join(tmp_bin, "forge_attest_cli")
            r = subprocess.run(
                [sigil, "build", "--root", SIG_ROOT, "--raw-argv", CLI_FILE, "main", "-o", native_cli],
                cwd=SIG_ROOT,
                capture_output=True,
                text=True,
                timeout=600,
            )
            if r.returncode != 0:
                print("ネイティブ CLI のビルド失敗:\n" + r.stdout + r.stderr, file=sys.stderr)
                sys.exit(1)

        total_calls = 0
        ran = 0
        for name, fn in SCENARIOS:
            if only is not None and name != only:
                continue
            env = DualEnv(sigil, native_cli)
            try:
                fn(env)
                total_calls += env.calls
                ran += 1
                print("ok: %s (%d calls)" % (name, env.calls))
            except Exception as e:
                print("FAIL in %s: %s" % (name, e), file=sys.stderr)
                traceback.print_exc()
                sys.exit(1)
            finally:
                env.cleanup()
        mode_str = "評価器とネイティブの両方で一致" if native_cli else "評価器のみ"
        print("段 3 の模擬 CI・段階移行試験: %d 場面・計 %d 回の実行が%s" % (ran, total_calls, mode_str))
    finally:
        shutil.rmtree(tmp_bin, ignore_errors=True)


if __name__ == "__main__":
    main()

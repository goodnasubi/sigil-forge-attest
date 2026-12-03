#!/usr/bin/env python3
"""固定ベクタの生成（ADR 0076 決定 2・3・4・7、段 1）。

Sigil の実装とは独立に、Python（hashlib・cryptography）で次を計算し、`sigil/forgetest/vectors.sigil` を書く。
- 正規化 JSON（キー順・空白なし）、署名の対象バイト列（文脈接頭辞 + 正規化済みペイロード）、SHA-256、key_id。
- ECDSA P-256 + SHA-256 の署名（RFC 6979 の決定的な nonce）。Sigil の `sign_message` の出力と、バイト単位で一致しなければならない。
- 信頼束・失効一覧（署名つき）・許可表・ロック表・ポリシー・証明エンベロープの各 JSON と、各場面（正常・改ざん・失効・期限・時刻・依存・ポリシー）の期待値。
期待値は、場面の作り方（何を壊したか）から決める。Sigil の検証の実装は、ここでは再実装しない（判定表 decide だけ、決定 3.1 の文面から別に書く）。
使い方: tools/gen_vectors.py [出力先]   （引数なしなら sigil/forgetest/vectors.sigil に書く。`--check` で、書かずに、いまのファイルと一致するかだけを確かめる）
"""
import hashlib
import json
import os
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

PREFIX = b"sigil-forge-attest-v1\n"
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
T = 1780000000          # 試験の基準の UTC 秒（2026-05-28）
DAY = 86400
YEAR = 365 * DAY

V = {"Verified": 1, "Unsigned": 2, "UnverifiedDependency": 3, "ExpiredKey": 4, "InvalidSignature": 5, "RevokedKey": 6, "PolicyError": 7}
PASS, PASS_WARN, BLOCK = 0, 1, 2


def canon(obj):
    """正規化 JSON: キーを辞書順に、空白なし。"""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Key:
    def __init__(self, label, scope, status="active", nb=T - YEAR, na=T + YEAR):
        d = int.from_bytes(hashlib.sha256(("forge-attest-test-key:" + label).encode()).digest(), "big") % (N - 1) + 1
        self.d = d
        self.priv = ec.derive_private_key(d, ec.SECP256R1())
        self.pub = self.priv.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        self.key_id = hashlib.sha256(self.pub).hexdigest()[:32]
        self.scope, self.status, self.nb, self.na = scope, status, nb, na

    def sign(self, msg):
        return self.priv.sign(msg, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)).hex()

    def entry(self):
        return {"key_id": self.key_id, "public_key": self.pub.hex(), "scope": self.scope, "not_before": self.nb, "not_after": self.na, "status": self.status}


CI = Key("ci", "ci-build")
REL = Key("release", "release", "verify_only")
POL = Key("policy", "policy-sign", "active", T - 2 * YEAR, T + 2 * YEAR)
OLD = Key("old", "release", "verify_only", T - 3 * YEAR, T - YEAR)
LEAKED = Key("leaked", "ci-build")
GONE = Key("gone", "ci-build")
STRANGER = Key("stranger", "ci-build")

ARTIFACT = b"artifact-bytes-1"
ART_SHA = sha(ARTIFACT)
DEP1 = {"name": "sigil-hourglass-time", "source": "goodnasubi/sigil-hourglass-time", "pin": "a" * 40, "sha256": sha(b"dep-1")}
DEP2 = {"name": "std-fixture", "source": "goodnasubi/sigil", "pin": "v1.2.3", "sha256": sha(b"dep-2")}


def payload(**kw):
    p = {
        "artifact_kind": "native-binary", "artifact_name": "sigil", "artifact_version": "1.2.3", "artifact_sha256": ART_SHA,
        "built_at": "2026-05-27T12:00:00Z", "source_repo": "goodnasubi/sigil", "source_commit": "b" * 40,
        "dependencies": [dict(DEP1), dict(DEP2)],
    }
    p.update(kw)
    return p


def envelope(p, key, msg=None, **over):
    msg = (PREFIX + canon(p)) if msg is None else msg
    e = {"version": "v1", "alg": "ecdsa-p256-sha256", "key_id": key.key_id, "payload": p, "signature": key.sign(msg)}
    e.update(over)
    return e


def pretty(obj):
    """正規化していない（インデントつき）の JSON。署名の対象は正規化したペイロードなので、これでも検証できなければならない。"""
    return json.dumps(obj, indent=2, sort_keys=False).encode()


def bundle(ks, **over):
    b = {"version": "v1", "keys": [k.entry() for k in ks]}
    b.update(over)
    return canon(b)


def revocations(revs, signer, tamper=False, prefix=PREFIX):
    p = {"revocations": revs}
    e = {"version": "v1", "alg": "ecdsa-p256-sha256", "key_id": signer.key_id, "payload": p, "signature": signer.sign(prefix + canon(p))}
    if tamper:
        p2 = {"revocations": revs + [{"key_id": "c" * 32, "revoked_at": 1, "reason": "x"}]}
        e["payload"] = p2
    return canon(e)


def rev(key, reason="key compromised"):
    return {"key_id": key.key_id, "revoked_at": T - 100, "reason": reason}


LOCK = canon({"version": "v1", "entries": [{"name": DEP1["name"], "sha256": DEP1["sha256"]}, {"name": DEP2["name"], "sha256": DEP2["sha256"]}]})
ALLOW = canon({"version": "v1", "entries": [
    {"name": DEP1["name"], "source_prefix": "goodnasubi/sigil-hourglass-time", "pins": ["a" * 40, "c" * 40]},
    {"name": DEP2["name"], "source_prefix": "goodnasubi", "pins": ["v1.2.3"]},
]})
MEASURED = "%s:%s,%s:%s" % (DEP1["name"], DEP1["sha256"], DEP2["name"], DEP2["sha256"])

B_ALL = [CI, REL, POL, OLD, LEAKED]
BUNDLE = bundle(B_ALL)
R0 = revocations([], POL)
R1 = revocations([rev(LEAKED, 'say "hi" \\ done'), rev(GONE)], POL)
IV = (T, T + 1)

DOCS = []


def doc(b):
    if b is None:
        return "-"
    h = b.hex()
    if h not in DOCS:
        DOCS.append(h)
    return str(DOCS.index(h))


def decide(verdict, mode_warn):
    if verdict in ("Verified",):
        return PASS
    if verdict in ("InvalidSignature", "RevokedKey", "PolicyError"):
        return BLOCK
    return PASS_WARN if mode_warn else BLOCK


CASES = []


def case(name, env, expect, reason, sha_actual=ART_SHA, bund=BUNDLE, revs=R0, iv=IV, lock=LOCK, allow=ALLOW, measured=MEASURED, pol=None, warn_active=False, warn_expired=False):
    ivs = "-|-" if iv is None else "%d|%d" % iv
    line = "|".join([doc(env), sha_actual, doc(bund), doc(revs), ivs, doc(lock), doc(allow), measured or "-", doc(pol), str(V[expect]), str(reason), str(decide(expect, warn_active)), "1" if warn_expired else "0"])
    CASES.append((name, line))


def pol_enforce():
    return canon({"version": "v1", "mode": "enforce"})


def pol_warn(declared, expires, reason="migration"):
    return canon({"version": "v1", "mode": "warn", "declared_at": declared, "expires_at": expires, "reason": reason})


P = payload()
E = lambda p, k, **kw: pretty(envelope(p, k, **kw))

# 正常
case("verified ci key (pretty-printed envelope)", E(P, CI), "Verified", 0)
case("verified verify_only release key", E(P, REL), "Verified", 0)
case("verified canonical envelope", canon(envelope(P, CI)), "Verified", 0)
case("verified empty dependencies", E(payload(dependencies=[]), CI), "Verified", 0, lock=canon({"version": "v1", "entries": []}), allow=canon({"version": "v1", "entries": []}), measured=None)
# 証明なし
case("unsigned", None, "Unsigned", 0)
# 改ざん・署名
case("payload tampered (version)", E(payload(artifact_version="9.9.9"), CI, signature=envelope(P, CI)["signature"]), "InvalidSignature", 31)
sig = envelope(P, CI)["signature"]
flipped = sig[:-1] + ("0" if sig[-1] != "0" else "1")
case("signature last nibble flipped", E(P, CI, signature=flipped), "InvalidSignature", 31)
case("signature not DER", E(P, CI, signature="00" * 64), "InvalidSignature", 31)
case("artifact digest mismatch", E(P, CI), "InvalidSignature", 32, sha_actual=sha(b"other-artifact"))
case("unknown signer key", E(P, STRANGER), "InvalidSignature", 30)
case("signed with other key id", E(P, CI, key_id=REL.key_id), "InvalidSignature", 31)
# ドメイン分離
case("domain separation: no prefix", pretty(envelope(P, CI, msg=canon(P))), "InvalidSignature", 31)
case("domain separation: other protocol prefix", pretty(envelope(P, CI, msg=b"TLS 1.3, server CertificateVerify\x00" + canon(P))), "InvalidSignature", 31)
case("domain separation: prefix v2", pretty(envelope(P, CI, msg=b"sigil-forge-attest-v2\n" + canon(P))), "InvalidSignature", 31)
# 失効
case("revoked key (in bundle)", E(P, LEAKED), "RevokedKey", 60, revs=R1)
case("revoked key (removed from bundle)", E(P, GONE), "RevokedKey", 60, revs=R1)
case("revocation list does not affect other keys", E(P, CI), "Verified", 0, revs=R1)
# 期限（UTC 誤差区間）
case("expired key", E(P, OLD), "ExpiredKey", 40)
case("interval straddles not_after", E(P, CI), "ExpiredKey", 40, iv=(CI.na - 1, CI.na + 1))
case("interval upper == not_after", E(P, CI), "Verified", 0, iv=(CI.na - 5, CI.na))
case("interval lower == not_before", E(P, CI), "Verified", 0, iv=(CI.nb, CI.nb + 3))
case("interval lower == not_before - 1", E(P, CI), "ExpiredKey", 40, iv=(CI.nb - 1, CI.nb + 3))
case("interval upper == not_after + 1", E(P, CI), "ExpiredKey", 40, iv=(CI.na - 5, CI.na + 1))
# 用途
case("policy-sign key cannot sign artifacts", E(P, POL), "InvalidSignature", 33)
# 時刻・信頼束・失効一覧
case("time unavailable", E(P, CI), "PolicyError", 13, iv=None)
bad_bundle = bundle(B_ALL, keys=[dict(CI.entry(), key_id="0" * 32)] + [k.entry() for k in [REL, POL]])
case("trust bundle key_id mismatch", E(P, CI), "PolicyError", 12, bund=bad_bundle)
case("trust bundle duplicate key_id", E(P, CI), "PolicyError", 12, bund=bundle([CI, CI, REL, POL]))
case("trust bundle unknown field", E(P, CI), "PolicyError", 12, bund=bundle(B_ALL, extra=1))
case("revocations signed by non policy-sign key", E(P, CI), "PolicyError", 14, revs=revocations([], CI))
case("revocations tampered", E(P, CI), "PolicyError", 14, revs=revocations([rev(LEAKED)], POL, tamper=True))
case("revocations without prefix", E(P, CI), "PolicyError", 14, revs=revocations([], POL, prefix=b""))
case("revocation signer outside its validity window", E(P, CI), "PolicyError", 14, iv=(T + 3 * YEAR, T + 3 * YEAR + 1))
case("revocations not JSON", E(P, CI), "PolicyError", 14, revs=b"not json")
# 証明の構文
bad_env = lambda **kw: canon(dict(envelope(P, CI), **kw))
case("envelope extra field", bad_env(extra="x"), "InvalidSignature", 24)
e_missing = envelope(P, CI)
del e_missing["signature"]
case("envelope missing signature", canon(e_missing), "InvalidSignature", 24)
p_extra = dict(P, extra="x")
case("payload extra field", pretty(envelope(p_extra, CI)), "InvalidSignature", 24)
p_missing = dict(P)
del p_missing["source_repo"]
case("payload missing field", pretty(envelope(p_missing, CI)), "InvalidSignature", 24)
case("unknown version", bad_env(version="v2"), "InvalidSignature", 23)
case("unknown alg", bad_env(alg="ed25519"), "InvalidSignature", 23)
case("key_id uppercase", bad_env(key_id=CI.key_id.upper()), "InvalidSignature", 25)
case("artifact_sha256 wrong length", pretty(envelope(payload(artifact_sha256="ab" * 31), CI)), "InvalidSignature", 25)
case("source_commit wrong length", pretty(envelope(payload(source_commit="b" * 39), CI)), "InvalidSignature", 25)
case("built_at with fraction", pretty(envelope(payload(built_at="2026-05-27T12:00:00.5Z"), CI)), "InvalidSignature", 25)
case("built_at invalid date", pretty(envelope(payload(built_at="2026-02-30T12:00:00Z"), CI)), "InvalidSignature", 25)
case("signature too long", bad_env(signature="ab" * 73), "InvalidSignature", 25)
case("signature odd length", bad_env(signature="abc"), "InvalidSignature", 25)
case("envelope not JSON", b"{not json", "InvalidSignature", 22)
case("duplicate dependency name", pretty(envelope(payload(dependencies=[dict(DEP1), dict(DEP1)]), CI)), "InvalidSignature", 25)
case("payload type error", pretty(envelope(payload(artifact_name=7), CI)), "InvalidSignature", 24)
# 依存
case("dependency not in allowlist", E(payload(dependencies=[dict(DEP1, name="evil")]), CI), "UnverifiedDependency", 51, lock=canon({"version": "v1", "entries": [{"name": "evil", "sha256": DEP1["sha256"]}]}), measured="evil:" + DEP1["sha256"])
case("dependency source org-evil (prefix boundary)", E(payload(dependencies=[dict(DEP2, source="goodnasubi-evil/sigil")]), CI), "UnverifiedDependency", 51, lock=canon({"version": "v1", "entries": [{"name": DEP2["name"], "sha256": DEP2["sha256"]}]}), measured="%s:%s" % (DEP2["name"], DEP2["sha256"]))
case("dependency pin not allowed", E(payload(dependencies=[dict(DEP1, pin="d" * 40)]), CI), "UnverifiedDependency", 51, lock=canon({"version": "v1", "entries": [{"name": DEP1["name"], "sha256": DEP1["sha256"]}]}), measured="%s:%s" % (DEP1["name"], DEP1["sha256"]))
case("dependency not in lock table", E(P, CI), "UnverifiedDependency", 52, lock=canon({"version": "v1", "entries": [{"name": DEP2["name"], "sha256": DEP2["sha256"]}]}))
case("lock hash differs from attested", E(P, CI), "UnverifiedDependency", 53, lock=canon({"version": "v1", "entries": [{"name": DEP1["name"], "sha256": sha(b"other")}, {"name": DEP2["name"], "sha256": DEP2["sha256"]}]}))
case("measured hash differs", E(P, CI), "UnverifiedDependency", 54, measured="%s:%s,%s:%s" % (DEP1["name"], sha(b"tampered"), DEP2["name"], DEP2["sha256"]))
case("measured missing", E(P, CI), "UnverifiedDependency", 54, measured="%s:%s" % (DEP2["name"], DEP2["sha256"]))
case("lock entry not declared in attestation", E(payload(dependencies=[dict(DEP1)]), CI), "UnverifiedDependency", 55, measured="%s:%s" % (DEP1["name"], DEP1["sha256"]))
case("measured dependency absent from attestation and lock", E(payload(dependencies=[]), CI), "UnverifiedDependency", 56, lock=canon({"version": "v1", "entries": []}), allow=canon({"version": "v1", "entries": []}), measured="evil:" + sha(b"x"))
case("measured dependency duplicated with a conflicting hash", E(P, CI), "UnverifiedDependency", 57, measured=MEASURED + ",%s:%s" % (DEP1["name"], sha(b"tampered")))
case("measured dependency duplicated (conflicting hash listed first)", E(P, CI), "UnverifiedDependency", 54, measured="%s:%s,%s:%s,%s:%s" % (DEP1["name"], sha(b"tampered"), DEP1["name"], DEP1["sha256"], DEP2["name"], DEP2["sha256"]))
case("measured dependency duplicated with the same hash", E(P, CI), "UnverifiedDependency", 57, measured=MEASURED + ",%s:%s" % (DEP2["name"], DEP2["sha256"]))
case("allowlist malformed", E(P, CI), "PolicyError", 15, allow=b"[]")
case("lock malformed", E(P, CI), "PolicyError", 15, lock=canon({"version": "v1", "entries": [{"name": "x"}]}))
# ポリシー（enforce / warn）
W_DECL, W_EXP = T - DAY, T + DAY
warn = pol_warn(W_DECL, W_EXP)
case("explicit enforce: unsigned blocks", None, "Unsigned", 0, pol=pol_enforce())
case("warn: unsigned passes with warning", None, "Unsigned", 0, pol=warn, warn_active=True)
case("expired key with malformed allowlist is a policy error", E(P, OLD), "PolicyError", 15, allow=b"[]")
case("expired key with malformed lock is a policy error", E(P, OLD), "PolicyError", 15, lock=canon({"version": "v1", "entries": [{"name": "x"}]}))
case("warn: expired key with malformed allowlist still blocks", E(P, OLD), "PolicyError", 15, allow=b"[]", pol=warn, warn_active=True)
case("warn: expired key with malformed lock still blocks", E(P, OLD), "PolicyError", 15, lock=canon({"version": "v1", "entries": [{"name": "x"}]}), pol=warn, warn_active=True)
case("warn: expired key passes with warning", E(P, OLD), "ExpiredKey", 40, pol=warn, warn_active=True)
case("warn: unverified dependency passes with warning", E(P, CI), "UnverifiedDependency", 54, pol=warn, warn_active=True, measured=None)
case("warn: verified passes", E(P, CI), "Verified", 0, pol=warn, warn_active=True)
case("warn: invalid signature still blocks", pretty(envelope(P, CI, signature=flipped)), "InvalidSignature", 31, pol=warn, warn_active=True)
case("warn: revoked key still blocks", E(P, LEAKED), "RevokedKey", 60, revs=R1, pol=warn, warn_active=True)
case("unsigned with malformed revocations is a policy error", None, "PolicyError", 14, revs=b"not json")
case("unsigned with malformed trust bundle is a policy error", None, "PolicyError", 12, bund=bad_bundle)
case("unsigned with time unavailable is a policy error", None, "PolicyError", 13, iv=None)
case("unsigned with malformed allowlist is a policy error", None, "PolicyError", 15, allow=b"[]")
case("unsigned with malformed lock is a policy error", None, "PolicyError", 15, lock=canon({"version": "v1", "entries": [{"name": "x"}]}))
case("warn: unsigned with malformed allowlist still blocks", None, "PolicyError", 15, allow=b"[]", pol=warn, warn_active=True)
case("warn: unsigned with malformed lock still blocks", None, "PolicyError", 15, lock=canon({"version": "v1", "entries": [{"name": "x"}]}), pol=warn, warn_active=True)
case("warn: unsigned with malformed revocations still blocks", None, "PolicyError", 14, revs=b"not json", pol=warn, warn_active=True)
case("warn: unsigned with malformed trust bundle still blocks", None, "PolicyError", 12, bund=bad_bundle, pol=warn, warn_active=True)
case("warn: policy error still blocks", E(P, CI), "PolicyError", 12, bund=bad_bundle, pol=warn, warn_active=True)
case("warn expires: upper == expires_at becomes enforce", None, "Unsigned", 0, pol=warn, iv=(W_EXP - 1, W_EXP), warn_expired=True)
case("warn active: upper == expires_at - 1", None, "Unsigned", 0, pol=warn, iv=(W_EXP - 5, W_EXP - 1), warn_active=True)
case("warn expired long ago", None, "Unsigned", 0, pol=warn, iv=(W_EXP + 100 * DAY, W_EXP + 100 * DAY + 1), warn_expired=True)
case("warn with time unavailable becomes enforce", None, "PolicyError", 13, pol=warn, iv=None)
case("warn declared in the future is not active", None, "Unsigned", 0, pol=pol_warn(T + 10 * DAY, T + 20 * DAY))
case("warn active when lower == declared_at", None, "Unsigned", 0, pol=pol_warn(T, T + DAY), iv=(T, T + 1), warn_active=True)
case("warn inactive when lower == declared_at - 1", None, "Unsigned", 0, pol=pol_warn(T + 1, T + DAY), iv=(T, T + 1))
case("warn window exactly 90 days", None, "Unsigned", 0, pol=pol_warn(T, T + 90 * DAY), warn_active=True)
case("warn window 90 days + 1 s is a policy error", None, "PolicyError", 11, pol=pol_warn(T, T + 90 * DAY + 1))
case("warn missing reason is a policy error", None, "PolicyError", 11, pol=canon({"version": "v1", "mode": "warn", "declared_at": T, "expires_at": T + DAY}))
case("warn reason empty is a policy error", None, "PolicyError", 11, pol=pol_warn(T, T + DAY, reason=""))
case("warn expires before declared is a policy error", None, "PolicyError", 11, pol=pol_warn(T, T - 1))
case("unknown mode is a policy error", None, "PolicyError", 11, pol=canon({"version": "v1", "mode": "audit"}))
case("enforce with extra field is a policy error", None, "PolicyError", 11, pol=canon({"version": "v1", "mode": "enforce", "expires_at": 1}))
case("policy not JSON is a policy error", None, "PolicyError", 11, pol=b"warn")
CASES[:] = [c for c in CASES if c is not None]

# 署名 (r, s) の対（r, n - s）も、同じメッセージの有効な署名である（ECDSA の可鍛性。ADR 0064 決定 2 は low-S を要求しない）。
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
_r, _s = decode_dss_signature(bytes.fromhex(CI.sign(PREFIX + canon(P))))
TWIN_DER = encode_dss_signature(_r, N - _s)

# その他の固定値（正規化・署名の対象・署名・key_id・暦）
MISC = [
    canon(P).hex(),                                             # 0: 正規化済みペイロード
    (PREFIX + canon(P)).hex(),                                  # 1: 署名の対象バイト列
    CI.sign(PREFIX + canon(P)),                                 # 2: CI 鍵の署名（RFC 6979）
    CI.pub.hex(),                                               # 3: CI 鍵の公開鍵
    CI.key_id,                                                  # 4: CI 鍵の key_id
    "%064x" % CI.d,                                             # 5: CI 鍵の秘密のスカラー
    canon(envelope(P, CI)).hex(),                               # 6: 正規化したエンベロープ
    canon({"revocations": [rev(LEAKED, 'say "hi" \\ done'), rev(GONE)]}).hex(),     # 7: 失効一覧の正規化済みペイロード
    json.dumps([d for d in [DEP1]]).encode().hex(),             # 8: 予備
    TWIN_DER.hex(),                                             # 9: CI 鍵の署名の (r, n - s) 版（high-S。ADR 0064 は low-S を要求しない）
]
# 暦: (文字列, Unix 秒 または -1)
DATES = [
    ("1970-01-01T00:00:00Z", 0), ("2026-05-27T12:00:00Z", 1779883200), ("2000-02-29T00:00:00Z", 951782400), ("2024-02-29T23:59:59Z", 1709251199),
    ("2099-12-31T23:59:59Z", 4102444799), ("2100-01-01T00:00:00Z", -1), ("1969-12-31T23:59:59Z", -1), ("2023-02-29T00:00:00Z", -1),
    ("2026-13-01T00:00:00Z", -1), ("2026-05-27T24:00:00Z", -1), ("2026-05-27T12:60:00Z", -1), ("2026-05-27T12:00:60Z", -1),
    ("2026-05-27T12:00:00+00:00", -1), ("2026-05-27T12:00:00.0Z", -1), ("2026-05-27t12:00:00Z", -1), ("2026-05-27 12:00:00Z", -1),
]
import calendar, datetime
for s, v in DATES:
    if v >= 0:
        assert calendar.timegm(datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").timetuple()) == v, (s, v)


def lit(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def render():
    out = []
    out.append("// 固定ベクタ（手で編集しない）。`tools/gen_vectors.py` が、Sigil の実装とは独立に（Python の hashlib・cryptography で）計算して書く。")
    out.append("// doc(i): 文書（JSON）の hex。case_line(i): 場面（`|` 区切り）。misc(i): 正規化・署名などの固定値。date_row(i): 暦（文字列と Unix 秒。-1 は不正）。")
    out.append("")
    out.append("module forgetest.vectors")
    out.append("  targets server")
    out.append("  trust none")
    out.append("")

    def fn(name, sig, intent, arms, default):
        out.append("pub fn %s(%s) -> String" % (name, sig))
        out.append('  intent "%s"' % intent)
        out.append("  requires none")
        out.append("  ensures none")
        out.append("  effects none")
        out.append("{")
        out.append("  return match i {")
        for i, a in enumerate(arms):
            out.append("    %d => %s," % (i, lit(a)))
        out.append("    _ => %s," % lit(default))
        out.append("  };")
        out.append("}")
        out.append("")

    fn("doc", "i: Int", "文書 i の hex（範囲外は空）", DOCS, "")
    fn("case_line", "i: Int", "場面 i（範囲外は空）", [c[1] for c in CASES], "")
    fn("case_name", "i: Int", "場面 i の名前（報告用）", [c[0] for c in CASES], "")
    fn("misc", "i: Int", "固定値 i（hex）", MISC, "")
    fn("date_row", "i: Int", "暦 i（`文字列|Unix 秒`。範囲外は空）", ["%s|%d" % d for d in DATES], "")
    out.append("pub fn case_count() -> Int")
    out.append('  intent "場面の数"')
    out.append("  requires none")
    out.append("  ensures none")
    out.append("  effects none")
    out.append("{")
    out.append("  return %d;" % len(CASES))
    out.append("}")
    out.append("")
    out.append("pub fn date_count() -> Int")
    out.append('  intent "暦の行の数"')
    out.append("  requires none")
    out.append("  ensures none")
    out.append("  effects none")
    out.append("{")
    out.append("  return %d;" % len(DATES))
    out.append("}")
    return "\n".join(out) + "\n"


def main():
    args = [a for a in sys.argv[1:] if a != "--check"]
    check = "--check" in sys.argv[1:]
    here = os.path.dirname(os.path.abspath(__file__))
    dest = args[0] if args else os.path.join(here, "..", "sigil", "forgetest", "vectors.sigil")
    text = render()
    if check:
        cur = open(dest, encoding="utf-8").read() if os.path.exists(dest) else ""
        if cur != text:
            print("固定ベクタが生成器の出力と違う: %s" % dest)
            sys.exit(1)
        print("固定ベクタは生成器の出力と一致（場面 %d 件・文書 %d 件）" % (len(CASES), len(DOCS)))
        return
    open(dest, "w", encoding="utf-8").write(text)
    print("書いた: %s（場面 %d 件・文書 %d 件）" % (dest, len(CASES), len(DOCS)))


main()

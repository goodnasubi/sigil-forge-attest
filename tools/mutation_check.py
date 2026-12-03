#!/usr/bin/env python3
"""変異試験（試験の検出力の確認）。実装の 1 か所を意図的に壊した複製で、試験が落ちる（0 以外を返す）ことを確かめる。
壊した複製でも試験が 0 を返したら、その変異を検出できていない（試験が弱い）ので失敗にする。
変異ごとの試験は、ネイティブ出力（Linux x86-64 で cc がある場合）で動かす。上限（件数・サイズ）に関する変異は `run`（上限の試験 group6 を含む全部）、
それ以外は `run_core`（group6 を除く。大きな入力を作らないので速い）。複数の変異を並列に動かす。
使い方: tools/mutation_check.py <sigil の実行ファイル>
"""
import concurrent.futures
import os
import platform
import shutil
import subprocess
import sys
import tempfile

# (ファイル, 元の記述, 壊した記述, 守っている規則)。規則が「[上限]」で始まる変異は run（group6 を含む）で試す。
MUTATIONS = [
    ("forge/envelope.sigil", "if items.len() > max_dependencies() {", "if items.len() >= max_dependencies() {", "[上限] 依存 1,024 件まで"),
    ("forge/envelope.sigil", "if data.byte_len() > limit {", "if data.byte_len() > limit + 1 {", "[上限] 入力サイズの上限（証明 256 KiB・信頼束/失効一覧/表 512 KiB）"),
    ("forge/envelope.sigil", "if version != \"v1\" || alg != \"ecdsa-p256-sha256\" {", "if version != \"v1\" {", "未知の署名方式を拒否する"),
    ("forge/envelope.sigil", "if version != \"v1\" || alg != \"ecdsa-p256-sha256\" {", "if alg != \"ecdsa-p256-sha256\" {", "未知の版を拒否する"),
    ("forge/envelope.sigil", "put_member(&mut out, &\"artifact_sha256\", &p.artifact_sha256, false);", "put_member(&mut out, &\"artifact_sha257\", &p.artifact_sha256, false);", "正規化のキー名"),
    ("forge/envelope.sigil", "return concat(&lit(&context_prefix()), &canonical_payload(&p));", "return concat(&canonical_payload(&p), &lit(&context_prefix()));", "ドメイン分離の文脈接頭辞は対象の前に付ける"),
    ("forge/envelope.sigil", "if commit.byte_len() != 40 ||", "if commit.byte_len() != 41 ||", "source_commit は hex 40 文字"),
    ("forge/envelope.sigil", "if prev.name == d.name {", "if false && prev.name == d.name {", "依存名の重複を拒否する"),
    ("forge/envelope.sigil", "if !keys_exactly(&f, &\"version,alg,key_id,payload,signature\") {", "if false {", "未知または余剰のフィールドを拒否する（証明）"),
    ("forge/envelope.sigil", "if !keys_exactly(&f, &\"artifact_kind,artifact_name,artifact_version,artifact_sha256,built_at,source_repo,source_commit,dependencies\") {", "if false {", "未知または余剰のフィールドを拒否する（ペイロード）"),
    ("forge/envelope.sigil", "if sig.byte_len() > 144 ||", "if sig.byte_len() > 146 ||", "署名は hex 144 文字まで"),
    ("forge/codec.sigil", "if d > days_in_month(y, mo) {", "if false {", "暦の日数の検査"),
    ("forge/codec.sigil", "y < 1970 || y > 2099", "y < 1970 || y > 2100", "UTC の範囲（2100-01-01 未満）"),
    ("forge/codec.sigil", "y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)", "y % 4 == 0 && (y % 100 == 0 || y % 400 == 0)", "うるう年の判定"),
    ("forge/codec.sigil", "if c >= 48 && c <= 57 {\n    return c - 48;\n  }\n  if c >= 97", "if c >= 48 && c <= 58 {\n    return c - 48;\n  }\n  if c >= 97", "hex の文字（10 進の範囲）"),
    ("forge/codec.sigil", "if c == 34 || c == 92 {", "if c == 34 {", "正規化 JSON の \\ のエスケープ"),
    ("forge/sign.sigil", "digest.slice(0, 16)", "digest.slice(0, 15)", "key_id は SHA-256 の先頭 16 バイト"),
    ("forge/keys.sigil", "return not_before <= iv.lower_secs && iv.upper_secs <= not_after;", "return not_before < iv.lower_secs && iv.upper_secs <= not_after;", "有効期間の下端の境界（not_before <= 下端）"),
    ("forge/keys.sigil", "return not_before <= iv.lower_secs && iv.upper_secs <= not_after;", "return not_before <= iv.lower_secs && iv.upper_secs < not_after;", "有効期間の上端の境界（上端 <= not_after）"),
    ("forge/keys.sigil", "return not_before <= iv.lower_secs && iv.upper_secs <= not_after;", "return not_before <= iv.upper_secs && iv.lower_secs <= not_after;", "区間の全体が収まる（またぐ区間は有効としない）"),
    ("forge/keys.sigil", "if key_id_of(&pk) != key_id {", "if false && key_id_of(&pk) != key_id {", "key_id は公開鍵と一致する"),
    ("forge/keys.sigil", "if prev.key_id == e.key_id {\n            return Err(TrustError.BadKey);", "if false && prev.key_id == e.key_id {\n            return Err(TrustError.BadKey);", "信頼束の key_id の重複を拒否する"),
    ("forge/keys.sigil", "if items.len() > max_bundle_keys() {", "if items.len() >= max_bundle_keys() {", "[上限] 信頼束は 256 鍵まで"),
    ("forge/keys.sigil", "if items.len() > max_revocations() {", "if items.len() >= max_revocations() {", "[上限] 失効一覧は 1,024 件まで"),
    ("forge/keys.sigil", "if lower_secs < 0 || lower_secs > upper_secs {", "if lower_secs < 0 || lower_secs >= upper_secs {", "区間は 下端 <= 上端"),
    ("forge/keys.sigil", "if signer.scope != \"policy-sign\" ||", "if false ||", "失効一覧の署名者は policy-sign の鍵だけ"),
    ("forge/keys.sigil", "!within(&iv, signer.not_before, signer.not_after) {\n    return Err(TrustError.BadSignature);", "false {\n    return Err(TrustError.BadSignature);", "失効一覧の署名者の有効期間"),
    ("forge/keys.sigil", "if !verify_message(&signer.public_key, &msg, &sig) {", "if false && !verify_message(&signer.public_key, &msg, &sig) {", "失効一覧の署名を検証する（fail-closed）"),
    ("forge/keys.sigil", "let msg = concat(&lit(&context_prefix()), &canonical_revocations(&revs));", "let msg = concat(&canonical_revocations(&revs), &lit(&context_prefix()));", "失効一覧の署名もドメイン分離つき"),
    ("forge/deps.sigil", "return s.byte_len() == p.byte_len() || s.get(p.byte_len()).unwrap_or(0) == 47;", "return true;", "取得元の接頭辞はパスの区切りで比べる"),
    ("forge/deps.sigil", "if pin == d.pin {\n                  return true;", "if true {\n                  return true;", "ピン留め（コミット SHA・リリース版）の一致"),
    ("forge/deps.sigil", "if !is_allowed(&allow, &d) {", "if false {", "許可表にない依存を拒否する"),
    ("forge/deps.sigil", "if h != d.sha256 {\n              return Some(DepFailure { code: 3,", "if false {\n              return Some(DepFailure { code: 3,", "ロック表のハッシュと証明のハッシュの完全一致"),
    ("forge/deps.sigil", "if !declared(&deps, &e.name) {", "if false {", "ロック表にあって証明にない依存（宣言漏れ）を拒否する"),
    ("forge/deps.sigil", "if measured_count(&measured, &e.name) > 1 {", "if measured_count(&measured, &e.name) > 2 {", "同じ名前の実測が複数あれば拒否する"),
    ("forge/deps.sigil", "if h != d.sha256 {\n              return Some(DepFailure { code: 4,", "if false {\n              return Some(DepFailure { code: 4,", "実測のハッシュと証明のハッシュの完全一致"),
    ("forge/policy.sigil", "if iv.upper_secs < p.expires_at {", "if iv.upper_secs <= p.expires_at {", "warn の期限（上端が期限に達したら enforce）"),
    ("forge/policy.sigil", "expires_at - declared_at > max_warn_window_secs()", "expires_at - declared_at >= max_warn_window_secs()", "warn は 90 日ちょうどまで"),
    ("forge/policy.sigil", "Verdict.RevokedKey => {\n      return Action.Block;", "Verdict.RevokedKey => {\n      return Action.Pass;", "失効鍵は warn でも遮断する"),
    ("forge/policy.sigil", "Verdict.InvalidSignature => {\n      return Action.Block;", "Verdict.InvalidSignature => {\n      return Action.Pass;", "署名不正は warn でも遮断する"),
    ("forge/policy.sigil", "Verdict.PolicyError => {\n      return Action.Block;", "Verdict.PolicyError => {\n      return Action.Pass;", "ポリシーの不備は warn でも遮断する"),
    ("forge/policy.sigil", "    None => {\n      return (Mode.Enforce, false);\n    }\n    Some(iv) => {", "    None => {\n      return (Mode.Warn, false);\n    }\n    Some(iv) => {", "時刻を取得できないときは warn を有効にしない"),
    ("forge/policy.sigil", "if iv.lower_secs < p.declared_at {", "if iv.lower_secs < p.declared_at - 1 {", "warn は declared_at より前には有効にしない"),
    ("forge/deps.sigil", "if !declared(&deps, &e.name) {\n          return Some(DepFailure { code: 6,", "if false && !declared(&deps, &e.name) {\n          return Some(DepFailure { code: 6,", "実測した依存が証明にないものを拒否する"),
    ("forge/policy.sigil", "Mode.Warn => Action.PassWarn,", "Mode.Warn => Action.Pass,", "warn の通過は警告つき"),
    ("forge/verify.sigil", "if env.payload.artifact_sha256 != actual_sha256.clone() {", "if false {", "成果物のダイジェストの照合"),
    ("forge/verify.sigil", "if entry.scope != \"ci-build\" && entry.scope != \"release\" {", "if false {", "鍵の用途（成果物は ci-build・release の鍵だけ）"),
    ("forge/verify.sigil", "if !within(&iv, entry.not_before, entry.not_after) {", "if false && !within(&iv, entry.not_before, entry.not_after) {", "鍵の有効期間（ExpiredKey）"),
    ("forge/verify.sigil", "  let lock = parse_lock(&dep_lock)", "  if envelope.is_none() {\n    return Err(fail(Verdict.Unsigned, 0, \"\", \"\"));\n  }\n  let lock = parse_lock(&dep_lock)", "依存の表は証明の有無にかかわらず先に読む（壊れた表を Unsigned が隠さない）"),
    ("forge/verify.sigil", "if is_revoked(&revs, &env.key_id) {", "if false && is_revoked(&revs, &env.key_id) {", "失効鍵の署名は全件拒否する"),
    ("forge/verify.sigil", "if !verify_message(&entry.public_key, &signing_input(&env.payload), &env.signature) {", "if false && !verify_message(&entry.public_key, &signing_input(&env.payload), &env.signature) {", "署名の検証"),
    ("forge/verify.sigil", "Verdict.PolicyError, 13,", "Verdict.PolicyError, 99,", "時刻がなければ成功させない（PolicyError 13）"),
    ("forge/verify.sigil", "ok_or(fail(Verdict.InvalidSignature, 30,", "ok_or(fail(Verdict.InvalidSignature, 99,", "信頼束にない鍵は拒否する"),
    ("forge/verify.sigil", "ok_or(fail(Verdict.Unsigned, 0, \"\", \"\"))?;", "ok_or(fail(Verdict.PolicyError, 0, \"\", \"\"))?;", "証明がなければ Unsigned"),
    ("forge/verify.sigil", "  // 2. 信頼束・時刻・失効一覧・依存の表（", "  if envelope.is_none() {\n    return Err(fail(Verdict.Unsigned, 0, \"\", \"\"));\n  }\n  // 2. 信頼束・時刻・失効一覧・依存の表（", "証明がなくても、信頼束・時刻・失効一覧の検証を先に行う（fail-closed）"),
]

# 段 4（時刻の供給・メトリクス・gate・serve）の変異。(ファイル, 元の記述, 壊した記述, 守っている規則, 落ちるべき場面)。
# 段 4 の試験（tools/stage4_e2e.py）を評価器だけで、その場面について動かして、落ちる（0 以外を返す）ことを確かめる。
STAGE4_MUTATIONS = [
    ("forge/timesrc.sigil", "if bound > max_bound_ns() {", "if false {", "誤差の上限 500 ms を超える供給は使わない", "time_supply"),
    ("forge/timesrc.sigil", "if bound != (hi - lo + 1) / 2 {", "if false {", "bound_ns は区間の半幅と一致する", "time_supply"),
    ("forge/timesrc.sigil", "let upper = (hi + 999999999) / 1000000000;", "let upper = hi / 1000000000;", "上端は切り上げ（外向きの丸め）", "time_supply"),
    ("forge/timesrc.sigil", "wall_now <= iv.upper_secs + max_skew_secs()", "true", "古い供給の再利用を拒否する", "time_supply"),
    ("forge/timesrc.sigil", "iv.lower_secs - max_skew_secs() <= wall_now", "true", "未来の供給を拒否する", "time_supply"),
    ("forge/gate.sigil", "p == \".\" || p == \"..\"", "p == \".\"", "マニフェストのパスの .. を拒否する", "gate"),
    ("forge/gate.sigil", "if has_name(&out, &c.name) {", "if false {", "部品名の重複を拒否する", "gate"),
    ("forge/metrics.sigil", "  return \"other\";\n}\n\npub fn block_reason", "  return kind.clone();\n}\n\npub fn block_reason", "種別のラベルは固定の値に丸める（カーディナリティ）", "metrics"),
    ("forge/service.sigil", "&why), tables_ok(&ld));", "&why), true);", "表が読めないとき、準備の状態の本体も未完了にする（HTTP ステータスと一致）", "serve_tables"),
    ("forge/httpmini.sigil", "return host.as_bytes() == a || host.as_bytes() == b;", "return true;", "Host はループバックの名前とポートだけ受ける", "serve"),
]

# 段 5: members_ok（巨大な 1 オブジェクトの二乗時間を避ける線形の事前検査）の変異。ファジング試験の group4 で検出する。
STAGE5_MUTATIONS = [
    ("forge/envelope.sigil", "if top + 1 > max_members() {", "if top + 1 > max_members() + 1 {", "1 オブジェクトのメンバー数の上限（32）", "group4"),
    ("forge/envelope.sigil", "if c == 58 && depth > 0 {", "if c == 59 && depth > 0 {", "文字列の外の : を数える", "group4"),
    ("forge/envelope.sigil", "if depth >= 64 {", "if depth >= 63 {", "入れ子の深さの上限（64）", "group4"),
]


def run_stage5(sigil, root, m):
    f, a, b, why, entry = m
    with tempfile.TemporaryDirectory() as tmp:
        work = os.path.join(tmp, "sigil")
        shutil.copytree(root, work)
        p = os.path.join(work, f)
        s = open(p, encoding="utf-8").read()
        if a not in s:
            return (m, "MISSING")
        open(p, "w", encoding="utf-8").write(s.replace(a, b, 1))
        exe = os.path.join(tmp, "mut5_bin")
        if shutil.which("cc") is None or platform.system() != "Linux" or platform.machine() != "x86_64":
            r = subprocess.run([sigil, "run", "--root", ".", "forgetest/fuzztest.sigil", entry], cwd=work, capture_output=True, text=True, timeout=1200)
        else:
            r = subprocess.run([sigil, "build", "--root", ".", "forgetest/fuzztest.sigil", entry, "-o", exe], cwd=work, capture_output=True, text=True, timeout=600)
            if r.returncode != 0:
                return (m, "BUILD_ERR: " + (r.stdout + r.stderr)[-300:])
            try:
                r = subprocess.run([exe], cwd=work, capture_output=True, text=True, timeout=120)
            except subprocess.TimeoutExpired:
                return (m, "FAILED")
        out = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else "NO_OUTPUT"
        return (m, out)


def run_stage4(sigil, root, m):
    f, a, b, why, scenario = m
    with tempfile.TemporaryDirectory() as tmp:
        work = os.path.join(tmp, "sigil")
        shutil.copytree(root, work)
        p = os.path.join(work, f)
        s = open(p, encoding="utf-8").read()
        if a not in s:
            return (m, "MISSING")
        open(p, "w", encoding="utf-8").write(s.replace(a, b, 1))
        env = dict(os.environ, FORGE_SIG_ROOT=work)
        tool = os.path.join(os.path.dirname(os.path.abspath(__file__)), "stage4_e2e.py")
        r = subprocess.run([sys.executable, tool, sigil, "--no-native", "--only", scenario], env=env, capture_output=True, text=True, timeout=3000)
        if "Traceback" in r.stderr and "Fail" not in r.stderr and "check(" not in r.stderr:
            return (m, "BUILD_ERR: " + r.stderr[-300:])
        return (m, "0" if r.returncode == 0 else "FAILED")


def run_one(sigil, root, can_native, m):
    f, a, b, why = m
    with tempfile.TemporaryDirectory() as tmp:
        work = os.path.join(tmp, "sigil")
        shutil.copytree(root, work)
        p = os.path.join(work, f)
        s = open(p, encoding="utf-8").read()
        if a not in s:
            return (m, "MISSING")
        open(p, "w", encoding="utf-8").write(s.replace(a, b, 1))
        entry = "run" if why.startswith("[上限]") else "run_core"
        if can_native:
            exe = os.path.join(tmp, "mut_bin")
            r = subprocess.run([sigil, "build", "--root", ".", "forgetest/coretest.sigil", entry, "-o", exe], cwd=work, capture_output=True, text=True, timeout=600)
            if r.returncode != 0:
                return (m, "BUILD_ERR: " + (r.stdout + r.stderr)[-300:])
            r = subprocess.run([exe], cwd=work, capture_output=True, text=True, timeout=1500)
        else:
            r = subprocess.run([sigil, "run", "--root", ".", "forgetest/coretest.sigil", entry], cwd=work, capture_output=True, text=True, timeout=3000)
        out = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else "NO_OUTPUT"
        return (m, out)


def main():
    sigil = os.path.abspath(sys.argv[1])
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sigil")
    can_native = platform.system() == "Linux" and platform.machine() == "x86_64" and shutil.which("cc") is not None
    workers = int(os.environ.get("MUTATION_JOBS", "4"))
    survived, bad, applied = [], [], 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        for m, out in ex.map(lambda m: run_one(sigil, root, can_native, m), MUTATIONS):
            applied += 1
            if out == "MISSING":
                bad.append("変異の元の記述が見つからない（実装を変えたら tools/mutation_check.py も直す）: %s: %s" % (m[0], m[1]))
            elif out.startswith("BUILD_ERR") or out == "NO_OUTPUT":
                bad.append("変異の複製が動かない: %s: %s: %s" % (m[0], m[1], out))
            elif out == "0":
                survived.append((m[0], m[1], m[3]))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        for m, out in ex.map(lambda m: run_stage4(sigil, root, m), STAGE4_MUTATIONS):
            applied += 1
            if out == "MISSING":
                bad.append("段 4 の変異の元の記述が見つからない: %s: %s" % (m[0], m[1]))
            elif out.startswith("BUILD_ERR"):
                bad.append("段 4 の変異の複製が動かない: %s: %s: %s" % (m[0], m[1], out))
            elif out == "0":
                survived.append((m[0], m[1], m[3]))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        for m, out in ex.map(lambda m: run_stage5(sigil, root, m), STAGE5_MUTATIONS):
            applied += 1
            if out == "MISSING":
                bad.append("段 5 の変異の元の記述が見つからない: %s: %s" % (m[0], m[1]))
            elif out.startswith("BUILD_ERR") or out == "NO_OUTPUT":
                bad.append("段 5 の変異の複製が動かない: %s: %s: %s" % (m[0], m[1], out))
            elif out == "0":
                survived.append((m[0], m[1], m[3]))
    if bad:
        for x in bad:
            print(x)
        sys.exit(1)
    if survived:
        for f, a, why in survived:
            print("検出できなかった変異: %s: %s（%s）" % (f, a, why))
        sys.exit(1)
    print("変異試験: %d 件の変異のすべてで、試験が落ちた" % applied)


main()

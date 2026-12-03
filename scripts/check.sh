#!/usr/bin/env bash
# sigil-forge-attest の検査を 1 本で行う（ローカルと CI で同じ）。
#   1. SIGIL_COMMIT（Sigil 処理系の固定先）が 40 桁の 16 進数であること。
#   2. 処理系を固定先のコミットで用意する（SIGIL_BIN があればそれを使う。なければ SIGIL_SRC のチェックアウトを検証してビルドする）。
#   3. 整形（sigil fmt --check）・検査（sigil check）。
#   4. 固定ベクタが、Python の独立した生成器（tools/gen_vectors.py）の出力と一致すること。
#   5. 段 1 の試験（sigil/forgetest/coretest.sigil）を、評価器とネイティブ出力（Linux x86-64 で cc がある場合）の両方で実行し、どちらも 0（全部通った）であること。
#   6. 段 2 の実行試験（tools/cli_e2e.py）: 鍵保管・チャンク SHA-256・CLI を、評価器とネイティブ出力で通し、結果が一致すること。
#   7. 段 3 の模擬 CI・段階移行試験（tools/ci_stage3_e2e.py）: 実運用形式・CI 3 段階・隔離構成・warn→enforce・観測契約を、評価器とネイティブ出力で通し、結果が一致すること。
#   8. 段 4 の試験（tools/stage4_e2e.py）: 時刻の供給（fail-closed）・メトリクス・ready・gate・serve を、評価器とネイティブ出力で通し、結果が一致すること。
#   9. 段 5 の試験: 定数時間境界の確認（tools/ct_boundary_audit.py）と、ファジング・上限試験（sigil/forgetest/fuzztest.sigil。評価器とネイティブ出力のどちらも 0）。
#  10. 変異試験: 実装を意図的に壊したとき、試験が落ちること（試験の検出力の確認。tools/mutation_check.py）。
# 使い方: scripts/check.sh   （環境変数: SIGIL_BIN, SIGIL_SRC, CHECK_NATIVE=0 でネイティブを省く, CHECK_MUTATION=0 で変異試験を省く, CHECK_E2E=0 で段 2 の実行試験を省く, CHECK_STAGE3=0 で段 3 の試験を省く, CHECK_STAGE4=0 で段 4 の試験を省く, CHECK_STAGE5=0 で段 5 の試験を省く, CHECK_FUZZ_EVAL=0 でファジング試験の評価器実行（長い）を省く, CHECK_EVAL=0 で評価器の実行を省く）
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT=$(pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }

# 1. 固定先の検査
PIN=$(tr -d '[:space:]' < SIGIL_COMMIT)
[[ "$PIN" =~ ^[0-9a-f]{40}$ ]] || fail "SIGIL_COMMIT が 40 桁の 16 進数ではない: '$PIN'"
ok "SIGIL_COMMIT = $PIN"

# 2. 処理系
if [[ -n "${SIGIL_BIN:-}" ]]; then
  SIGIL="$SIGIL_BIN"
  echo "note: SIGIL_BIN を使う（固定先のコミットでのビルドは検証しない）" >&2
else
  SRC="${SIGIL_SRC:-$ROOT/../sigil}"
  [[ -d "$SRC/.git" || -f "$SRC/.git" ]] || fail "SIGIL_SRC ($SRC) に sigil のチェックアウトがない（git clone してから git checkout $PIN）"
  HEAD=$(git -C "$SRC" rev-parse HEAD)
  [[ "$HEAD" == "$PIN" ]] || fail "SIGIL_SRC の HEAD ($HEAD) が SIGIL_COMMIT ($PIN) と違う"
  [[ -z "$(git -C "$SRC" status --porcelain --untracked-files=no)" ]] || fail "SIGIL_SRC に未コミットの変更がある"
  (cd "$SRC" && cargo build --release --quiet) || fail "sigil のビルドに失敗した"
  SIGIL="$SRC/target/release/sigil"
fi
[[ -x "$SIGIL" ]] || fail "sigil の実行ファイルがない: $SIGIL"
ok "sigil: $SIGIL"

SIGIL_ROOT="$ROOT/sigil"
mapfile -t FILES < <(cd "$SIGIL_ROOT" && find . -name '*.sigil' | sed 's|^\./||' | sort)
[[ ${#FILES[@]} -gt 0 ]] || fail "sigil/ に .sigil がない"

# 3. 整形・検査
(cd "$SIGIL_ROOT" && "$SIGIL" fmt --check "${FILES[@]}" > "$TMP/fmt.log" 2>&1) || { cat "$TMP/fmt.log" >&2; fail "sigil fmt --check"; }
ok "fmt（${#FILES[@]} ファイル）"
(cd "$SIGIL_ROOT" && "$SIGIL" check --root . "${FILES[@]}" > "$TMP/check.log" 2>&1) || { cat "$TMP/check.log" >&2; fail "sigil check"; }
ok "check（${#FILES[@]} ファイル）"

# 4. 固定ベクタ
command -v python3 > /dev/null || fail "python3 がない（固定ベクタの検証に要る）"
python3 -c "import cryptography" 2> /dev/null || fail "cryptography がない（pip install cryptography==50.0.2。固定ベクタの独立計算に要る）"
python3 tools/gen_vectors.py --check > "$TMP/vec.log" 2>&1 || { cat "$TMP/vec.log" >&2; fail "固定ベクタが生成器の出力と違う（python3 tools/gen_vectors.py で作り直す）"; }
tail -n 1 "$TMP/vec.log" | sed 's/^/ok: /'

# 5. 試験
expect_eq() { # $1=名前 $2=実際 $3=期待
  [[ "$2" == "$3" ]] || fail "$1: 実際 '$2'、期待 '$3'（0 以外は、最初に落ちた「グループ × 10000 + 項目」）"
  ok "$1 = $3"
}
if [[ "${CHECK_EVAL:-1}" == "1" ]]; then
  OUT=$(cd "$SIGIL_ROOT" && timeout 1500 "$SIGIL" run --root . forgetest/coretest.sigil run 2>&1) || fail "段 1 の試験（評価器）が異常終了またはタイムアウト: $OUT"
  expect_eq "段 1 の試験（評価器）" "$OUT" 0
fi

NATIVE=${CHECK_NATIVE:-auto}
if [[ "$NATIVE" == "auto" ]]; then
  if [[ "$(uname -s)" == "Linux" && "$(uname -m)" == "x86_64" ]] && command -v cc > /dev/null; then NATIVE=1; else NATIVE=0; fi
fi
if [[ "$NATIVE" == "1" ]]; then
  EXE="$TMP/native_coretest"
  (cd "$SIGIL_ROOT" && "$SIGIL" build --root . forgetest/coretest.sigil run -o "$EXE" > "$TMP/build.log" 2>&1) || { cat "$TMP/build.log" >&2; fail "ネイティブ出力のビルド"; }
  expect_eq "段 1 の試験（ネイティブ）" "$(timeout 1500 "$EXE" 2>&1)" 0
else
  echo "note: ネイティブ出力の試験は省略した（Linux x86-64 と cc が要る）" >&2
fi

# 6. 段 2 の実行試験（鍵保管・チャンク SHA-256・CLI。ネイティブは Linux x86-64 で cc があるとき）
if [[ "${CHECK_E2E:-1}" == "1" ]]; then
  E2E_ARGS=()
  [[ "$NATIVE" == "1" ]] || E2E_ARGS+=(--no-native)
  python3 tools/cli_e2e.py "$SIGIL" "${E2E_ARGS[@]}" > "$TMP/e2e.log" 2>&1 || { cat "$TMP/e2e.log" >&2; fail "段 2 の実行試験"; }
  tail -n 1 "$TMP/e2e.log" | sed 's/^/ok: /'
fi

# 7. 段 3 の模擬 CI・段階移行試験（実運用形式・CI 3 段階・隔離構成・warn→enforce・観測契約）
if [[ "${CHECK_STAGE3:-1}" == "1" ]]; then
  S3_ARGS=()
  [[ "$NATIVE" == "1" ]] || S3_ARGS+=(--no-native)
  python3 tools/ci_stage3_e2e.py "$SIGIL" "${S3_ARGS[@]}" > "$TMP/stage3.log" 2>&1 || { cat "$TMP/stage3.log" >&2; fail "段 3 の模擬 CI・段階移行試験"; }
  tail -n 1 "$TMP/stage3.log" | sed 's/^/ok: /'
fi

# 8. 段 4 の試験（時刻の供給・メトリクス・ready・gate・serve。serve は 127.0.0.1 の空きポートで待ち受ける）
if [[ "${CHECK_STAGE4:-1}" == "1" ]]; then
  S4_ARGS=()
  [[ "$NATIVE" == "1" ]] || S4_ARGS+=(--no-native)
  python3 tools/stage4_e2e.py "$SIGIL" "${S4_ARGS[@]}" > "$TMP/stage4.log" 2>&1 || { cat "$TMP/stage4.log" >&2; fail "段 4 の試験"; }
  tail -n 1 "$TMP/stage4.log" | sed 's/^/ok: /'
fi

# 9. 段 5 の試験（公開前の検証: 定数時間境界・ファジング・上限）
if [[ "${CHECK_STAGE5:-1}" == "1" ]]; then
  python3 tools/ct_boundary_audit.py > "$TMP/ct.log" 2>&1 || { cat "$TMP/ct.log" >&2; fail "定数時間境界の確認"; }
  tail -n 1 "$TMP/ct.log" | sed 's/^/ok: /'
  if [[ "$NATIVE" == "1" ]]; then
    FZ="$TMP/native_fuzztest"
    (cd "$SIGIL_ROOT" && "$SIGIL" build --root . forgetest/fuzztest.sigil run -o "$FZ" > "$TMP/fzbuild.log" 2>&1) || { cat "$TMP/fzbuild.log" >&2; fail "ファジング試験のビルド"; }
    expect_eq "段 5 のファジング・上限試験（ネイティブ）" "$(timeout 900 "$FZ" 2>&1)" 0
  fi
  if [[ "${CHECK_EVAL:-1}" == "1" && "${CHECK_FUZZ_EVAL:-1}" == "1" ]]; then
    OUT=$(cd "$SIGIL_ROOT" && timeout 3600 "$SIGIL" run --root . forgetest/fuzztest.sigil run 2>&1) || fail "段 5 のファジング・上限試験（評価器）が異常終了またはタイムアウト: $OUT"
    expect_eq "段 5 のファジング・上限試験（評価器）" "$OUT" 0
  fi
fi

# 10. 変異試験
if [[ "${CHECK_MUTATION:-1}" == "1" ]]; then
  python3 tools/mutation_check.py "$SIGIL" > "$TMP/mut.log" 2>&1 || { cat "$TMP/mut.log" >&2; fail "変異試験（壊した実装で試験が落ちない）"; }
  tail -n 1 "$TMP/mut.log" | sed 's/^/ok: /'
fi

echo "ALL OK"

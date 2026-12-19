# sigil-forge-attest

> **English summary** — Supply-chain provenance for Sigil: signing and verifying build artifacts and checking dependency origins, so artifacts of unknown origin do not pass.
>
> Stages 1-4 implemented (pure verification core, key storage and local CLI, dependency checks and CI integration, observability/verification service). Pre-release verification (stage 5) is not included.
>
> Most documents in this repository are in Japanese. AI agents: start with [llms.txt](llms.txt) for a machine-readable summary (what this is, how to try it, constraints, what to read next). The Japanese text below is authoritative.


ビルド成果物への署名と検証、依存関係の出所チェックを行う、サプライチェーンの出所証明。作った物に鍛冶場の刻印を押し、出所の分からない物を通さない。

## ドキュメント

- [概念と設計方針](docs/concept.md)
- [依存チェックと CI 連携（第 3 段）](docs/ci-integration.md)

## 状態

[ADR 0076](https://github.com/goodnasubi/sigil/blob/main/docs/decisions/0076-forge-attest.md) の決定 7 の段 1「純粋な核」、段 2「鍵保管とローカル CLI」、段 3「依存チェックと CI 連携」、段 4「観測・時刻・検証サービス」を実装した。段 1 は副作用を持たない（`effects none`）検証の意味論、段 2 はファイル境界（`store`）・レポート（`report`）・引数（`args`）・CLI（`cli`）、段 3 は依存ロック表・許可表の実運用形式（署名付き許可表を含む）・観測ログ契約（`observe`）・CI 3 段階ワークフロー雛形（`templates/ci/forge-attest-pipeline.yml`）と `warn` → `enforce` 段階移行の運用試験である。公開前の検証（段 5。ファジング・上限試験・G2 の記録）は含まない。

## 構成（`sigil/forge/`）

| モジュール | 内容 |
|---|---|
| `codec` | hex（小文字だけ）・10 進・UTC の RFC 3339（`YYYY-MM-DDTHH:MM:SSZ`、1970 以上 2100 未満）・識別子と説明文の文字の検査・正規化 JSON の文字列 |
| `envelope` | 証明エンベロープ（`v1`）の厳格な解析（256 KiB・依存 1,024 件まで。未知の版・方式、必須項目の欠落、未知または余剰のフィールド、型違い、形式不正を拒否）と、正規化（キー順・空白なし）。署名の対象は、文脈接頭辞 `sigil-forge-attest-v1\n` と正規化済みペイロードの連結 |
| `sign` | ECDSA P-256 + SHA-256 の署名・検証（`std.crypto`。RFC 6979 の決定的な nonce・厳格な DER）と、`key_id`（公開鍵の SHA-256 の先頭 16 バイト） |
| `keys` | 信頼束（`trust-bundle.json`。512 KiB・256 鍵まで。`key_id` と公開鍵の一致・用途 `scope`・`active`/`verify_only`）、署名つき失効一覧（`revocations.json`。`policy-sign` の鍵の署名を検証し、読めない・検証できなければ検証器全体が fail-closed）、UTC 誤差区間の判定（`not_before <= 下端` かつ `上端 <= not_after`） |
| `deps` | 依存ロック表・許可表（各 512 KiB・1,024 件まで。実運用ロック表 `name/source/pin/sha256` と `policy-sign` 署名付き許可表を含む）と、依存の照合（許可表の名前・取得元の接頭辞・ピン留め、ロック表と実測のハッシュの完全一致、宣言漏れ） |
| `policy` | 検証結果 7 分類（`Verified`・`Unsigned`・`UnverifiedDependency`・`ExpiredKey`・`InvalidSignature`・`RevokedKey`・`PolicyError`）、ポリシー（既定 `enforce`。期限つき `warn` は最大 90 日で、期限を過ぎたら自動的に `enforce`。`warn` でも `InvalidSignature`・`RevokedKey`・`PolicyError` は遮断）、判定表 |
| `verify` | 成果物の検証の入口。結果（分類・理由・実効のモード・動作）を返す。判定の順序はファイル先頭に記す |
| `observe` | `sigil-argus-observe` 契約（ADR 0076 決定 4.2・ADR 0067 決定 2）に沿った NDJSON 観測ログの生成（1 行 64 KiB 以下、秘密非出力、`warn` 期限切れ時の自動 `enforce` 警告行を含む） |

細則（ADR に文面のない、段 1 で決めた点。レビューで確認してほしい）:

- 依存の項目は `name`・`source`（取得元の組織／リポジトリ）・`pin`（ピン留めのコミット SHA またはリリース版）・`sha256`。
- 識別子は英数字と `. _ / @ + : -` だけ、説明文は印字可能な ASCII だけ（正規化の曖昧さをなくす）。`built_at` は小数秒のない UTC。
- 信頼束は外から渡す信頼の起点で、署名しない。失効一覧は `policy-sign` の鍵で、成果物と同じ文脈接頭辞のもとで署名する（ペイロードの形で区別する）。
- 信頼束は 256 鍵まで、失効一覧は 1,024 件まで。
- 分類の割り当て: 証明の解析の失敗・未知の鍵・署名不一致・成果物のダイジェスト不一致・用途の不一致は `InvalidSignature`、信頼束・失効一覧・許可表・ロック表・ポリシー・時刻の不備は `PolicyError`（時刻が取れないときは成功させない）。
- 失効鍵の判定は、信頼束にあるかどうかにかかわらず、署名の検証より先に行う（作成時刻にかかわらず全件拒否）。
- ポリシーファイル（`policy.json`）の形は `forge/policy.sigil` の先頭に記す。

## 段 2: 鍵保管とローカル CLI（`sigil/forge/store`・`report`・`args`・`cli`）

```bash
forge-attest sign   --key K --trust-bundle B --revocations R --artifact A --out OUT --kind K --version V --built-at T --source-repo O/R --source-commit SHA [--name N] [--dep name,source,pin,sha256]... (--time-lower S --time-upper S | --clock-error SEC)
forge-attest verify --artifact A --trust-bundle B --revocations R --lock L --allowlist W [--attest F] [--policy P] [--measured name:sha256]... [--report FILE] (時刻の旗は sign と同じ)
forge-attest check-deps --lock L --allowlist W (--attest F | --dep name,source,pin,sha256...) [--measured name:sha256]... [--report FILE]
```

- 終了コード: `0` = `Verified`、または `warn` で通した（`pass_warn`）／`1` = 検証の失敗（遮断）／`2` = 入力・鍵の権限・時刻・引数の誤りなど実行できない場合（標準エラーに `forge-attest: …`、標準出力は空）。
- 標準出力は、構造化レポート JSON 1 行（キーは辞書順）。`--report FILE` にも同じ内容を排他的に作って書く（既存は上書きしない）。`check-deps` は、段 1 の許可表・ロック表・実測の照合をローカルで実行するだけで、署名は検証しない。
- 鍵: `Dir` で親を開き `follow_symlinks(false)` で開く（symlink の鍵・途中の symlink は拒否）。権限は `File::mode` で見て、下位 6 ビット（`0o077`）が 1 つでも立っていれば拒否する。鍵は **32 バイトの生のスカラー**だけ（PEM は未対応）。読んだ直後に `Secret` に移し、エラーは番号だけで、鍵の中身はログ・標準出力・標準エラー・証明に出さない。
- 成果物の SHA-256 は 64 KiB のチャンクで読みながら計算する（上限 4 GiB）。入力・出力ファイルも symlink を追わず、出力は排他的に作る。
- `--clock-error` は壁時計 ± 秒の区間を使う（時刻源の同期・健全性の確認は段 4）。`verify_only` の鍵・失効した鍵・有効期間外の鍵では署名しない。
- 実行試験（`tools/cli_e2e.py`）は、Python が独立に計算した期待値（hashlib・cryptography・os.chmod・os.symlink）で、鍵の権限（0o077）・symlink・不正な鍵・秘密の非漏洩・チャンクの SHA-256・sign と verify（改ざん検出を含む）・終了コードとレポート JSON・鍵のローテーション（重複期間・`verify_only`・失効・信頼束から外す）・時刻の旗・`check-deps`・引数の誤りを、評価器とネイティブ出力の両方で実行し、結果（終了コード・出力・作ったファイル）が一致することを確かめる。

## 段 3: 依存チェックと CI 連携（`docs/ci-integration.md`・`templates/`・`sigil/forge/observe`）

- 依存ロック表の実運用形式（`name`/`source`/`pin`/`sha256`）により、`check-deps` は `--dep` や `--attest` なしでビルド前依存チェックを実行でき、`--measured-file name path` で依存ファイルの実測 SHA-256 をチャンク計算できる。
- 許可表は平文管理形式と `policy-sign` 鍵による署名付き形式の両方を検証する（信頼束なしで署名付き許可表が渡された場合や署名不正・失効鍵・期限切れ鍵は fail-closed）。
- CI 3 段階（依存チェック → ビルド → 隔離署名 → 検証ゲート）のワークフロー雛形を `templates/ci/forge-attest-pipeline.yml` に、設定テンプレートを `templates/config/` に置く。PR ジョブへ署名鍵を渡さない隔離構成とする。
- `--observe-log FILE` により、`sigil-argus-observe` 契約（ADR 0076 決定 4.2・ADR 0067 決定 2）に沿った NDJSON 観測ログを出力する。
- 模擬 CI・段階移行試験（`tools/ci_stage3_e2e.py`）で、実運用形式、未署名・出所不明依存・ハッシュ不一致の検出、PR ジョブの鍵隔離、`warn` → `enforce` の段階 A〜C（期限切れ自動 `enforce` 化を含む）と観測出力を、評価器とネイティブ出力の両方で実行し結果が一致することを確かめる。

## 段 4: 観測・時刻・検証サービス（`sigil/forge/timesrc`・`metrics`・`ready`・`gate`・`httpmini`・`service`）

```bash
forge-attest ready --trust-bundle B --revocations R --time-supply S [--metrics-log F] [--report F]
forge-attest gate  --manifest M --root DIR --trust-bundle B --revocations R --lock L --allowlist W --time-supply S [--policy P] [--repo O/R] [--report F] [--observe-log F] [--metrics-log F]
forge-attest serve --root DIR --trust-bundle B --revocations R --lock L --allowlist W --time-supply S [--policy P] [--repo O/R] [--port N] [--port-file F] [--max-requests N]
```

- **時刻（sigil-hourglass-time。ADR 0074 決定 5）**: `--time-supply FILE` は、hourglass-time が書き出す供給の記録（JSON: `version "v1"`・`status "available"`・`lower_ns`・`upper_ns`・`bound_ns`）だけを時刻の源とする。同期していない（`status "unavailable"`）・誤差が 500 ms を超える・`bound_ns` が区間の半幅 `(upper-lower+1)/2` と合わない・値が範囲外・未知のキー・壊れた JSON・記録が壁時計から 300 秒を超えて離れている（古い記録の再利用）は、すべて fail-closed（終了コード 2、標準出力は空）。区間は外向きに丸める（下端は切り捨て、上端は切り上げ）。`sign`・`verify`・`check-deps`・`ready`・`gate`・`serve` が受け付け、他の時刻の旗（`--time-lower`/`--time-upper`/`--clock-error`）とは併用できない。`serve` は `--time-supply` が必須で、壁時計の旗は受けない。
- **観測（sigil-argus-observe。ADR 0067 決定 2・3）**: `--observe-log` の NDJSON（段 3）に加え、`--metrics-log FILE` で `forge_attest_verifications_total`（counter。ラベルは `artifact_kind`・`component`・`policy_mode`・`result` と、遮断のときの `reason`）・`forge_attest_trusted_keys_active`（gauge。`scope` ごと）を NDJSON（キーは辞書順・ラベルは 10 個以内）で出す。種別は固定の 7 値以外を `other` に潰してカーディナリティを抑える。鍵・パス・成果物の中身は出さない（試験で、秘密鍵のバイト・16 進・base64 がログ・メトリクス・レポート・標準出力に出ないことを確かめる）。
- **ready（起動と準備完了の分離）**: `ready` は、時刻・信頼束・失効一覧が使えるときだけ `ready`（終了コード 0）、それ以外は `started`（1。`reason` に `time`・`trust_bundle`・`revocations`）。`serve` は、起動（`/livez`、常に 200）と準備完了（`/readyz`、使えなければ 503）を分け、準備未完了のあいだ検証と読み直しは 503 で断る。ロック表・許可表・指定したポリシーが読めないときも準備未完了で、本体は `reason: "tables"`・`checks.tables: "unreadable"`（`/v1/status` は診断用で常に 200 だが、本体は同じ状態を示す。`ready` コマンドは表を持たないので `tables` は `not_checked`）。時刻が戻れば再起動なしで準備完了に戻る。
- **gate（sigil-orchestra の配備前ゲート）**: 配備マニフェスト（JSON。`{"version":"v1","components":[{"name","artifact","attest"[,"kind"][,"measured"]}]}`。256 KiB・256 部品まで。名前は識別子で重複不可。パスは `--root` からの相対で `/`・`.`・`..`・`\\` を含まない）の全部品を検証し、1 部品でも遮断なら `deny`（終了コード 1）、全部通れば `allow`（0）。マニフェストの不備・時刻なしは 2（判定しない）。成果物と証明は symlink を追わずに開く。
- **serve（ローカル検証照会サービス）**: `127.0.0.1` だけで待ち受ける（アドレスを指定する旗はない）。接続元がループバックでなければ読まずに閉じ、`Host` は `127.0.0.1:<ポート>`／`localhost:<ポート>` だけを受ける（403）。経路: `GET /livez`・`GET /readyz`・`GET /v1/status`・`POST /v1/verify`（本文は部品 1 つの JSON）・`POST /v1/reload`（信頼束等の読み直し。`key_reload` の観測ログ）・`GET /v1/metrics`。要求のヘッダは 8 KiB（431）・本文は 4 KiB（413）まで、`Transfer-Encoding`/`Expect`/`Upgrade` は 501、読み書きは 5 秒の上限。応答は `Connection: close`・`Cache-Control: no-store`・`X-Content-Type-Options: nosniff`。観測ログは標準出力に NDJSON で出す。`--port-file` に実際のポートを（排他的に）書く。`--max-requests N` で N 接続後に終了する（0 は無制限）。
- 試験（`tools/stage4_e2e.py`）は、時刻の供給の fail-closed の各場合・外向きの丸め・メトリクスの形と正規化と秘密の不在・ready の各状態・gate の allow／deny／不正マニフェスト／symlink・serve の全経路（Host 検査・大きさの上限・準備未完了の 503・復帰）を、評価器とネイティブ出力の両方で実行し、結果（終了コード・出力・生成ファイル・サービスの応答）が一致することを確かめる。変異試験にも段 4 の変異（誤差の上限・丸め・鮮度・パス・Host 検査・ラベルの丸め）を加えた。

### 細則（レビューで確かめてほしい取り決め）

- 供給の記録の形式（上記のキー）と、鮮度の許容 300 秒は、本リポジトリでの取り決め。hourglass-time 側の書き出しの形式が決まっていれば合わせる。
- 準備完了の判定は、時刻・信頼束・失効一覧が使えることだけ。`release` 鍵が 0 本でも `ready` だが、`forge_attest_trusted_keys_active{scope="release"}` が 0 になる（警報はこの値で張る）。
- サービスは直列（同時 1 接続）。メトリクスの `ts` は、時刻が使えるときは供給の上端（秒）、使えないときだけ壁時計。

## 段 5: 公開前の検証（`sigil/forgetest/fuzztest.sigil`・`tools/ct_boundary_audit.py`・`docs/g2-record.md`・`docs/g3-items.md`）

- **ファジング・上限試験**（`sigil/forgetest/fuzztest.sigil`、ADR 0076 決定 7）: 壊れた証明 JSON・巨大入力・不正な DER 署名・大量の依存表を、決定的な疑似乱数で作り、固まらない・落ちない・署名を迂回して `Verified` にならないことを確かめる。評価器とネイティブ出力で同じ結果（0）を要求する。`std` の `json.parse` はメンバー数に対して二乗時間なので、`forge.envelope.members_ok`（メンバー 32 個・深さ 64 まで）を事前に通す。
- **定数時間境界**（`tools/ct_boundary_audit.py`）: `std.crypto` の使用箇所と、秘密を扱う関数の本体を静的に確かめる（壊した複製 10 通りの検出つき）。`sigil test --ct` は署名を扱う関数では現在通らない（`docs/g2-record.md`）。
- **G2 の記録**（`docs/g2-record.md`）は、ADR 0076 の補足へ転記する本文。**G3 の提示項目**（`docs/g3-items.md`）は、鍵保管・CI 署名ジョブの隔離・`warn` 期限の運用・外部の透明性ログの要否を整理したもので、外部公開の判断は所有者の番（本 PR のマージ条件）。

## 検査

```bash
# sigil を固定先のコミットでチェックアウトしておく（SIGIL_COMMIT と同じコミット）。
git clone https://github.com/goodnasubi/sigil ../sigil
git -C ../sigil checkout "$(cat SIGIL_COMMIT)"
python3 -m pip install cryptography==50.0.2   # 固定ベクタの独立計算
scripts/check.sh            # SIGIL_SRC=<sigil のチェックアウト> で場所を変えられる
```

`scripts/check.sh` は、固定先の確認、整形・検査、固定ベクタの照合、試験（評価器とネイティブ）、段 2 の実行試験、段 3 の模擬 CI・段階移行試験、段 4 の試験、段 5 の試験（定数時間境界の静的確認・ファジング・上限。評価器は長いので `CHECK_FUZZ_EVAL=0` で省ける）、変異試験を行う。CI（`.github/workflows/ci.yml`）も同じスクリプトを実行する。

- **固定ベクタ**（`sigil/forgetest/vectors.sigil`）は、Sigil の実装とは独立に Python（`tools/gen_vectors.py`。hashlib と cryptography）が計算し、手で編集しない。正規化 JSON・署名の対象・署名（RFC 6979 の決定的な署名。Sigil の出力とバイト単位で一致する）・`key_id`・暦と、正常・改ざん・失効・期限・時刻・依存・ポリシーの各場面（99 件）を含む。`python3 tools/gen_vectors.py --check` で、コミットしたファイルが生成器の出力と一致することを確かめる。
- **試験**（`sigil/forgetest/coretest.sigil`）は、固定ベクタに加えて、入力サイズ・件数の上限の境界（証明 256 KiB・依存 1,024 件・信頼束 512 KiB/256 鍵・失効一覧 1,024 件・表 512 KiB/1,024 件）、検証結果 7 分類と 3 つの動作の網羅、判定表（7 分類 × `warn`・`enforce`）、`warn` の 90 日と期限切れの自動 `enforce`、UTC 誤差区間の境界、取得元の接頭辞の境界を確かめる。落ちたときは「グループ × 10000 + 項目」を返す。
- **変異試験**（`tools/mutation_check.py`）は、実装を意図的に壊して、そのたびに試験が落ちることを確かめる（試験の検出力）。

# 依存チェックと CI 連携（ADR 0076 決定 3・4・5・7 第 3 段）

`sigil-forge-attest` を各リポジトリの CI パイプラインへ接続し、依存の出所・完全性チェック、隔離ジョブでの署名、配布前の検証ゲートを運用するための実運用形式と手順を定める。

## 1. 実運用形式

### 1.1 依存ロック表（`dep-lock.json`）

ビルド前の `forge-attest check-deps` と配布前の `forge-attest verify` の両方で共通利用できる実運用形式（上限 512 KiB・1,024 件・依存名の重複禁止）。

```json
{
  "version": "v1",
  "entries": [
    {
      "name": "sigil-codec",
      "source": "goodnasubi/sigil",
      "pin": "v1.0.0",
      "sha256": "<小文字 hex 64 文字>"
    }
  ]
}
```

- `name`・`source`: 識別子（英数字と `. _ / @ + : -`、256 バイト以内）。
- `pin`: ピン留めのコミット SHA またはリリース版（同識別子、128 バイト以内）。
- `sha256`: 依存物の実測 SHA-256（小文字 hex 64 文字）。
- 段 1 の最小形式（`{"name","sha256"}`）も `verify` や `--dep` / `--attest` 併用時の `check-deps` では後方互換として受理する。`check-deps` で `--attest` も `--dep` も省略した場合は実運用形式（全項目に `name`・`source`・`pin`・`sha256`）を必須とする。

### 1.2 依存許可表（`dep-allowlist.json`）

上限 512 KiB・1,024 件・依存名の重複禁止・`pins` は 1〜64 件。次の 2 形式を受理する。

1. **平文管理形式**（リポジトリ管理・レビュー対象）:
   ```json
   {
     "version": "v1",
     "entries": [
       {
         "name": "sigil-codec",
         "source_prefix": "goodnasubi/sigil",
         "pins": ["v1.0.0"]
       }
     ]
   }
   ```
2. **署名付き形式**（`policy-sign` 鍵で署名された v1 エンベロープ）:
   ```json
   {
     "version": "v1",
     "alg": "ecdsa-p256-sha256",
     "key_id": "<公開鍵 SHA-256 先頭 16 バイトの hex 32 文字>",
     "payload": {
       "entries": [
         {
           "name": "sigil-codec",
           "pins": ["v1.0.0"],
           "source_prefix": "goodnasubi/sigil"
         }
       ]
     },
     "signature": "<厳格な DER 符号化 ECDSA P-256 署名の小文字 hex>"
   }
   ```
   - 署名対象は `sigil-forge-attest-v1\n` + 正規化済み `payload`（キー辞書順・空白なし）の連結。
   - 署名者が信頼束にあり、`scope == "policy-sign"`・未失効・UTC 誤差区間全体が有効期間内のときだけ受理する。`check-deps` で署名付き許可表を使うときは `--trust-bundle`・`--revocations`・時刻フラグを併せて渡す（未指定で署名付き許可表を渡した場合は fail-closed で `PolicyError`）。

### 1.3 ポリシーファイル（`policy.json`）

- 省略時の既定は `enforce`（fail-closed）。
- `enforce`: `{"version":"v1","mode":"enforce"}`
- 期限付き `warn`（移行期のみ、`declared_at` から最大 90 日先まで）:
  `{"version":"v1","mode":"warn","declared_at":<UTC秒>,"expires_at":<UTC秒>,"reason":"<理由>"}`
- 期限を過ぎた `warn` ポリシーは自動的に `enforce` へ切り替わり、`warn_expired: true` と観測ログの `WARN` を記録する。
- `warn` モードであっても、改ざん疑い（`InvalidSignature`）・失効鍵（`RevokedKey`）・基盤不備（`PolicyError`）は即座に遮断する。

## 2. CI 3 段階の構成と隔離原則

ワークフロー雛形は [`templates/ci/forge-attest-pipeline.yml`](../templates/ci/forge-attest-pipeline.yml) に置く。

| 段階 | ジョブ | コマンド | 鍵の扱い |
|---|---|---|---|
| 1. 依存チェック | `dep-check` | `forge-attest check-deps` | 署名鍵なし（`contents: read`） |
| （ビルド） | `build` | 各リポジトリのビルド | 署名鍵なし（`contents: read`） |
| 2. 隔離署名 | `sign-artifact` | `forge-attest sign` | **PR では実行しない**。保護ブランチ／タグの保護環境（`release-signing`）でのみ `0600` 一時ファイルとして扱い、署名直後に削除 |
| 3. 検証ゲート | `verify-gate` | `forge-attest verify` | 署名鍵なし（信頼束と失効一覧のみ） |

### 段階間の結果受け渡し

1. **終了コード**: `0`（`Verified` または期限内 `warn` 通過）、`1`（検証失敗・ポリシー遮断）、`2`（引数不正・鍵権限違反・ファイル不在・時刻不備等の実行エラー）。
2. **構造化レポート JSON**（標準出力 1 行および `--report FILE`）: `schema_version`, `command`, `artifact`, `result`, `action`, `policy_mode`, `warn_expired`, `reason`, `key_id`, `dependency_failures`, `verified_at`。
3. **観測 NDJSON**（`--observe-log FILE`、ADR 0076 決定 4.2・ADR 0067 決定 2 準拠）:
   - UTF-8・1 行 64 KiB 以下。
   - 必須フィールド: `ts`（UTC RFC 3339）, `component`（`"sigil-forge-attest"`）, `level`（`INFO` / `WARN` / `ERROR`）, `msg`。
   - `fields`: `event`（`dep_check` / `artifact_sign` / `artifact_verify`）, `result`, `policy_mode`, `artifact_kind`, `artifact_name`, `artifact_sha256`, `key_id`, `repo`, `dep_name`。
   - `warn_expired: true` のときは、`WARN` の自動 `enforce` 切り替え記録行に続けて本結果行を出力する。
   - 秘密鍵・`Secret` の中身・未検証の生バイト列・認証トークンは一切出力しない。

## 3. `warn` → `enforce` 段階移行の運用（決定 3.2）

1. **段階 A（棚卸し・観測）**: `dep-check` と `verify-gate` に期限付き `policy-warn.json`（最大 90 日）を適用し、未署名成果物・未登録依存・期限切れ鍵を観測 NDJSON（`WARN`）へ集約しながら許可表と署名経路を整備する。改ざん・失効鍵・表の不備はこの段階から遮断する。
2. **段階 B（重要経路の遮断）**: 保護ブランチ（`main`）とリリースタグには `policy-enforce.json`（または省略の既定 `enforce`）を適用して遮断し、開発 PR のみ期限付き `policy-warn.json` を残す。
3. **段階 C（全面遮断）**: 全ブランチ・配備経路を `enforce` に統一し、`policy-warn.json` を削除する。移行が遅れて `expires_at` を過ぎた場合も自動的に `enforce` へ切り替わり、無期限の放置を防ぐ。

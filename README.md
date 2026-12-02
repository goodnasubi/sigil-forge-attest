# sigil-forge-attest

ビルド成果物への署名と検証、依存関係の出所チェックを行う、サプライチェーンの出所証明。作った物に鍛冶場の刻印を押し、出所の分からない物を通さない。

## ドキュメント

- [概念と設計方針](docs/concept.md)

## 状態

[ADR 0076](https://github.com/goodnasubi/sigil/blob/main/docs/decisions/0076-forge-attest.md) の決定 7 の段 1「純粋な核」を実装した。副作用（ファイル・鍵の読み込み・時計・ネットワーク）を持たない（`effects none`）検証の意味論だけで、Sigil で書いている。鍵保管・ファイル境界・CLI（段 2）、依存チェックと CI 連携（段 3）、観測・時刻・検証サービス（段 4）、公開前の検証（段 5）は含まない。

## 構成（`sigil/forge/`）

| モジュール | 内容 |
|---|---|
| `codec` | hex（小文字だけ）・10 進・UTC の RFC 3339（`YYYY-MM-DDTHH:MM:SSZ`、1970 以上 2100 未満）・識別子と説明文の文字の検査・正規化 JSON の文字列 |
| `envelope` | 証明エンベロープ（`v1`）の厳格な解析（256 KiB・依存 1,024 件まで。未知の版・方式、必須項目の欠落、未知または余剰のフィールド、型違い、形式不正を拒否）と、正規化（キー順・空白なし）。署名の対象は、文脈接頭辞 `sigil-forge-attest-v1\n` と正規化済みペイロードの連結 |
| `sign` | ECDSA P-256 + SHA-256 の署名・検証（`std.crypto`。RFC 6979 の決定的な nonce・厳格な DER）と、`key_id`（公開鍵の SHA-256 の先頭 16 バイト） |
| `keys` | 信頼束（`trust-bundle.json`。512 KiB・256 鍵まで。`key_id` と公開鍵の一致・用途 `scope`・`active`/`verify_only`）、署名つき失効一覧（`revocations.json`。`policy-sign` の鍵の署名を検証し、読めない・検証できなければ検証器全体が fail-closed）、UTC 誤差区間の判定（`not_before <= 下端` かつ `上端 <= not_after`） |
| `deps` | 依存ロック表・許可表（各 512 KiB・1,024 件まで）と、依存の照合（許可表の名前・取得元の接頭辞（パスの区切りで比較）・ピン留め、ロック表と実測のハッシュの完全一致、宣言漏れ） |
| `policy` | 検証結果 7 分類（`Verified`・`Unsigned`・`UnverifiedDependency`・`ExpiredKey`・`InvalidSignature`・`RevokedKey`・`PolicyError`）、ポリシー（既定 `enforce`。期限つき `warn` は最大 90 日で、期限を過ぎたら自動的に `enforce`。`warn` でも `InvalidSignature`・`RevokedKey`・`PolicyError` は遮断）、判定表 |
| `verify` | 成果物の検証の入口。結果（分類・理由・実効のモード・動作）を返す。判定の順序はファイル先頭に記す |

細則（ADR に文面のない、段 1 で決めた点。レビューで確認してほしい）:

- 依存の項目は `name`・`source`（取得元の組織／リポジトリ）・`pin`（ピン留めのコミット SHA またはリリース版）・`sha256`。
- 識別子は英数字と `. _ / @ + : -` だけ、説明文は印字可能な ASCII だけ（正規化の曖昧さをなくす）。`built_at` は小数秒のない UTC。
- 信頼束は外から渡す信頼の起点で、署名しない。失効一覧は `policy-sign` の鍵で、成果物と同じ文脈接頭辞のもとで署名する（ペイロードの形で区別する）。
- 信頼束は 256 鍵まで、失効一覧は 1,024 件まで。
- 分類の割り当て: 証明の解析の失敗・未知の鍵・署名不一致・成果物のダイジェスト不一致・用途の不一致は `InvalidSignature`、信頼束・失効一覧・許可表・ロック表・ポリシー・時刻の不備は `PolicyError`（時刻が取れないときは成功させない）。
- 失効鍵の判定は、信頼束にあるかどうかにかかわらず、署名の検証より先に行う（作成時刻にかかわらず全件拒否）。
- ポリシーファイル（`policy.json`）の形は `forge/policy.sigil` の先頭に記す。

## 検査

```bash
# sigil を固定先のコミットでチェックアウトしておく（SIGIL_COMMIT と同じコミット）。
git clone https://github.com/goodnasubi/sigil ../sigil
git -C ../sigil checkout "$(cat SIGIL_COMMIT)"
python3 -m pip install cryptography==50.0.2   # 固定ベクタの独立計算
scripts/check.sh            # SIGIL_SRC=<sigil のチェックアウト> で場所を変えられる
```

`scripts/check.sh` は、固定先の確認、整形・検査、固定ベクタの照合、試験（評価器とネイティブ）、変異試験を行う。CI（`.github/workflows/ci.yml`）も同じスクリプトを実行する。

- **固定ベクタ**（`sigil/forgetest/vectors.sigil`）は、Sigil の実装とは独立に Python（`tools/gen_vectors.py`。hashlib と cryptography）が計算し、手で編集しない。正規化 JSON・署名の対象・署名（RFC 6979 の決定的な署名。Sigil の出力とバイト単位で一致する）・`key_id`・暦と、正常・改ざん・失効・期限・時刻・依存・ポリシーの各場面（99 件）を含む。`python3 tools/gen_vectors.py --check` で、コミットしたファイルが生成器の出力と一致することを確かめる。
- **試験**（`sigil/forgetest/coretest.sigil`）は、固定ベクタに加えて、入力サイズ・件数の上限の境界（証明 256 KiB・依存 1,024 件・信頼束 512 KiB/256 鍵・失効一覧 1,024 件・表 512 KiB/1,024 件）、検証結果 7 分類と 3 つの動作の網羅、判定表（7 分類 × `warn`・`enforce`）、`warn` の 90 日と期限切れの自動 `enforce`、UTC 誤差区間の境界、取得元の接頭辞の境界を確かめる。落ちたときは「グループ × 10000 + 項目」を返す。
- **変異試験**（`tools/mutation_check.py`）は、実装を意図的に壊して、そのたびに試験が落ちることを確かめる（試験の検出力）。

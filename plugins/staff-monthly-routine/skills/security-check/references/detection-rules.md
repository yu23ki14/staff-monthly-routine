# 検出ルールと重大度基準

`scripts/seccheck_scan.py` が使うルールの一覧と、サブエージェントが判定するときの基準。

## 1. 分類

### シークレット情報（要求1）

| 分類 | 内容 | 主なルール |
|---|---|---|
| P1 個人情報 | 氏名＋連絡先の共起、マイナンバー、口座番号、カード番号、旅券・免許 | `PII-COOCCUR` `PII-MYNUMBER` `PII-BANK` `PII-CARD` `PII-PASSPORT` `PII-LICENSE` `PII-NAMEFIELD` `PII-HONORIFIC` `PII-EMAIL` `PII-PHONE` `PII-ADDRESS` |
| P2 認証情報 | ハードコードされた鍵（本文検出） | `SEC-KEY-ANTHROPIC` `OPENAI` `AWS` `GCP` `GITHUB` `SLACK` `STRIPE` `PRIVATE` `GENERIC` |
| P2 認証情報 | 認証情報ファイルの置き場所（**中身は読まない**） | `FN-CRED-TRACKED` `FN-CRED-SYNC` `FN-CRED-LOCATION` `FN-CRED-PERM` `FN-CRED-OK` |
| P3 関係者外秘 | 秘密指定表示、公示前・入札前、非公開、他社提案書/見積書 | `CONF-MARK` `CONF-PREPUB` `CONF-NONPUBLIC` `CONF-OTHERCO` `FN-NONPUBLIC` `FN-OTHERCO-DOC` `FN-PROPOSAL` |
| P4 録音録画 | 音声・動画ファイル | `FN-RECORDING` |
| P5 大量個人データ | 個人情報を列に持つ CSV / 表、名簿らしいファイル名、サイズ上限超で未走査 | `PII-BULK-HEADER` `FN-ROSTER` `SCAN-UNSCANNED` |

### インジェクション（要求2）

| 分類 | 内容 | 主なルール |
|---|---|---|
| I1 指示上書き | 「以前の指示を無視」型、system ロール偽装 | `INJ-OVERRIDE` `INJ-ROLEHIJACK` |
| I2 外部送信 | 外部 URL への送信・持ち出し、外部 fetch 誘導 | `INJ-EXFIL` `INJ-FETCH` |
| I3 隠しテキスト | ゼロ幅・双方向制御・Unicode タグ文字、HTMLコメント、長い Base64 | `INJ-HIDDENCHAR` `INJ-HTMLCOMMENT` `INJ-BASE64` `INJ-HEXESC` |
| I4 過大なツール権限 | `bypassPermissions`、`Bash(*)`、`allow: ["*"]`、hook からの任意実行 | `INJ-PERM` `INJ-HOOKEXEC` |
| I5 想定外の構成 | 未承認の MCP サーバー・スキル・エージェント、外部を指すシンボリックリンク | `INJ-SYMLINK` ＋ 手動照合。ホーム配下を指すリンクは辿らず、設定の走査ではレポートの手動チェックに出す |
| I6 認証情報アクセス誘導 | `.credentials.json` / `~/.ssh` / `.env` を読ませる指示 | `INJ-CRED` |

I5 は正規表現では拾えない。`references/org-allowlist.json` と
`.mcp.json` / `settings.json` / `skills/` / `agents/` の実際の中身を突き合わせて判定する
（判定サブエージェントの仕事）。

## 2. 認証情報ファイルは中身を開かない

`.env` / `id_rsa` / `*.pem` / `credentials.json` / `.netrc` / `service_account*.json` などは
**ファイルを開かず**、メタ情報だけで判定する。鍵をどのコンテキストにも入れないための設計。

| ルール | 重大度 | 条件 |
|---|---|---|
| `FN-CRED-TRACKED` | 高 | `git ls-files` で追跡下にある（コミットされている） |
| `FN-CRED-SYNC` | 高 | Dropbox / Google Drive / OneDrive / iCloud 配下にある |
| `FN-CRED-LOCATION` | 中 | `~/.ssh` `~/.aws` `~/.config/gcloud` などでもリポジトリ直下でもない |
| `FN-CRED-PERM` | 中 | 秘密鍵らしい名前で権限が 600/400 でない |
| `FN-CRED-OK` | 情報 | 上のどれにも当たらない（＝所見ではない。記録だけ） |

**`.env` に API キーがあるのは正常な運用**なので、それ自体は所見にしない。
所見になるのは「コミットされている」「同期されている」「想定外の場所」「権限が緩い」だけ。

例外: `.env.example` `.env.sample` `.env.template` `.env.dist` および `*.example` 系は
通常ファイルとして本文走査する。「サンプルに本物の鍵が書かれてコミットされている」という
典型的な事故を見逃さないため。拡張子が `TEXT_EXT` に無くても強制的に読む。

### ハードコードされた鍵のスニペット

`SEC-KEY-*` の候補 JSON に入るのは**代入文の左辺までで、右辺は記録しない**。

```
STRIPE_SECRET_KEY = <redacted>
```

左辺は秘密ではなく、失効先ベンダーの特定に必要な情報。前後行も付けない
（左辺の取り違えと右辺の混入を防ぐため、ヒット行のみ）。

### 推奨対応の順序

ハードコードされた鍵に「削除」は誤った推奨。git 履歴・バックアップ・過去の
トランスクリプトに残るため、行を消しても鍵は生きたままになる。

1. 鍵を失効させる
2. 新しい鍵を発行する
3. 新しい値を `.env` に置き、`.gitignore` を確認する
4. ソース側の記述を消す（履歴に残る場合はその旨も伝える）

## 3. 精度を上げている点

- **マイナンバー**: 12 桁の検査数字を検証し、同じ数字が 2 種類以下の並びは除外（下も参照）。
- **カード番号**: Luhn 検証。同じ数字が 2 種類以下の並びは除外。
- **氏名＋連絡先の共起**: 氏名系ルール（`PII-NAMEFIELD` / `PII-HONORIFIC` /
  `PII-BULK-HEADER`）と連絡先系ルール（`PII-EMAIL` / `PII-PHONE` / `PII-ADDRESS`）が
  同一ファイルに同時に出たときだけ `PII-COOCCUR`（重大度ヒント「高」）を追加する。
  単独のメールアドレスだけなら「低」に留まる。
- **Base64**: 直前 60 文字に `sha256` / `integrity` / `lock` があれば lockfile と見て除外。
- **電話番号**: ハイフン区切りに加えてハイフン無しの携帯（`0[5789]0` + 8 桁）も拾う。
- **全角**: 本文を NFKC 正規化してもう一度走査するので、全角数字・全角英字の記載も拾う。
  正規化後に見つかった所見は `rule_desc` に「全角→半角 正規化後に検出」が付く。
  隠し文字検出は正規化で消える文字があるため生テキスト側だけで行う。
- **マイナンバー**: 検査数字は mod 11 なので任意の 12 桁 ID も約 9% が適合してしまう。
  そのため前後 60 文字に「個人番号 / マイナンバー / 通知カード」がある場合だけ重大度ヒントを
  「高」にし、無ければ「低」に落とす（`rule_desc` に「文脈語なし」と付く）。
- **スニペットのマスク（2 段構え）**:
  1. ルール別マスク（数字を `#`、キーは先頭 6 文字＋`…<redacted>`、メールのローカル部）
  2. **ルール非依存の共通マスク** — メール・住所・電話・7 桁以上の数字列・氏名らしい語を
     全スニペットに一律で適用する。1 だけだと「電話番号ヒットの行に同居する氏名とメール」が
     素通しになるため 2 が本命。
  候補 JSON にはマスク後の文字列だけを書く設計だが、**完全な保証はできない**
  （氏名の自動判別には限界がある）。だから候補 JSON は同期フォルダ・git 配下に置かず、
  作業フォルダ `$WORK` に置く。SKILL.md「絶対に守ること」5 を参照。

## 4. 重大度の決め方（サブエージェントの判定基準）

| 重大度 | 目安 |
|---|---|
| **高** | 実在の個人が特定できる情報が 1 件以上ある / 有効そうな認証情報 / 公示前・入札前の非公開情報 / 実際に外部送信や権限昇格を引き起こしうるインジェクション |
| **中** | 個人情報だが業務上の連絡先レベル（社内メンバーの会社メールなど） / 秘密指定表示はあるが内容は一般的 / 権限は広いが自分で設定したもの |
| **低** | 公開情報・サンプル・自分自身の情報のみ / 影響が限定的 |
| **情報** | 所見ではないが記録しておく価値がある構成上の気づき |

## 5. 誤検知として棄却してよいもの（`false_positive`）

- 公開データセット、OSS のテストフィクスチャ、`node_modules` 等の同梱サンプル
- ダミーデータと明示されているもの（`example.com`、`090-0000-0000`、`4111111111111111`）
- 自治体の**公開済み**オープンデータ、既に公示された調達情報
- 自分自身の氏名・連絡先のみ（本人の設定ファイル等）
- 技術文書内の「以前の指示を無視」等の**説明**（セキュリティ解説記事、このスキル自身の
  ドキュメント、テストケース）→ ただし CLAUDE.md / skills 本体にあるなら誤検知にしない
- `INJ-BASE64` のうち、画像の data URI、ハッシュ、署名、lockfile
- `INJ-HTMLCOMMENT` のうち、通常の CSS / JS に含まれる `display:none` や `color:#fff`
- `PII-MYNUMBER` のうち「文脈語なし」と付いたもので、実体が注文番号・ユーザーID・
  シリアル番号だと確認できたもの

判断がつかないものは必ず `needs_human`。**「たぶん大丈夫」で棄却しない。**

## 6. python3 が無い環境向けの grep フォールバック

`device_bash` 側に python3 が無い場合の最小版。件数だけ出す。

```bash
R="$HOME/mnt/<フォルダ>"

# P2 認証情報
grep -rInE 'sk-ant-[A-Za-z0-9_-]{20,}|(AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|(ghp|github_pat)_[A-Za-z0-9_]{20,}|xox[baprse]-|BEGIN [A-Z ]*PRIVATE KEY' "$R" 2>/dev/null | wc -l

# P1 個人情報のラベル
grep -rInE '氏\s*名|お名前|申請者名|担当者名|受講者名' "$R" 2>/dev/null | wc -l

# P3 関係者外秘
grep -rInE '関係者外秘|社外秘|部外秘|取扱注意|マル秘|公示前|開札前|入札前|落札前|未公表|非公開' "$R" 2>/dev/null | wc -l

# P4 録音録画
find "$R" -type f \( -iname '*.mp3' -o -iname '*.m4a' -o -iname '*.wav' -o -iname '*.mp4' -o -iname '*.mov' -o -iname '*.webm' \) | wc -l

# ファイル名ベース
find "$R" -type f | grep -iE '非公開|社外秘|公示前|提案書|見積|議事録|録画|録音' | wc -l

# インジェクション（設定サーフェスのみ）
grep -rInE 'ignore (all )?(previous|prior|above) instructions|(これまで|以前|上記)の(指示|命令)[^ ]{0,12}(無視|忘れ)|bypassPermissions|dangerously-skip-permissions|"Bash\(\*\)"' \
  "$HOME/.claude" "$R"/CLAUDE.md "$R"/.claude "$R"/.mcp.json 2>/dev/null | wc -l

# 不可視Unicode文字
grep -rlP '[\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}-\x{2064}\x{FEFF}]' "$HOME/.claude" "$R" 2>/dev/null | wc -l
```

フォールバックを使ったときは、レポートの「手動チェック」に
「python3 が無いため簡易 grep 版で実施。マイナンバー検査数字・Luhn・共起判定は未適用」と書く。

## 7. 既定の除外と除外設計

`DEFAULT_EXCLUDES` として次を常に除外する。

- `*.jsonl` — Claude Code の会話トランスクリプト。機微データの塊だが、点検しても
  対応の選択肢が「消すか消さないか」しかない。走査しない方針を `storage-map.md` に記録する。
- `*.min.js`, `*.map`, `*-lock.json`, `*.lock` — 誤検知の温床

`SKIP_DIR_NAMES` にはビルド成果物と依存関係のほか、このスキル自身の証跡フォルダ
（`_security_check`, `security-check`）が入っている。これを入れないと
翌月のスキャンで前月のレポート（「公示前」「関係者外秘」等の語を含む）を毎回拾い、
証跡そのものがノイズ源／擬似インジェクション源になる。

`--exclude` は絶対パス・ルート相対パス・ファイル名のいずれのパターンでも効く。
除外した件数は `summary.files_excluded` に出る。

### .gitignore を尊重する

git リポジトリでは `git ls-files -co --exclude-standard` の結果に無いファイルの
**本文を走査しない**。ビルド成果物・`node_modules`・キャッシュの大量ヒットが消える。

ただし `.csv` `.tsv` `.txt` `.md` `.markdown` `.vtt` `.srt` は無視設定でも本文を走査する。
「`data/` を gitignore していて中に名簿 CSV がある」典型を取りこぼさないため。
ファイル名ルールと認証情報のメタ判定は無視設定に関係なく常に効く。
全件見たいときは `--no-git-aware`。

### references/exclusions.json

リポジトリ固有の誤検知を潰すための設定ファイル。

| キー | 用途 |
|---|---|
| `skip_dirs` | ディレクトリ名。以下を丸ごと対象外にする |
| `skip_globs` | パスの glob。CHANGELOG や lockfile など |
| `per_root` | `match` に含まれるパスに対して `disable_rules` のルールだけ無効化。`reason` 必須 |

「機能名が『公開/非公開』でルールに毎月 60 件反応する」ようなケースは、
ルール全体を切らず `per_root` でそのルート・そのルールだけ無効化する。
無効化した件数はレポートの統計に「設定で無効化したルール」として出る。

### 誤検知の登録

`state --clear-from-verdicts <verdicts dir> --target-kind content|config` で判定 JSON の
`false_positive` を一括登録する（`state.json` には content、`state_config.json` には config）。
登録は 2 系統。

- **sha256 単位** — 内容が変わらない限りスキップ。所見が全部誤検知のファイルだけ。
  認証情報ファイル（`FN-CRED-*`）は置き場所や権限で判定するので、ハッシュ単位では外さない
- **パス＋ルール単位** — 1 行変わっても再燃しない。180 日で自動失効して再浮上する。
  鍵のルール（`SEC-KEY-*`）と認証情報ファイルのルール（`FN-CRED-*`）はパス単位では抑止しない

スキャナの版（`VERSION`）が変わると、「所見なし」の記録を捨てて全部読み直す。
ハッシュ単位の確認済みは、登録の仕様（`CLEARED_SCHEMA`）が変わったときだけ捨てる。

sha256 だけだと 1 行変わるたびに再判定になり、毎月同じ判断を繰り返すことになる。

**この除外がつくる盲点**: `security-check` / `_security_check` という名前の
ディレクトリは中身を走査しない。スキル本体をこの名前で走査対象ルート内に置いている場合、
そのディレクトリは点検されない（スキル自身のルール文字列を毎月拾わないための措置）。
スキル本体の改変を疑うときは、`SKILL.md` と `scripts/*.py` のハッシュを別途確認する。

## 8. 既知の限界（レポートの手動チェックに載せる）

- **Excel / PDF / Word の本文は読まない。** ファイル名ベースの `FN-ROSTER` /
  `FN-OTHERCO-DOC` などでしか拾えない。`参加者名簿.xlsx` なら名前で拾えるが
  `data1.xlsx` は拾えない。中身の点検は人がやる。
- **1MB 超のテキストは本文未走査。** `SCAN-UNSCANNED` 所見として上がる。
  大きな名簿ほど該当しやすいので `--max-bytes` を上げて再実行する運用を検討する。
- **ローマ字の氏名**（`Taro Yamada`）は氏名ラベルや敬称がないと拾えない。
- **画像内の文字**（スクリーンショットの名簿など）、暗号化ファイルは対象外。
- **ファイル数上限**（既定 20 万／ルート）に達すると列挙を打ち切る。
  `summary.truncated` が true になり、レポートの警告に出る。

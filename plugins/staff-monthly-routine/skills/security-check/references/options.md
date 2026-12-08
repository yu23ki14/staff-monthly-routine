# オプション・設定リファレンス

`SKILL.md` は手順書、こちらは全オプションの一覧。運用担当（cron を書く人、組織の除外ルールを
決める人）向け。組織の投稿先・連絡先は、プラグインの設定ファイル（SKILL.md §0.5）で決める。

会話で頼めばオプションは自動で選ばれる。手で書く必要があるのは cron とセットアップのときだけ。

## 会話での言い方 → 使われるオプション

| こう言う | 何が起きるか |
|---|---|
| セキュリティチェックをやって | 通常実行（差分スキャン） |
| 全件走査でやって | `--full` |
| `~/personal` は見ないで | `state --exclude-root`（恒久） |
| `~/codes` だけ見て | `--root` でそのルートだけ |
| `.claude-work` だけ点検して | `--config-dir` |
| 大きいファイルも中身まで見て | `--max-bytes` を引き上げ |
| gitignore されてるのも全部見て | `--no-git-aware` |
| どこにも投稿しないで | レポートのみ生成 |
| この誤検知を今後スキップして | `state --clear-from-verdicts --target-kind content\|config` |

## seccheck_scan.py discover

走査せず、何をどこまで見るかを決める。

| オプション | 既定 | 説明 |
|---|---|---|
| `--state PATH` | — | 走査モード・承認済み／除外／既知ルートを読む |
| `--config-dir PATH` | 自動検出 | 点検する設定ディレクトリ（複数可）。省略時は `$CLAUDE_CONFIG_DIR`・`~/.claude`・`~/.claude-*` 全部 |
| `--only-current-config-dir` | off | 起動中プロファイルのみ（複数アカウントを見ない旧挙動） |
| `--root PATH` | — | 候補の自動収集をやめてこのルートだけ（複数可） |
| `--no-known-roots` | off | `state.known_roots` を候補に含めない |
| `--org-allowlist PATH` | `../references/org-allowlist.json` | 承認済み組織 UUID |
| `--assume-scheduled` | off | スケジューラー実行として扱う。`scan_mode` 未設定なら `blocked` |
| `--env cowork\|claude_code` | 自動判定 | 環境を上書き |
| `--max-depth N` | 6 | サブディレクトリの `CLAUDE.md` / `.mcp.json` を探す深さ |

出力で必ず見るキー: `blocked` / `warnings`（全部レポートへ）/ `root_selection` /
`content_roots[].org_match` / `content_roots[].needs_access` / `config_dirs` /
`access_request_candidates`。

## seccheck_scan.py secrets / config

2つは同じオプション。標準出力は統計のみ（候補の本文は出ない）。

| オプション | 既定 | 説明 |
|---|---|---|
| `--root PATH` | **必須** | 走査ルート（複数可） |
| `--out PATH` | cwd | 候補 JSON の出力先。同期フォルダ・git 配下に置かない |
| `--state PATH` | — | 差分スキャン用。所見が残っているファイルは毎回再走査される |
| `--full` | off | 差分を無視して全件走査 |
| `--exclude GLOB` | — | 除外パターン（複数可）。絶対／ルート相対／ファイル名のどれでも当たる |
| `--exclusions PATH` | `../references/exclusions.json` | 除外設定 |
| `--no-git-aware` | off | `.gitignore` を無視して全ファイルの本文を走査（重い） |
| `--max-bytes N` | 1048576 | 本文を読む上限。超過分は `SCAN-UNSCANNED` 所見に |
| `--max-files N` | 200000 | 1ルートの最大ファイル数。到達すると `truncated: true` |

常に除外: `*.jsonl` `*.min.js` `*.map` 各種 lockfile、ビルド成果物・依存関係ディレクトリ、
このスキル自身の証跡フォルダ。`.gitignore` 対象でも `.csv .tsv .txt .md .markdown .vtt .srt`
は本文走査する。

認証情報ファイル（`.env` `id_rsa` `*.pem` `credentials.json` など）は**中身を読まない**。
`.env.example` 系は例外で通常走査。

## seccheck_scan.py state

| オプション | 説明 |
|---|---|
| `--state PATH` | **必須** |
| `--set-mode auto\|approve` | 走査モードを記録。未設定だと走査しない |
| `--set-by NAME` | 誰が設定したか（監査用） |
| `--approve-root PATH` | 走査を承認（複数可） |
| `--exclude-root PATH` | 恒久除外。オートモードでも効く |
| `--unexclude-root PATH` | 除外の解除 |
| `--revoke-root PATH` | 承認の取り消し |
| `--remember-root PATH` | 既知ルートとして記録（次回、未接続でも候補に出る） |
| `--forget-root PATH` | 既知ルート／承認済みから外す（消えたフォルダの掃除） |
| `--clear-from-verdicts DIR` | 判定 JSON の `false_positive` を一括登録。**毎月これを回す**。`--target-kind` が必須。所見が全部誤検知のファイルだけを丸ごとスキップ対象にする。`SEC-KEY-*` と `FN-CRED-*` はパス単位では抑止しない |
| `--target-kind content\|config` | `--clear-from-verdicts` で読む判定を絞る（必須）。`state.json` には content、`state_config.json` には config |
| `--clear-hash SHA256` | 1件だけ手で登録（`--verdict` `--reason` を添えられる） |

誤検知の登録は 2 系統。sha256 単位（内容が変わらない限りスキップ）とパス＋ルール単位
（1行変わっても再燃しない。180 日で自動失効）。

### state.json のキー

`scan_mode` / `scan_mode_set_at` / `scan_mode_set_by` / `approved_roots` / `excluded_roots` /
`known_roots` / `files`（差分台帳）/ `cleared`（sha256）/ `cleared_paths`（パス→ルール）/
`history`（直近24回）/ `scanner_version`（走査した版。変わると `files` を捨てて全部読み直す）/ `cleared_schema`（`cleared` の登録の仕様。変わると `cleared` を捨てる）

## build_report.py

| オプション | 既定 | 説明 |
|---|---|---|
| `--discover PATH` | **必須** | `discover` の出力 |
| `--out PATH` | **必須** | レポート出力先 |
| `--secrets PATH` / `--config PATH` | — | 各走査の統計 JSON |
| `--verdicts DIR` | — | 判定 JSON のディレクトリ。空だと「未判定」警告 |
| `--state PATH` | — | 差分状態（履歴表示用） |
| `--period LABEL` | 実行時の年月 | 「2026年08月」の形。要約のタイトルにも |
| `--operator NAME` | （記入） | 実施者 |
| `--account-label TEXT` | — | アカウント表示名。**未検証の値**として扱われる |
| `--path-note TEXT` | — | パスの読み替え補足（複数可）。レポート冒頭に出る。Cowork の `~/mnt/...` と端末側の実パスの対応はここに書く |
| `--summary-dir DIR` | — | 要約（`title.txt` / `summary.md`）の出力先。旧名 `--slack-dir` も受け付ける |
| `--contact TEXT` | — | 要約の「組織のセキュリティ担当」を設定の `security_contact` で置き換える |
| `--slack-chunk-chars N` | — | 使っていない。既存のコマンドを壊さないよう、渡されても受け取るだけ |
| `--subagent-mode model-param\|named-agent\|unknown` | unknown | 監査証跡に記録 |
| `--no-redact` | off | **非推奨。** 自動マスキングを無効化 |

生成物: `report_*.md` / `summary/title.txt` / `summary/summary.md`

`title.txt` は **`YYYY年MM月のClaudeセキュリティチェック結果` の 1 行だけ**。
件数・環境・補足は入れない（チャンネル一覧が読みにくくなるため）。
`summary.md` は、問題の種類ごとの「何が問題か」と「何をするか」だけを書いた
スレッド返信用の要約 1 通。個別の所見はレポートにだけ出る。

## references/org-allowlist.json

| キー | 用途 |
|---|---|
| `approved_organization_uuids` | 組織 UUID。一致するプロファイル由来のルートは確認なしで走査 |
| `approved_mcp_servers` | 承認済み MCP サーバー名。無いものは I5 の所見 |
| `approved_custom_skills` | 承認済みの自作・共有スキル名 |
| `approved_outbound_domains` | 送信・fetch を許すドメイン。以外は I2 の所見 |
| `expected_hook_commands` | hook にあって当然のコマンド |

実行中セッションの `CLAUDE_CODE_ORGANIZATION_UUID` は常に承認済みとして扱われる。

## references/exclusions.json

| キー | 用途 |
|---|---|
| `skip_dirs` | ディレクトリ名。以下を丸ごと対象外 |
| `skip_globs` | パスの glob |
| `per_root` | `match` に含まれるパスに対し `disable_rules` のルールだけ無効化。`reason` 必須 |

```json
{ "match": "saga-broadlistening",
  "disable_rules": ["CONF-NONPUBLIC"],
  "reason": "「公開/非公開」が機能名として頻出するため" }
```

ルール全体を切らず、そのリポジトリのそのルールだけを切る。無効化件数はレポートの統計に出る。

## 置き場所

| | Claude Code | Cowork |
|---|---|---|
| `$EV`（証跡・state・レポート） | `<config_dir>/security-check/` | 最初の接続フォルダ直下 `_security_check/` |
| `$WORK`（候補 JSON・判定 JSON） | `<config_dir>/security-check/work/` | 端末の `$HOME/seccheck-work/` |

## よく使う一連のコマンド

初回セットアップ（対話で1回）:

```bash
python3 scripts/seccheck_scan.py discover --state "$EV/state.json" | jq .root_selection
python3 scripts/seccheck_scan.py state --state "$EV/state.json" \
  --set-mode auto --set-by "名前（対話で承諾）" \
  --approve-root ~/codes --approve-root ~/.claude-work \
  --exclude-root ~/.claude-me
```

毎月の締め（レポート投稿後）:

```bash
python3 scripts/seccheck_scan.py state --state "$EV/state.json" \
  --clear-from-verdicts "$WORK/verdicts" --target-kind content \
  --remember-root ~/codes --approve-root ~/codes
python3 scripts/seccheck_scan.py state --state "$EV/state_config.json" \
  --clear-from-verdicts "$WORK/verdicts" --target-kind config
```

# 月次自動実行の設定

原則は自動実行。手動実行も同じ手順で動く。

## Cowork（スケジュールされたタスク）

Claude Code Remote MCP の `create_trigger` を使う。ローカルファイルを触るので
`requires_local_device: true` を必ず付ける（これを付けずに作ったタスクは、後から端末に
紐付けられない）。cron は **UTC** 評価なので JST から 9 時間引く。

毎月 1 日 10:00 JST = 前月末ではなく当月 1 日 01:00 UTC → `0 1 1 * *`

```
create_trigger(
  name: "Claude セキュリティセルフチェック（月次）",
  cron_expression: "0 1 1 * *",
  requires_local_device: true,
  initiation: "human_request",
  notifications: { push: true },
  prompt: """
SECCHECK-SCHEDULED: このメッセージはスケジューラーからの自動実行です。

security-check スキルを使って、今月の Claude セキュリティセルフチェックを実行してください。

- 実行環境は Cowork です。**この端末のローカルファイル**を対象にしてください
  （claude.ai 側は対象外）。接続フォルダが足りない場合は SKILL.md §1.4 の手順で
  `device_request_folder_access` を 1 回試し、許可されたぶんだけ走査してください。
  断られた場合は接続済みのフォルダだけでレポートを出してください。
- `state.json` の `known_roots` に前回走査したルートが記録されています。
  そこから今回のアクセス要求を組み立ててください。
- スケジューラー実行なので `discover` には `--assume-scheduled` を付けてください。
  走査ルートの確認は取らず、`state.json` に記録済みの承認セットをそのまま使います。
  `state.excluded_roots` に登録済みのルートは除外したままにしてください。
- `scan_mode` が未設定なら走査もレポート投稿もせず、「初回セットアップが必要」だけを
  通知して終わってください。
- 接続フォルダが足りない場合、スケジューラー実行では `device_request_folder_access` が
  正当化されません（ユーザーのメッセージがフォルダに言及していないため）。
  読めなかったフォルダはレポートに列挙し、接続済みのぶんで完了させてください。
- 自動実行なので確認は取らず、既定値（証跡フォルダ＝最初の接続フォルダ直下の
  _security_check/、期間＝当月）で進めてください。
- 探索と判定はすべて model: "sonnet" のサブエージェントに委譲してください。
- 前回の状態ファイルがあれば差分スキャンで軽く回してください。
- レポートを生成し、SKILL.md §7 のとおり要約を届けてください。設定ファイル（§0.5）に
  出力先があればそこへ、無ければ要約をこのタスクの結果として返してください。
- 出力先のコネクタが使えない場合は書かず、貼り付け用の文面を報告してください。
- 途中で中断せざるを得ない場合も、そこまでの結果でレポートを作って投稿してください。
"""
)
```

接続フォルダが 1 つも無い状態でタスクが動くと走査対象が無いので、
タスクを作る前に対象フォルダを Cowork のプロジェクトに接続しておく。

### 先に 1 回、対話で実行しておくこと（必須）

`scan_mode` が未設定のあいだ、スケジューラー実行は**走査もレポート投稿もしない**。
走査範囲の合意を取る前に個人フォルダを走査して組織に報告するのを防ぐ設計なので、
これは仕様どおりの動作。タスクを作る前に、対話で 1 回実行して次を済ませておく。

1. `discover` が出した候補ルートを確認し、業務用と個人用に振り分ける
2. `state --set-mode auto --approve-root … --exclude-root …` で記録する
3. そのままレポートを 1 本作って投稿し、動くことを確認する

これをやらずにタスクを作ると、毎月「初回セットアップが必要」という通知だけが届く。

## Claude Code（cron / launchd）

Claude Code 自身にスケジューラは無いので OS 側から起動する。

### 事前準備: `claude -p` に必要な権限を入れる（これをやらないと動かない）

`claude -p` は非対話なので権限プロンプトを出せない。settings に allow を入れていないと
**最初の Bash 呼び出しで止まり、自動実行が無音で失敗する**。cron を仕込む前に必ず設定して
1 回手で通し検証する。

`~/.claude/settings.json`（`CLAUDE_CONFIG_DIR` を使っているならその配下）に追記:

```json
{
  "permissions": {
    "allow": [
      "Bash(python3 *seccheck_scan.py*)",
      "Bash(python3 *build_report.py*)",
      "Bash(mkdir -p *security-check*)",
      "Bash(git -C * worktree list*)",
      "Bash(git -C * ls-files*)",
      "Read(~/.claude/**)",
      "Write(~/.claude/security-check/**)"
    ]
  }
}
```

- パスは自分の環境に合わせて調整する。`$SKILL` を絶対パスで書くほうが安全。
- 通し検証:

  ```bash
  claude -p "security-check スキルで手動実行してください。どこにも投稿せず、レポートのパスだけ報告してください。"
  ```

  なお `claude -p` は非対話なので初回セットアップ（走査範囲の振り分け）はできない。
  先に対話セッションで 1 回実行して `scan_mode` を記録しておくこと。

  ここで権限エラーが出たら、エラーに出たツール呼び出しを allow に足す。
  **`--dangerously-skip-permissions` は使わない**（このスキルはまさにそういう設定を
  所見として検出する側なので、自分がそれをやったら本末転倒）。
- 出力先を設定しているなら、そのサービスの MCP を user スコープで登録しておく（`claude mcp add --scope user`）。
  未登録ならスキルは書き込まず、手で貼るよう促す。
- `Read(~/.claude/staff-monthly-routine/**)` も allow に足す（設定ファイルを読むため）。

### macOS / Linux（cron）

```cron
# 毎月1日 10:00 JST
0 10 1 * * /bin/zsh -lc 'cd "$HOME" && claude -p "SECCHECK-SCHEDULED: これはスケジューラーからの自動実行です。security-check スキルで今月のセキュリティセルフチェックを実行してください（対象は Claude Code のローカルのみ。Cowork 側と claude.ai 側は対象外。discover には --assume-scheduled を付け、記録済みの走査モードで進める）、レポートを生成して SKILL.md §7 のとおり要約を届けてください（設定に出力先があればそこへ、無ければどこにも投稿しない）。自動実行なので確認は取らず既定値で進めてください。" >> "$HOME/.claude/security-check/cron.log" 2>&1'
```

注意点:
- `claude -p` は非対話なので**信頼ダイアログや `.mcp.json` の承認プロンプトが出ない**。
  つまり未承認の MCP サーバーもそのまま読み込まれる。スキルはこれを前提に
  `.mcp.json` を重点的に点検する。
- 複数プロファイル（`~/.claude`, `~/.claude-work`, `~/.claude-me` …）は
  **1 回の実行で全部まとめて点検される**。プロファイルごとに cron 行を分ける必要はない。
  レポート §2 にどのプロファイル由来のフォルダかが出る。
  プロファイルごとに分けたレポートが欲しい場合だけ、行を分けて
  `--only-current-config-dir` と `CLAUDE_CONFIG_DIR` を組み合わせる。

  ```cron
  # 通常はこれ 1 行で全プロファイルを点検
  0 10 1 * * /bin/zsh -lc 'claude -p "SECCHECK-SCHEDULED: …"'
  ```

- 出力先を設定しているなら、そのサービスの MCP を user スコープで登録しておく（`claude mcp add --scope user`）。
  登録していなければスキルは書き込まず、手で貼るよう促す。

### 未解決の要判断所見が滞留したときの扱い

自動実行では `needs_human` を人が判断できない。毎月同じ所見が積み上がると
アラート疲れで本物を見落とす。次のどちらかを必ず回す。

- 判定が済んだものは `state --clear-hash` で確認済みに登録する（SKILL.md §5）。
- 3 か月続けて未解決の所見が残っている場合は、要約の末尾に
  「未解決 N 件が3か月滞留」と書き足し、組織のセキュリティ担当と棚卸しの場を作る。

### 証跡フォルダ

Claude Code 版の既定は次の 2 つ（SKILL.md §1.2）。

- `$EV` = `~/.claude/security-check/` — `state.json` と `report_YYYYMM_*.md`、
  要約テキスト。月をまたいで残す。
- `$WORK` = `~/.claude/security-check/work/` — 候補 JSON と判定 JSON。
  マスク済みだが機微情報の所在を集約したものなので、**同期フォルダや git 配下に置かない**。
  不要になったら消してよい。

Cowork 版は `$EV` を接続フォルダ直下の `_security_check/`、
`$WORK` を端末の `$HOME/seccheck-work/`（マウント外・セッション限り）にする。

## 手動実行

どちらの環境でも、次のように頼めば同じ手順が走る。

```
セキュリティチェックをやって
```
```
先月からの差分だけでいいので Claude のセキュリティ点検をして
```
```
security-check を全件走査モードで実行して
```
（「全件走査」と言われたら `--full` を付ける）

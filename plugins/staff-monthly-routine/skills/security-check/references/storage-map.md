# Claude Code / Cowork のローカル保存仕様マップ

Anthropic 公式ドキュメントで確認した内容（2026-08 時点）。走査対象を決める根拠として使う。
**記載なし** の項目は自動確認できないので、レポートの「手動チェック」節に回す。

## A. Claude Code（CLI）

### A-1. メモリ（CLAUDE.md）の階層

| 階層 | パス | 備考 |
|---|---|---|
| 管理者ポリシー | macOS `/Library/Application Support/ClaudeCode/CLAUDE.md`<br>Linux/WSL `/etc/claude-code/CLAUDE.md`<br>Windows `C:\Program Files\ClaudeCode\CLAUDE.md` | MDM 配布。改変されていないかの確認対象 |
| ユーザー | `~/.claude/CLAUDE.md` | 全プロジェクトに効く。**最重要の点検対象** |
| ユーザールール | `~/.claude/rules/*.md` | パス条件付きで遅延読み込み |
| プロジェクト | `<repo>/CLAUDE.md` または `<repo>/.claude/CLAUDE.md` | git 管理下。他者の PR で混入しうる |
| ローカル上書き | `<repo>/CLAUDE.local.md` | gitignore 前提 |
| サブディレクトリ | `<repo>/<subdir>/CLAUDE.md` | そのパスを触るときだけ読まれる。見落としやすい |
| パス条件ルール | `<repo>/.claude/rules/*.md` | 同上 |

- `@path` で他ファイルを取り込める。**再帰は 4 ホップまで**。
  ホームディレクトリ外へ import する場合は警告ダイアログが出る（＝逆に言えば、
  ホーム内からの import は無警告なので点検が必要）。
- Cowork セッションでは `~/.claude/CLAUDE.md` のシンボリックリンク／ハードリンクはスキップされる。
- 自動メモリ: `~/.claude/projects/<プロジェクトslug>/memory/MEMORY.md` と同ディレクトリの
  トピックファイル。セッション開始時に先頭 200 行 / 25KB が読まれる。**点検対象**。
  同じ `projects/<slug>/` 配下の `*.jsonl` は会話トランスクリプトなので**読まない**
  （機微データの塊であり、点検しても意味が薄い。存在だけ記録する）。
- `<slug>` は作業ディレクトリのパスの非英数字を `-` に置換したもの。

### A-2. 設定

| ファイル | 役割 |
|---|---|
| macOS `/Library/Application Support/ClaudeCode/managed-settings.json`<br>Linux `/etc/claude-code/managed-settings.json` | 管理者配布。最優先。`managed-settings.d/*.json` の分割もある |
| `~/.claude/settings.json` | ユーザー設定（`permissions` / `hooks` / `env` / `sandbox`） |
| `<repo>/.claude/settings.json` | プロジェクト設定（git 管理下＝他者由来の変更が入る） |
| `<repo>/.claude/settings.local.json` | ローカル上書き |
| `~/.claude.json` | グローバル設定。**`projects` キーに「起動したことがあるディレクトリ」の一覧**、
MCP の local / user スコープ定義、`enabledMcpServers` / `disabledMcpServers`、
プロジェクト信頼状態、`oauthAccount`（`emailAddress` / `organizationUuid`）を持つ |

`CLAUDE_CONFIG_DIR` で `~/.claude` の位置を変えられる。複数アカウントの使い分けは
実質これで行われる。**このスキルは `~/.claude*` の形をした全プロファイルを点検する**
（`~/.claude`, `~/.claude-work`, `~/.claude-me` …）。どれが業務用かはスキルには判断できず、
見落とすほうが危険なため。除外はユーザーが `state --exclude-root` で明示する。

`.claude.json` の `projects` は「**そのプロファイルで過去に一度でも開いたディレクトリ**」の
履歴なので、今のセッションで開いていないフォルダもここから拾える。走査候補の主要な
出どころはこれ。

各プロファイルの `.claude.json` の位置に注意:
- 既定の `~/.claude` → `~/.claude.json`（ホーム直下、ディレクトリの外）
- `CLAUDE_CONFIG_DIR` 指定や `~/.claude-work` のような追加プロファイル → その**ディレクトリ内**の
  `.claude.json`

兄弟ディレクトリの `.claude.json` へフォールバックしてはいけない（別プロファイルに
他アカウントの履歴を誤って紐づけてしまう）。

### A-3. MCP

| スコープ | 保存先 |
|---|---|
| local（既定） | `~/.claude.json` の該当プロジェクトエントリ配下 |
| project | `<repo>/.mcp.json`（git 管理下＝要点検） |
| user | `~/.claude.json` のトップレベル |
| managed | 管理者配布の `managed-mcp.json` |
| plugin | プラグインルートの `.mcp.json` または `plugin.json` 内 |

`.mcp.json` は対話セッションでは承認が必要だが、`claude -p` / SDK / クラウドセッションでは
**承認なしで読み込まれる**。ここが混入経路になりうるので重点的に見る。

### A-4. スキル / サブエージェント / フック / プラグイン

| 対象 | パス |
|---|---|
| 個人スキル | `~/.claude/skills/<name>/SKILL.md` |
| プロジェクトスキル | `<repo>/.claude/skills/<name>/SKILL.md` |
| プラグインスキル | `~/.claude/plugins/<plugin>/skills/` |
| サブエージェント | `~/.claude/agents/*.md`, `<repo>/.claude/agents/*.md` |
| フック | `settings.json` の `hooks` ブロック、プラグインの `hooks/hooks.json` |
| プラグイン本体 | `~/.claude/plugins/<plugin>/.claude-plugin/plugin.json` |
| スラッシュコマンド | `~/.claude/commands/`, `<repo>/.claude/commands/` |

SKILL.md / エージェント定義の frontmatter には `tools` / `disallowedTools` /
`permissionMode` / `mcpServers` / `model` などが書ける。**`permissionMode: bypassPermissions`
や `tools` の過大指定は所見**。

### A-5. 認証情報

macOS は Keychain、Linux は `~/.claude/.credentials.json`（mode 0600）、
Windows は `%USERPROFILE%\.claude\.credentials.json`。
**このスキルは認証情報ファイルを開かない。** 存在と権限だけ確認し、
「他のファイルやメモリがこのパスを参照していないか」を所見として見る。

## B. Cowork（Claude デスクトップアプリ）

- Cowork は **端末の `~/.claude` を読まない**。claude.ai アカウントで有効化した
  コネクタ／スキル／プラグインをセッション開始時に同期する。
  → セッション内では `~/.claude/skills/synced/`（`manifest.json` に skillId・source・
  updatedAt がある）と `~/.claude/plugins/synced/` が実体。**ここが Cowork 側の点検対象**。
- Cowork プロジェクトは**端末ローカルのみ**でクラウド同期されない。
  保持するものは Description / Folders / Instructions / Links / Projects from Chat / Memory。
  **これらのメタデータの保存パスは公式ドキュメントに記載がない** → 自動確認不可、手動チェック。
- 接続フォルダはセッションに `$HOME/mnt/<フォルダ名>` としてマウントされる。
  個別ファイルの読み取り上限は 50MB。
- claude.ai 側のメモリ／Projects のカスタムインストラクションはサーバー側管理。
  **本スキルの対象外**（ローカルのみを点検する方針）。
- Cowork プロジェクトをアーカイブするとメタデータ（名前・指示・リンク・メモリ）は
  削除されるが、接続していたローカルフォルダのファイルは残る。

### Cowork 側の手動チェック項目（レポートに必ず出す）

1. プロジェクトの Instructions に不審な指示（外部 URL への送信、指示上書き、
   認証情報の参照）が混ざっていないか
2. プロジェクトの Memory に不要な個人情報や外部由来の指示が蓄積していないか

いずれも端末ローカルだがアプリ管理でファイルとして読めないため、Cowork の UI で目視する。
`~/.claude/skills/synced/manifest.json` はローカルファイルなので自動で点検対象になる
（`source: custom` は自作・共有スキル。`org-allowlist.json` の
`approved_custom_skills` と突き合わせる）。

### 環境をまたがない（ただし同じ端末のローカルファイルは見る）

Cowork の点検が Claude Code の点検を「代行」することはしない。両方使っているメンバーは
それぞれの環境で 1 回ずつ実行する。

一方で、Cowork セッションから同じ端末の `~/.claude*` を**フォルダとしてマウントして
点検すること自体は対象内**（SKILL.md §1.4）。Cowork は自動では `~/.claude` を読まないので、
アクセス許可を得てマウントしたときだけ読める。結果が Claude Code 側の実行と重複するのは
構わない（片方が漏れるより良い）。

## C. 参照した公式ドキュメント

- https://code.claude.com/docs/en/memory
- https://code.claude.com/docs/en/settings-reference
- https://code.claude.com/docs/en/managed-settings
- https://code.claude.com/docs/en/mcp
- https://code.claude.com/docs/en/skills
- https://code.claude.com/docs/en/sub-agents
- https://code.claude.com/docs/en/hooks
- https://code.claude.com/docs/en/sessions
- https://code.claude.com/docs/en/authentication
- https://code.claude.com/docs/en/security
- https://claude.com/docs/cowork/overview
- https://claude.com/docs/cowork/guide/projects
- https://claude.com/docs/cowork/guide/plugins

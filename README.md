# staff-monthly-routine

組織で働くスタッフに、**月に1回まとめて回してもらう** Claude の定例点検のプラグインです。
使い手として想定しているのは、組織の中で AI 活用を進めている担当者（以下「推進担当」）です。推進担当がこのプラグインを組織全体に入れるか、スタッフ各自に入れてもらいます。スタッフは毎月「月次ルーティンを回して」と頼むだけで、次の3つが済みます。

| 毎月やること | スキル | スタッフに返るもの | 推進担当に集まるもの（出力先を決めた場合） |
|---|---|---|---|
| セキュリティセルフチェック | `security-check` | 手元の PC にある API キー・個人情報・関係者外秘の資料と、Claude の設定・メモリ・スキルへのプロンプトインジェクションの痕跡を点検したレポート | 実施の記録と「何が問題で、何をするか」の要約（個別のファイル名は含まない） |
| AI活用コーチング | `ai-work-coach` | 直近の Claude との会話と、Anthropic・OpenAI・xAI の公式のベストプラクティスを突き合わせた、使い方の改善案 | なし（本人だけが見る） |
| スキル棚卸し | `skill-share` | 自分のスキルと、何度も繰り返している指示の一覧 | 組織で共有できるスキルと、スキル化の候補（全員同じ形式） |

ほかに、3つを順に呼ぶ `monthly-routine` と、出力先を決めて設定ファイルを作る `routine-setup` が入っています。

## 推進担当の方へ：組織に入れるまで

### 1. 結果をどこに集めるかを決める

組織ごとに違うこと（結果を出すサービス、その中の場所、書き方）は、スキルの本文ではなく設定ファイルに書きます。
サービスは何でも構いません（チャットツール、ドキュメントツール、データベース、共有ドライブ、ローカルのフォルダなど）。Claude にそのサービスのコネクタ（MCP）がつながっていれば、そこに書きます。
**何も設定しなければ、外部のサービスには何も出さず、各スタッフのチャットとローカルのファイルだけで完結します。**

| 出力 | 設定したとき | 設定しないとき（既定） |
|---|---|---|
| セキュリティチェックの要約 | 指定した場所に届ける | チャットに返す |
| AI活用コーチングの報告 | 指定した場所（本人だけが見る場所）に出す | チャットに返す（Claude Code ではファイルにも保存） |
| スキル棚卸しの登録 | 組織の登録先に置く | Markdown ファイルに書き出す |

どこに・どういう形で置けばよいかが決まっていなくても大丈夫です。Claude に「月次ルーティンの組織の既定を作りたい」と頼むと `routine-setup` が動き、今の使い方を聞きながら一緒に決めて `config.default.json` の中身を作ります。

### 2. 組織用に整える

1. このリポジトリをフォークする
2. 1. で作った中身を `plugins/staff-monthly-routine/config.default.json` に置く
3. `plugins/staff-monthly-routine/skills/security-check/references/org-allowlist.json` に、組織で承認している MCP サーバー・自作スキル・送信先ドメイン・Claude の組織 UUID を足す。同梱のものは汎用のひな形で、このままだと「承認されていない MCP」の指摘が多めに出ます

**公開リポジトリでフォークする場合、`config.default.json` に書いたチャンネルやデータベースの ID・URL が外から見えます。** 気になる場合はフォークを非公開にするか、組織の既定には書かずに各スタッフの個人設定（`routine-setup`）に入れてもらってください。

### 3. 配る

| 組織の Claude の使い方 | 配り方 | 更新 |
|---|---|---|
| Team / Enterprise プラン | Claude の組織の管理者が（推進担当が管理者でなければ依頼して）、フォークしたリポジトリを GitHub から同期して、組織のプラグインとして全員に入れる | 同期すれば全員に届く |
| Claude Code を使うスタッフ | 各自に `/plugin marketplace add <フォークしたリポジトリ>` と `/plugin install staff-monthly-routine@staff-monthly-routine` を実行してもらう | `/plugin marketplace update staff-monthly-routine` |
| 個人プラン、GitHub を使わない | `tools/build-plugin.sh` で作った `.plugin` ファイルを渡し、「Add > Upload plugin」で入れてもらう | 更新のたびにファイルを渡し直す |

### 4. 毎月回してもらう

- 最初の1回は、各スタッフに**対話で**「セキュリティチェックをやって」と頼んでもらってください。点検するフォルダを本人が選ぶ初回セットアップがあり、これが済むまで自動実行は点検をしません（本人の同意なしに個人のフォルダを点検しないための仕様です）
- 2回目からは「月次ルーティンを回して」の一言で済みます。毎月の定期実行にする方法は [scheduling.md](plugins/staff-monthly-routine/skills/security-check/references/scheduling.md) にあります
- 集まったセキュリティの要約で、実施した人と、組織に多い問題がわかります。スキル棚卸しの登録は全員同じ形式なので、共通するものを組織のスキルにまとめる材料になります

## スタッフの方へ：使い方

- 初回：「セキュリティチェックをやって」と頼み、点検するフォルダを選ぶ。推進担当から出力先の指定がなく、自分で決めたいときは「月次ルーティンの初期設定をして」
- 毎月：「月次ルーティンを回して」。3つが順に動き、最後に結果が1つにまとまって返ります
- スキル棚卸しは、登録する前に必ず一覧を見せて確認を取ります。外したいものは、その場で外せます

## 設定ファイル

各スキルは次の順に設定を探し、先に見つかった値を使います（キーごとに上書き）。

1. 呼び出し時の引数
2. 個人の設定：`~/.claude/staff-monthly-routine/config.json`（Cowork では最初の接続フォルダの `_staff_routine/config.json`）
3. 組織の既定：[`plugins/staff-monthly-routine/config.default.json`](plugins/staff-monthly-routine/config.default.json)

```json
{
  "org_name": "",
  "security_contact": "",
  "org_allowlist_path": "",
  "destinations": {
    "security_summary": { "provider": "", "location": "", "format": "" },
    "coach_report": { "provider": "", "location": "", "format": "" },
    "skill_registry": { "provider": "", "location": "", "format": "" }
  }
}
```

- `provider`：サービスの名前（空なら外に出さない）
- `location`：そのサービスの中の場所（チャンネル、ページ、データベース、フォルダなど）
- `format`：そこにどういう形で書くか（組織で決めた形を文章で）

各項目の意味は [routine-setup の SKILL.md](plugins/staff-monthly-routine/skills/routine-setup/SKILL.md) にあります。トークンやパスワードは書かないでください。

### スキル棚卸しで登録する中身

登録先がどこでも、各項目は同じ中身にそろえます（あとで組織全体で集計するため）。

| 属性 | 値 |
|---|---|
| `名前` | スキル名（kebab-case） |
| `ユーザー` | 登録した人 |
| `選択` | `skill` / `skill候補` |
| `優先度` | `高` / `中` / `低` |

本文の見出しも決まっています（[skill-share の SKILL.md](plugins/staff-monthly-routine/skills/skill-share/SKILL.md) の §4）。

## データの扱い（スタッフへの説明にも使えます）

- `security-check` は**読み取り専用**です。ファイルの削除・変更はしません。書き込むのは本人の作業フォルダ（`~/.claude/security-check/` など）だけです
- 点検の探索と判定は、Sonnet のサブエージェントに任せます。見つかった値そのもの（氏名、キーの文字列など）はレポートにも要約にも書きません。書くのはファイルの場所と種類と件数です
- 出力先に届けるのは、問題の種類ごとの「何が問題か」「何をするか」の要約だけです。どのファイルが該当するかは、実行した人の手元のレポートにだけ残ります
- `ai-work-coach` と `skill-share` は、本人と Claude の過去の会話を読みます。会話の中身そのものは推進担当に届きません（スキル棚卸しの登録には、固有名詞を伏せた短い根拠だけが載ります）。報告や登録では、個人名・取引先名・金額を伏せます。`skill-share` は登録の前に必ず一覧を見せて確認を取ります
- 必要なもの：`security-check` のスクリプトに Python 3.8 以上（外部ライブラリは不要）

## 開発

```bash
# スキャナの回帰テスト
python3 -m unittest discover -s plugins/staff-monthly-routine/skills/security-check/scripts
# プラグインの検証
claude plugin validate .
# 手渡し用の .plugin を作る（dist/ に出力）
tools/build-plugin.sh
```

## ライセンス

MIT License

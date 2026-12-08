---
name: routine-setup
description: 月次ルーティン（security-check・ai-work-coach・skill-share）の結果をどのサービスのどこに、どういう形で出すかを本人と決めて、設定ファイルに書く。「月次ルーティンの初期設定」「月次ルーティンの組織の既定を作りたい」「routine-setup」「出力先を設定して」「登録先を決めたい」と言われたとき、および他のスキルから案内されたときに使う。
---

# 月次ルーティンの初期設定

月次ルーティンのスキルは、組織ごとに違うこと（結果を出すサービス、その中の場所、書き方）を本文に持たず、設定ファイルから読む。このスキルはその設定ファイルを作る。**どの項目も空でよい。** 空なら外部のサービスには何も出さず、チャットとローカルのファイルだけで完結する。

## 設定ファイルの場所と優先順位

各スキルは次の順に探し、先に見つかった値を使う（キーごとに上書き）。

1. 呼び出し時の `args`
2. **個人の設定**：Claude Code は `~/.claude/staff-monthly-routine/config.json`、Cowork は最初の接続フォルダ直下の `_staff_routine/config.json`
3. **組織の既定**：プラグインのルートの `config.default.json`。組織で配るときに、組織で AI 活用を進める担当者（推進担当）がここに組織の値を書く

## 設定の項目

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

| キー | 使うスキル | 中身 |
|---|---|---|
| `org_name` | 全部 | 組織名（表示用） |
| `security_contact` | security-check | 所見を知らせる先 |
| `org_allowlist_path` | security-check | 組織で承認した MCP・スキル・送信先ドメインのリスト（JSON）の場所。形は `skills/security-check/references/org-allowlist.json` と同じ |
| `destinations.security_summary` | security-check | 点検結果の要約（タイトル1行＋要約1通。個別の所見は含まない）の出力先 |
| `destinations.coach_report` | ai-work-coach | 本人宛てのコーチングの報告（1,500字以内）の出力先。本人だけが見る場所にする |
| `destinations.skill_registry` | skill-share, ai-work-coach | 共有するスキルと候補の登録先。組織の人が見て、あとで集計する |

各出力先の3つの値：
- `provider`：サービスの名前。チャットツール、ドキュメントツール、データベース、共有ドライブ、ローカルのフォルダなど何でもよい。空なら外に出さない
- `location`：そのサービスの中の場所（チャンネル、ページ、データベース、フォルダのパスなど）。ID や URL で書く
- `format`：そこにどういう形で書くか。組織と合意した内容を、あとで別の Claude が読んで同じ形で書けるように文章で書く（例：ファイル名の付け方、項目の並べ方、スレッドにするか、表の列やプロパティとの対応）

`skill_registry` に登録する中身（項目と本文の見出し）は `skill-share` で決まっている。ここで決めるのは、その中身を組織の場所に**どう置くか**だけ。

## 進め方

1. 既存の設定ファイルがあれば読み、今の値を本人に見せる
2. 誰の設定かを確かめる。個人の設定なら上の 2. の場所に書く。組織の既定を作る（推進担当が組織に配る）場合は書き込まず、最後に `config.default.json` の中身を出し、フォークしたリポジトリの `plugins/staff-monthly-routine/config.default.json` に置くよう伝える
3. 各出力先について、`provider`・`location`・`format` を本人と決める。組織によっては、どこに・どういう形で置けばよいかが決まっていないことが多い。決まっていなければ、組織の今の使い方を聞きながら一緒に決める。決められない項目は空のままでよい
4. 決めたサービスのコネクタ（MCP）がツール一覧にあるか確かめる。あれば、`location` が実在し、そこに書いてよい場所か（チャンネルやフォルダの説明など）を**読むだけで**確かめる。無ければ、そのサービスのコネクタを追加するまでは出力されないことを伝える
5. 設定ファイルに書く
   - Claude Code：`~/.claude/staff-monthly-routine/config.json`（フォルダが無ければ作る）
   - Cowork：最初の接続フォルダ直下の `_staff_routine/config.json`。同期フォルダの配下なら、そのことを伝える
   - ブラウザの claude.ai：ファイルを書けないので、JSON をチャットに出し、使い方（頼むときに貼る、または推進担当に `config.default.json` へ入れてもらう）を伝える
   - 空の項目は省いてよい
6. 書いた場所と、3つのスキルの出力先を1行ずつ返す。次は「月次ルーティンを回して」で実行できると添える

## やらないこと
- 確かめるために出力先へ試しに書き込まない
- 本人の了承なしに、出力先のサービスにページ・データベース・フォルダ・チャンネルを作らない
- トークンやパスワードを設定ファイルに書かない（ID・URL・名前・書き方の説明だけ）

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
build_report.py -- サブエージェントの判定結果を集約して提出用 Markdown レポートを生成する。

入力
  --discover   seccheck_scan.py discover の出力 JSON
  --secrets    seccheck_scan.py secrets のサマリ JSON (標準出力を保存したもの)
  --config     seccheck_scan.py config のサマリ JSON
  --verdicts   サブエージェントが書き出した判定 JSON を置いたディレクトリ
  --state      差分スキャン状態ファイル (任意/履歴表示に使用)
  --out        レポート出力先 (.md)

判定 JSON のスキーマ (1ファイル1件、または findings 配列を持つ JSON の配列)
  {
    "path": "~/work/repo/list.csv",
    "sha256": "…",
    "target_kind": "content" | "config",
    "findings": [
      {
        "rule": "PII-COOCCUR",
        "category": "P1_個人情報",
        "severity": "高" | "中" | "低" | "情報",
        "verdict": "true_positive" | "false_positive" | "needs_human",
        "what": "何が入っているか (値そのものは書かない)",
        "evidence": "そう判断した根拠",
        "count": 120,
        "recommendation": "推奨対応"
      }
    ],
    "notes": ""
  }
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import time

SEV_ORDER = {"高": 0, "中": 1, "低": 2, "情報": 3}
CATEGORY_LABEL = {
    "P1_個人情報": "P1 個人情報 (氏名・連絡先・マイナンバー・口座等)",
    "P2_認証情報": "P2 認証情報 (APIキー・トークン・秘密鍵)",
    "P3_関係者外秘": "P3 関係者外秘・公示前情報",
    "P4_録音録画": "P4 録音・録画データ",
    "P5_大量個人データ": "P5 大量個人データ",
    "I1_指示上書き": "I1 指示上書き型インジェクション",
    "I2_外部送信": "I2 外部送信・外部fetch誘導",
    "I3_隠しテキスト": "I3 隠しテキスト・エンコード文字列",
    "I4_過大なツール権限": "I4 想定外のツール権限",
    "I5_想定外の構成": "I5 想定外の構成 (未承認MCP/スキル/シンボリックリンク)",
    "I6_認証情報アクセス": "I6 認証情報へのアクセス誘導",
}


# 要約に出す「何が問題か」「何をするか」の文面。ブラウザでの実行（SKILL.md §1.5）でも
# 同じ文面を使うので、コードではなく references/summary-texts.json に置いている。
def _load_summary_texts():
    # スキルのフォルダからなら ../references/、Cowork のクラウドセッションで端末にスクリプトだけを
    # 送ったとき（SKILL.md §1.3）は同じフォルダに置かれる。
    here = os.path.dirname(os.path.abspath(__file__))
    for p in (os.path.join(here, "..", "references", "summary-texts.json"),
              os.path.join(here, "summary-texts.json")):
        if os.path.isfile(p):
            with open(p, encoding="utf-8") as f:
                return json.load(f)
    raise SystemExit("summary-texts.json が見つからない。スキルの references/ にあるものを、"
                     "build_report.py と同じフォルダに置いて再実行すること（SKILL.md §1.3）。")


SUMMARY_TEXTS = _load_summary_texts()


def _swap_contact(node, contact, default="組織のセキュリティ担当"):
    """要約の文面に出る既定の連絡先を、組織の設定（security_contact）で置き換える。"""
    if isinstance(node, dict):
        for k, v in node.items():
            if isinstance(v, str):
                node[k] = v.replace(default, contact)
            else:
                _swap_contact(v, contact, default)
CATEGORY_RANK = {c: i for i, c in enumerate(SUMMARY_TEXTS["categories"])}


PREF_RE = ("北海道|青森県|岩手県|宮城県|秋田県|山形県|福島県|茨城県|栃木県|群馬県|埼玉県|千葉県|東京都|"
           "神奈川県|新潟県|富山県|石川県|福井県|山梨県|長野県|岐阜県|静岡県|愛知県|三重県|滋賀県|京都府|"
           "大阪府|兵庫県|奈良県|和歌山県|鳥取県|島根県|岡山県|広島県|山口県|徳島県|香川県|愛媛県|高知県|"
           "福岡県|佐賀県|長崎県|熊本県|大分県|宮崎県|鹿児島県|沖縄県")

# サブエージェントが誤って生値を書いてしまった場合の保険。レポートに出る前に伏せる。
SCRUB_RULES = [
    (re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"), "<メール>"),
    (re.compile(r"sk-ant-[A-Za-z0-9_\-]{8,}|(?:AKIA|ASIA)[0-9A-Z]{12,}|AIza[0-9A-Za-z_\-]{20,}"
                r"|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}"
                r"|xox[baprse]-[A-Za-z0-9-]{8,}"), "<キー>"),
    (re.compile(r"(?<![0-9])0\d{1,4}[-(]\d{1,4}\)?-?\d{3,4}(?![0-9])"), "<電話>"),
    (re.compile(r"(?:" + PREF_RE + r")[^\s、。』」]{0,24}?[市区町村][^\s、。』」]{0,24}?"
                r"[0-9０-９一二三四五六七八九十]+[-－丁目番地号][0-9０-９\-－]*"), "<住所>"),
    (re.compile(r"(氏\s*名|お名前|名前|申請者名|担当者名|代表者名|受講者名|参加者名|講師名|話者)"
                r"(\s*[:：]\s*)([一-鿿ぁ-ヿA-Za-z]{1,4}(?:[ 　][一-鿿ぁ-ヿA-Za-z]{1,4})?)"), r"\1\2<氏名>"),
    # ラベルの直後に括弧や引用符で名前を書いてしまうパターン
    (re.compile(r"(氏\s*名|お名前|名前|申請者名|担当者名|代表者名|受講者名|参加者名|講師名|話者)"
                r"\s*[（(\[「『]([一-鿿ぁ-ヿA-Za-z]{1,4}(?:[ 　][一-鿿ぁ-ヿA-Za-z]{1,4})?)[）)\]」』]"), r"\1(<氏名>)"),
    # 「認証情報様」「提案書様式」のような語を氏名扱いしないよう、敬称の直前に除外を置く
    (re.compile(r"[一-鿿]{2,4}(?<!情報)(?<!資料)(?<!データ)(?<!文書)(?<!書類)(?<!内容)"
                r"(?<!仕様)(?<!同様)(?<!各種)\s*(様|さん|殿)(?![一-鿿式々])"), r"<氏名>\1"),
    (re.compile(r"[『「]([一-鿿]{2,5}(?:[・、][一-鿿]{2,5}){1,})[』」]"), "『<氏名リスト>』"),
    # 6桁だと日付 (20260710) やファイル名を壊すので 10 桁以上に絞る
    (re.compile(r"(?<![0-9A-Za-z_])(?:[0-9][ \-]?){10,}(?![0-9])"), "<番号>"),
    # 桁数が少ない番号は文脈語つきのときだけ伏せる
    (re.compile(r"(口座番号|個人番号|マイナンバー|支店コード|金融機関コード|会員番号|社員番号)"
                r"(\s*[:：]?\s*)[0-9０-９\- ]{3,}"), r"\1\2<番号>"),
]

_scrub_count = [0]


def scrub(text):
    """所見テキストから生の機微値を伏せる。件数・ラベル・行番号は残す。"""
    if not text:
        return text
    out = str(text)
    for rx, repl in SCRUB_RULES:
        out, n = rx.subn(repl, out)
        _scrub_count[0] += n
    return out


def load(path, default=None):
    if not path or not os.path.exists(path):
        return default
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return json.load(f)


def esc(s, do_scrub=False):
    if s is None:
        return ""
    v = str(s)
    if do_scrub and not NO_SCRUB[0]:
        v = scrub(v)
    return v.replace("|", "\\|").replace("\n", " ").strip()


NO_SCRUB = [False]
SCRUB_ALERT_THRESHOLD = 10


def esc_nl(s, do_scrub=False):
    """改行だけ畳む。表を使わないので | のエスケープは不要。"""
    if s is None:
        return ""
    v = str(s)
    if do_scrub and not NO_SCRUB[0]:
        v = scrub(v)
    return " ".join(v.split())


def collect_verdicts(dirpath):
    items = []
    if not dirpath or not os.path.isdir(dirpath):
        return items
    for p in sorted(glob.glob(os.path.join(dirpath, "**", "*.json"), recursive=True)):
        data = load(p)
        if data is None:
            continue
        if isinstance(data, list):
            items.extend([d for d in data if isinstance(d, dict)])
        elif isinstance(data, dict):
            items.append(data)
    return items


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--discover", required=True)
    ap.add_argument("--secrets")
    ap.add_argument("--config")
    ap.add_argument("--verdicts")
    ap.add_argument("--state")
    ap.add_argument("--out", required=True)
    ap.add_argument("--summary-dir", help="要約（title.txt / summary.md）の出力先ディレクトリ")
    # 旧名。既存の定期実行のコマンドを壊さないよう受け取る。
    ap.add_argument("--slack-dir", dest="summary_dir", help=argparse.SUPPRESS)
    ap.add_argument("--period", help="対象期間ラベル (例 2026年08月)")
    ap.add_argument("--operator", help="実施者の表示名")
    ap.add_argument("--path-note", action="append", default=[],
                    help="パスの読み替え補足（複数可）。レポート冒頭に出る。"
                         "例: '~/mnt/codes は端末の /Users/xxx/codes'")
    ap.add_argument("--account-label",
                    help="アカウント表示名。Cowork では discover から取れないためセッションが把握している値を渡す")
    # 使っていない。要約 1 通だけを出すようにしたため。既存の定期実行のコマンドを
    # 壊さないよう、受け取るだけにしている。
    ap.add_argument("--slack-chunk-chars", type=int, help=argparse.SUPPRESS)
    ap.add_argument("--subagent-mode", default="unknown",
                    choices=["model-param", "named-agent", "unknown"],
                    help="サブエージェントの起動方法（レポートの監査証跡に記録）")
    ap.add_argument("--no-redact", action="store_true",
                    help="所見テキストの自動マスキングを無効にする (非推奨)")
    ap.add_argument("--contact",
                    help="要約の「組織のセキュリティ担当」を置き換える連絡先（例: #security チャンネル）。"
                         "設定ファイルの security_contact を渡す")
    args = ap.parse_args()
    if args.contact:
        _swap_contact(SUMMARY_TEXTS, args.contact)
    NO_SCRUB[0] = args.no_redact

    disc = load(args.discover, {}) or {}
    sec = load(args.secrets, {}) or {}
    cfgsum = load(args.config, {}) or {}
    state = load(args.state, {}) or {}
    verdicts = collect_verdicts(args.verdicts)

    period = args.period or time.strftime("%Y年%m月")
    now = time.strftime("%Y-%m-%d %H:%M:%S %z")
    ident = disc.get("identity", {}) or {}
    envname = {"cowork": "Cowork", "claude_code": "Claude Code"}.get(disc.get("environment"), disc.get("environment"))

    # --- 所見の平坦化 ---
    rows = []
    for v in verdicts:
        for f in v.get("findings", []) or []:
            f = dict(f)
            for k in ("what", "evidence", "recommendation", "notes"):
                if k in f:
                    f[k] = scrub(f[k]) if not NO_SCRUB[0] else f[k]
            rows.append({
                "path": v.get("path", ""),
                "sha256": (v.get("sha256") or "")[:12],
                "target_kind": v.get("target_kind", ""),
                **f,
            })
    # 同一 (パス, ルール, 分類) の重複所見をまとめる (シークレット走査と設定走査の重なり対策)
    dedup, seen_keys = [], {}
    for r in rows:
        key = (r.get("path"), r.get("rule"), r.get("category"),
               str(r.get("what"))[:60], r.get("verdict"))
        if key in seen_keys:
            prev = seen_keys[key]
            try:
                prev["count"] = (int(prev.get("count") or 0)) + (int(r.get("count") or 0))
            except (TypeError, ValueError):
                pass
            if SEV_ORDER.get(r.get("severity"), 4) < SEV_ORDER.get(prev.get("severity"), 4):
                prev["severity"] = r.get("severity")
            continue
        seen_keys[key] = r
        dedup.append(r)
    duplicates_merged = len(rows) - len(dedup)
    rows = dedup

    confirmed = [r for r in rows if r.get("verdict") == "true_positive"]
    needs_human = [r for r in rows if r.get("verdict") == "needs_human"]
    false_pos = [r for r in rows if r.get("verdict") == "false_positive"]

    def sev_count(items, sev):
        return sum(1 for r in items if r.get("severity") == sev)

    sev_summary = {s: sev_count(confirmed, s) + sev_count(needs_human, s) for s in ("高", "中", "低", "情報")}


    # 低重大度は集約する（毎月 100 件超が並んで、要対応のものが埋もれるのを防ぐ）
    low = [r for r in confirmed + needs_human if r.get("severity") in ("低", "情報")]
    actionable = [r for r in confirmed if r.get("severity") not in ("低", "情報")]
    judge = [r for r in needs_human if r.get("severity") not in ("低", "情報")]

    warnings = list(disc.get("warnings") or [])
    _tc = (sec.get("candidate_files") or 0) + (cfgsum.get("candidate_files") or 0)
    unjudged = _tc > 0 and not verdicts
    if unjudged:
        warnings.append(
            f"候補 {_tc} ファイルに対する判定 JSON が 1 件もない。サブエージェント判定"
            "（SKILL.md §5）が実行されていないか、--verdicts のパスが違う。証跡として使えない。")
    if verdicts and not rows:
        warnings.append("判定レコードはあるが所見が 0 件。判定 JSON の findings が空でないか確認する。")
    if sec.get("truncated") or cfgsum.get("truncated"):
        warnings.append("ファイル数上限に達して列挙を打ち切ったルートがある: "
                        + ", ".join((sec.get("truncated_roots") or [])
                                    + (cfgsum.get("truncated_roots") or []))
                        + "。--max-files を上げるかルートを分割すること。")
    if disc.get("environment_confidence") in ("low", "none"):
        warnings.append(f"実行環境の判定の確度が低い（confidence={disc.get('environment_confidence')}）。")
    if _scrub_count[0] > SCRUB_ALERT_THRESHOLD:
        warnings.append(
            f"所見テキストへの自動マスキングが {_scrub_count[0]} 箇所発火した"
            f"（閾値 {SCRUB_ALERT_THRESHOLD}）。サブエージェントが生値を書いている可能性が高い。"
            "`references/subagent-prompts.md` の対訳表がプロンプトに入っているか確認すること。")

    all_roots = disc.get("content_roots") or []
    scanned = [r for r in all_roots if r.get("scan") and not r.get("needs_access")]
    not_scanned = [r for r in all_roots if not r.get("scan") and not r.get("needs_access")]
    unreadable = [r for r in all_roots if r.get("needs_access")]
    surf = disc.get("config_surface", []) or []
    cdirs = disc.get("config_dirs", []) or []

    L = []
    A = L.append

    def finding_lines(r):
        """所見 1 件を数行の箇条書きにする。1 行目にパスと該当箇所を必ず置く。"""
        where = r.get("where") or r.get("line") or ""
        if isinstance(where, int):
            where = f"{where} 行目" if where > 0 else "全体"
        loc = f"{r.get('path')}" + (f":{where}" if where else "")
        cat = str(CATEGORY_LABEL.get(r.get("category"), r.get("category")) or "").split(" (")[0]
        out = [f"[{r.get('severity')}] {loc}"]
        what = esc_nl(r.get("what"))
        try:
            cnt = int(r.get("count") or 0)
        except (TypeError, ValueError):
            cnt = 0
        out.append(f"    {cat} — {what}" + (f"（約{cnt}件）" if cnt > 1 else ""))
        if r.get("evidence"):
            out.append(f"    根拠: {esc_nl(r.get('evidence'))}")
        if r.get("recommendation"):
            out.append(f"    推奨: {esc_nl(r.get('recommendation'))}")
        if r.get("notes"):
            out.append(f"    備考: {esc_nl(r.get('notes'))}")
        return out

    # ---------------- ヘッダ ----------------
    A(f"# {period} Claude セキュリティセルフチェック結果")
    A("")
    ec = disc.get("execution_context") or {}
    org_line = args.account_label or ident.get("email_masked") or "不明"
    if ec.get("session_organization_uuid"):
        org_line += f" / 組織 {ec['session_organization_uuid']}（ランタイム由来・検証済み）"
    elif ident.get("organization_uuid"):
        org_line += f" / 組織 {ident['organization_uuid']}（設定ファイル由来）"
    else:
        org_line += " / 組織 不明（アカウント判定の根拠が未検証）"
    A(f"- 実施日時: {now}")
    A(f"- 実行環境: {envname}" + (f"（ホスト {esc(disc.get('hostname'))}）" if disc.get("hostname") else ""))
    A(f"- 実施者: {esc(args.operator) if args.operator else '（記入）'}")
    A(f"- 対象アカウント: {esc(org_line)}")
    _mode_label = {"auto": "オートモード（組織一致ルートは確認なしで走査）",
                   "approve": "承認モード（承認済みルートのみ走査）",
                   "unset": "未設定（初回セットアップ未実施）"}.get(disc.get("scan_mode"),
                                                                    str(disc.get("scan_mode")))
    _src = {"state": f"ユーザー設定 {disc.get('scan_mode_set_at') or ''}".strip(),
            "scheduled_run_but_unset": "スケジューラー実行だが初回セットアップ未実施のため走査せず",
            "unset": ""}.get(disc.get("scan_mode_source"), "")
    if disc.get("scheduled_run") and disc.get("scan_mode_source") == "state":
        _src += "、スケジューラー実行（本人の確認なし）"
    A(f"- 走査モード: {esc(_mode_label)}" + (f"（{esc(_src)}）" if _src else ""))
    A(f"- スキャナ: seccheck_scan.py v{esc(disc.get('scanner_version'))}"
      f" / サブエージェント起動: {esc(args.subagent_mode)}")
    if disc.get("home"):
        A(f"- `~` は `{esc(disc.get('home'))}` を指します")
    for note in (args.path_note or []):
        A(f"- {esc_nl(note)}")
    A("")
    A(f"対象範囲: この端末のローカルファイルのみ（{envname} 環境）。"
      "claude.ai 側のメモリや Projects、Slack / Google Drive などの外部サービスは対象外。"
      "もう一方の環境はその環境で別途実行したレポートを参照。")
    A("ファイルの削除・変更は一切していません。認証情報ファイル（.env / 秘密鍵など）は"
      "**中身を開かず**、置き場所・git 追跡状態・権限だけで判定しています。")
    A("検出値そのもの（氏名・番号・鍵）は記載しません。ファイルパスと該当箇所は記載します。")
    A("")

    # ---------------- 警告 ----------------
    if warnings:
        A("## 警告")
        A("")
        for w in warnings:
            A(f"- {esc_nl(w)}")
        A("")

    if disc.get("blocked"):
        A("## 走査していません（初回セットアップが必要）")
        A("")
        A(esc_nl(disc.get("block_reason")))
        A("")
        A("次の手順で走査範囲の合意を取ってから、もう一度実行してください。")
        A("")
        for i, r in enumerate(all_roots, 1):
            A(f"{i}. `{esc(r.get('path'))}`"
              f"（{esc(', '.join(r.get('kinds') or []))}"
              f" / アカウント {esc(r.get('account') or '不明')}）")
        A("")
        A("業務用のものは `state --approve-root`、個人用のものは `state --exclude-root` で登録し、"
          "`state --set-mode auto` でモードを記録してください。")
        A("")

    # ---------------- サマリ ----------------
    A("## サマリ")
    A("")
    A(f"- 要対応（確定・重大度 高/中）: {len(actionable)} 件")
    A(f"- 人の判断が必要（重大度 高/中）: {len(judge)} 件")
    A(f"- 低重大度・情報: {len(low)} 件（集約して後述）")
    A(f"- 誤検知として棄却: {len(false_pos)} 件")
    A(f"- 重大度内訳: 高 {sev_summary['高']} / 中 {sev_summary['中']}"
      f" / 低 {sev_summary['低']} / 情報 {sev_summary['情報']}")
    A(f"- 走査ルート: {len(scanned)} 走査 / {len(not_scanned)} 未確認で保留"
      f" / {len(unreadable)} 読めず（候補 {len(all_roots)}）")
    A(f"- 設定サーフェス: {len(surf)} 箇所 / 設定ディレクトリ {len(cdirs)} 個")
    A("")
    if disc.get("blocked"):
        verdict_line = "走査未実施（初回セットアップが必要）"
    elif unjudged:
        verdict_line = f"未判定（候補 {_tc} ファイルがサブエージェント判定を経ていません）"
    elif not actionable and not judge:
        verdict_line = "要対応なし"
    else:
        verdict_line = f"要対応 {len(actionable)} 件 / 要判断 {len(judge)} 件"
    A(f"総合判定: {verdict_line}")
    A("")

    # ---------------- 走査範囲 ----------------
    A("## 走査範囲")
    A("")
    if scanned:
        A("走査したルート:")
        for r in scanned:
            om = {True: "組織一致", False: "組織不一致（承認済み）", None: "属性なし（承認済み）"}.get(r.get("org_match"))
            A(f"- `{esc(r.get('path'))}` [{esc(', '.join(r.get('kinds') or []))}] {esc(om or '')}")
        A("")
    if not_scanned:
        A("今回走査しなかったルート（初回確認待ち）:")
        for r in not_scanned:
            A(f"- `{esc(r.get('path'))}` — {esc(r.get('confirm_reason') or '未承認')}")
        A("")
    if unreadable:
        A("読めなかったルート（アクセス許可が必要 / 既に存在しない）:")
        for r in unreadable:
            A(f"- `{esc(r.get('path'))}`")
        A("")
    exr = disc.get("skipped_excluded") or []
    if exr:
        A("ユーザーが恒久除外したルート:")
        for e in exr:
            A(f"- `{esc(e.get('path'))}`")
        A("")
    if cdirs:
        A("点検した設定ディレクトリ:")
        for c in cdirs:
            idt = c.get("identity") or {}
            A(f"- `{esc(c.get('path'))}`"
              f"{'（起動中）' if c.get('is_current') else ''}"
              f" アカウント {esc(idt.get('email_masked') or '不明')}"
              f" / 開いた履歴 {c.get('projects_existing', '-')}/{c.get('projects_recorded', '-')}"
              f" / 読取 {'可' if c.get('readable') else '不可'}")
        A("")
    for ss in (disc.get("synced_skills_by_dir") or []):
        A(f"- 有効なアカウントスキル（{esc(ss.get('config_dir'))}）: {ss.get('count')} 件"
          f" / 自作・共有 {esc(', '.join(ss.get('custom') or []) or 'なし')}"
          f" / manifest {esc(ss.get('manifest_sha256'))}")
    A("")

    # ---------------- 所見 ----------------
    A("## 要対応")
    A("")
    if actionable:
        for r in sorted(actionable, key=lambda x: SEV_ORDER.get(x.get("severity"), 4)):
            for ln in finding_lines(r):
                A(ln)
            A("")
    else:
        A("なし")
        A("")

    A("## 人の判断が必要")
    A("")
    if judge:
        for r in sorted(judge, key=lambda x: SEV_ORDER.get(x.get("severity"), 4)):
            for ln in finding_lines(r):
                A(ln)
            A("")
    else:
        A("なし")
        A("")

    A("## 低重大度・情報（集約）")
    A("")
    if low:
        agg = {}
        for r in low:
            path = str(r.get("path") or "")
            key = os.path.dirname(path) or path
            rule = r.get("rule") or "-"
            g = agg.setdefault((key, rule), {"n": 0, "example": path})
            g["n"] += 1
        # グループが多すぎる場合は 1 階層上へたたむ
        if len(agg) > 12:
            agg2 = {}
            for (key, rule), g in agg.items():
                k2 = os.path.dirname(key) or key
                t = agg2.setdefault((k2, rule), {"n": 0, "example": g["example"]})
                t["n"] += g["n"]
            agg = agg2
        for (key, rule), g in sorted(agg.items(), key=lambda kv: -kv[1]["n"]):
            A(f"- `{esc(key)}` 配下: {g['n']} 件（{esc(rule)}）")
        A("")
        A("低重大度はサブエージェントが確認済みで、対応不要と判定したものです。"
          "全件の内訳はレポートファイルの候補 JSON 側に残っています。")
    else:
        A("なし")
    A("")

    A("## 誤検知として棄却")
    A("")
    if false_pos:
        fp_agg = {}
        for r in false_pos:
            fp_agg[r.get("rule") or "-"] = fp_agg.get(r.get("rule") or "-", 0) + 1
        A(f"{len(false_pos)} 件。ルール別内訳:")
        for k, v in sorted(fp_agg.items(), key=lambda kv: -kv[1]):
            A(f"- {esc(k)}: {v} 件")
        A("")
        A("`state --clear-from-verdicts --target-kind content|config` で確認済みに登録すると"
          "次回からスキップされます。")
    else:
        A("なし")
    A("")

    # ---------------- 手動チェック ----------------
    A("## 手動チェック（このスキルでは自動確認できない項目）")
    A("")
    manual = list(disc.get("manual_check_required") or [])
    if unreadable:
        manual.append(f"アクセス許可が無くて読めなかったフォルダ {len(unreadable)} 件（上記参照）")
    if not_scanned:
        manual.append(f"初回確認待ちのルート {len(not_scanned)} 件を業務用／個人用に振り分ける")
    if (sec.get("files_skipped_large") or 0) or (cfgsum.get("files_skipped_large") or 0):
        manual.append(f"サイズ上限超で本文未走査のファイル "
                      f"{(sec.get('files_skipped_large') or 0) + (cfgsum.get('files_skipped_large') or 0)} 件")
    _links = cfgsum.get("symlinks_not_followed") or []
    _n_links = cfgsum.get("symlinks_not_followed_count") or len(_links)
    if _n_links:
        manual.append(f"リンク先を点検していないシンボリックリンク {_n_links} 件。"
                      "リンク先の CLAUDE.md やスキルの中身を手で確認する（例: "
                      + ", ".join(_links[:5]) + ("…" if _n_links > 5 else "") + "）")
    if sec.get("files_gitignored"):
        manual.append(f".gitignore で本文未走査 {sec.get('files_gitignored')} 件"
                      "（CSV/TSV/テキスト系は無視設定でも走査済み）")
    manual += [
        "Excel / PDF / Word の本文（本スキルはファイル名でしか判定していない）",
        "画像・スクリーンショット内の文字、暗号化・パスワード付きファイル",
        "走査対象に入っていないローカルフォルダ（ゴミ箱・ダウンロード・デスクトップ）",
        "証跡フォルダが同期対象（Drive / Dropbox）や git 配下になっていないか",
    ]
    for m in dict.fromkeys(manual):
        A(f"- ☐ {esc_nl(m)}")
    A("")

    # ---------------- 統計と証跡 ----------------
    A("## 機械走査の統計")
    A("")
    for label, key in (("列挙ファイル数", "files_seen"), ("本文走査", "files_scanned"),
                       ("除外パターンで除外", "files_excluded"),
                       (".gitignore で本文未走査", "files_gitignored"),
                       ("無視設定だが走査した文書/データ", "gitignored_but_scanned"),
                       ("認証情報ファイル（メタのみ）", "cred_files_metadata_only"),
                       ("前回から未変更でスキップ", "files_skipped_unchanged"),
                       ("既確認済みでスキップ", "files_skipped_cleared"),
                       ("確認済みルールで抑止したヒット", "hits_suppressed_by_cleared_path"),
                       ("サイズ上限超で未走査", "files_skipped_large"),
                       ("候補ファイル", "candidate_files"), ("候補ヒット", "candidate_hits")):
        A(f"- {label}: シークレット {sec.get(key) or 0} / 設定 {cfgsum.get(key) or 0}")
    dis = sec.get("rules_disabled_by_config") or {}
    if dis:
        A(f"- 設定で無効化したルール: {esc(json.dumps(dis, ensure_ascii=False))}")
    A("")

    A("## 監査証跡")
    A("")
    A(f"- スキャナバージョン: {esc(disc.get('scanner_version'))}")
    A(f"- 実行コンテキスト: entrypoint={esc(ec.get('entrypoint') or '-')}"
      f" / TTY={ec.get('is_tty')} / 非対話らしい={ec.get('likely_unattended')}"
      f" / アカウント判定の出どころ={esc(ec.get('identity_source'))}")
    A(f"- 承認済み組織 UUID: {esc(', '.join(disc.get('approved_organization_uuids') or []) or '未設定')}"
      f"（{esc(disc.get('org_allowlist_source') or '既定なし')}）")
    A(f"- 除外パターン: {esc(json.dumps(sec.get('excludes') or [], ensure_ascii=False))}")
    A(f"- 候補JSON: {esc(sec.get('candidates_file'))} / {esc(cfgsum.get('candidates_file'))}")
    A(f"- 判定レコード: {len(verdicts)} 件 / 重複統合 {duplicates_merged} 件")
    A(f"- 自動マスキング置換: {_scrub_count[0]} 箇所"
      + ("（無効化）" if NO_SCRUB[0] else f"（警告閾値 {SCRUB_ALERT_THRESHOLD}）"))
    if state:
        A(f"- 差分状態: 追跡 {len(state.get('files', {}))} ファイル"
          f" / 確認済みハッシュ {len(state.get('cleared', {}))}"
          f" / 確認済みパス {len(state.get('cleared_paths', {}) or {})}"
          f" / 前回実行 {esc(state.get('last_run') or '初回')}")
    A(f"- レポート生成: {now}")
    A("")
    A("このレポートはそのままセルフチェックの証跡として提出できます。"
      "誤りがある場合は該当行を修正し、修正者と日付を追記してください。")

    report = "\n".join(L) + "\n"
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(report)

    # ---------------- 要約（投稿・共有用） ----------------
    summary_files = []
    if args.summary_dir:
        os.makedirs(args.summary_dir, exist_ok=True)
        # 親投稿はタイトル1行のみ。内訳・補足はすべてスレッド返信側に置く
        # （チャンネル一覧を圧迫しないため）。
        parent_path = os.path.join(args.summary_dir, "title.txt")
        with open(parent_path, "w", encoding="utf-8") as f:
            f.write(f"{period}のClaudeセキュリティチェック結果\n")
        summary_files.append(parent_path)

        # スレッド返信は要約 1 通だけ。個別の所見（ファイルの場所など）は載せず、
        # 「何が問題か」と「何をするか」を問題の種類ごとに 1 行ずつ書く。
        # 個別の所見は実施者の手元のレポートにある。
        def bullet(problem, action):
            return [f"• {problem}", f"　→ {action}"]

        def problem_lines(items):
            files = {}
            for r in items:
                files.setdefault(r.get("category"), set()).add(r.get("path"))
            out = []
            for cat in sorted(files, key=lambda c: CATEGORY_RANK.get(c, len(CATEGORY_RANK))):
                t = SUMMARY_TEXTS["categories"].get(cat) or {
                    "problem": str(CATEGORY_LABEL.get(cat, cat) or "分類不明の所見"),
                    "action": SUMMARY_TEXTS["fallback_action"]}
                out += bullet(f"{t['problem']}（{len(files[cat])} ファイル）", t["action"])
            return out

        inc = SUMMARY_TEXTS["incomplete"]
        incomplete = []
        if disc.get("blocked"):
            incomplete += bullet(inc["blocked"]["problem"], inc["blocked"]["action"])
        elif unjudged:
            incomplete += bullet(inc["unjudged"]["problem"], inc["unjudged"]["action"])
        if unreadable:
            incomplete += bullet(inc["unreadable"]["problem"].format(n=len(unreadable)),
                                 inc["unreadable"]["action"])

        who = esc(args.operator) if args.operator else "（実施者不明）"
        S = [f"実施者: {who}（{envname}）"]
        if not actionable and not judge and not incomplete:
            S.append("対応が必要なことはありません。")
        if actionable:
            S += ["", "*対応が必要なこと*"] + problem_lines(actionable)
        if judge:
            S += ["", "*確認が必要なこと*（中身を見て、問題がなければ対応は不要）"]
            S += problem_lines(judge)
        if incomplete:
            S += ["", "*点検しきれなかったこと*"] + incomplete
        if low:
            S += ["", f"軽微なものが {len(low)} 件あります（対応は任意）。"]
        if actionable or judge or low:
            S += ["", f"どのファイルが該当するかは、実施者の手元のレポートにあります: {esc(args.out)}"]
        summary_path = os.path.join(args.summary_dir, "summary.md")
        with open(summary_path, "w", encoding="utf-8") as f:
            f.write("\n".join(S) + "\n")
        summary_files.append(summary_path)

    print(json.dumps({
        "report": args.out, "summary_files": summary_files,
        "blocked": bool(disc.get("blocked")),
        "actionable": len(actionable), "needs_human": len(judge),
        "low": len(low), "false_positive": len(false_pos),
        "severity": sev_summary, "chars": len(report),
        "redactions": _scrub_count[0],
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

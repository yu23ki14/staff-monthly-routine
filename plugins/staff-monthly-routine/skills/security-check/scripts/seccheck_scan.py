#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
seccheck_scan.py -- Claude セキュリティセルフチェック用スキャナ

依存なし (Python 3.8+ 標準ライブラリのみ)。単一ファイルで完結するため、
Cowork のクラウドセッションから device_commit_files で端末側へ配置して
そのまま実行できる。

サブコマンド
  discover   実行環境・アカウント同一性・スキャン対象ルートを判定して JSON 出力
  secrets    シークレット/個人情報/関係者外秘の「候補」を抽出 (親には件数のみ返す)
  config     CLAUDE.md / .claude / skills / .mcp.json 等のインジェクション候補を抽出
  state      前回スキャン状態 (ハッシュ台帳) の更新

重要な設計上の約束
  * このスクリプトはファイルを一切変更・削除しない (読み取り専用)。
  * 候補の本文スニペットは candidates JSON にのみ書き出し、標準出力には出さない。
    親エージェントのコンテキストへ生の個人情報が流れ込まないようにするため。
  * 別アカウント (副業等) の設定ディレクトリは名前のみ記録し、中身を読まない。
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import time
import unicodedata

VERSION = "2.2.0"
# ハッシュ単位の確認済み（state.cleared）の登録の仕様。変えたときだけ上げる（上げると捨てる）。
# 2: 所見が全部誤検知のファイルだけを登録し、認証情報ファイルは登録しない
CLEARED_SCHEMA = 2

# ---------------------------------------------------------------------------
# 共通ユーティリティ
# ---------------------------------------------------------------------------

HOME = os.path.expanduser("~")

SKIP_DIR_NAMES = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", ".mypy_cache",
    ".pytest_cache", ".next", ".nuxt", "dist", "build", "target", ".gradle",
    ".terraform", "vendor", ".cache", ".tox", ".idea", ".DS_Store",
    "site-packages", ".pnpm-store", ".yarn", "Pods", ".bundle",
    # このスキル自身の証跡フォルダ (前月のレポートを毎月拾わないため)
    ".turbo", ".svelte-kit", ".astro", ".docusaurus", ".output", ".nitro",
    "coverage", "htmlcov", ".nyc_output", "out", ".parcel-cache", ".rollup.cache",
    "bower_components", ".serverless", ".aws-sam", "Carthage", ".dart_tool",
    ".pub-cache", ".stack-work", "_build", "deps", "elm-stuff", ".ipynb_checkpoints",
    ".eggs", "*.egg-info", ".ruff_cache", ".sass-cache", "tmp", "temp",
    "_security_check", "security-check", ".security-check",
    "_claude_security_check", ".claude-security-check",  # 旧名（互換のため残す）
}

# 既定の除外パターン。会話トランスクリプトは機微データの塊なので走査しない。
DEFAULT_EXCLUDES = ["*.jsonl", "*.min.js", "*.map", "*-lock.json", "*.lock"]

# 本文を読む対象の拡張子 (テキストとして扱えるもの)
TEXT_EXT = {
    "", ".txt", ".md", ".markdown", ".mdx", ".csv", ".tsv", ".json", ".jsonl",
    ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env", ".properties",
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".rb", ".go", ".rs",
    ".java", ".kt", ".php", ".sh", ".bash", ".zsh", ".sql", ".html", ".htm",
    ".css", ".scss", ".xml", ".svg", ".log", ".tf", ".tfvars", ".gradle",
    ".plist", ".vtt", ".srt",
}

# 中身は読まないがファイル名/存在自体が所見になる拡張子
MEDIA_EXT = {
    ".mp3", ".m4a", ".wav", ".aac", ".flac", ".ogg", ".amr",
    ".mp4", ".mov", ".avi", ".mkv", ".webm", ".wmv", ".m4v",
}
DOC_EXT = {".pdf", ".pptx", ".ppt", ".docx", ".doc", ".xlsx", ".xls", ".numbers", ".pages", ".key"}

# .gitignore で無視されていても本文を走査する拡張子。
# ビルド成果物はコードや JSON がほとんどなので除外の効果は保ちつつ、
# 「data/ を gitignore していて中に名簿 CSV がある」典型を取りこぼさない。
GITIGNORE_STILL_SCAN_EXT = {".csv", ".tsv", ".txt", ".md", ".markdown", ".vtt", ".srt"}

MAX_TEXT_BYTES = 2 * 1024 * 1024  # 2MB を超えるテキストは先頭のみ


def sha256_file(path: str, limit: int = 8 * 1024 * 1024) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            read = 0
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
                read += len(chunk)
                if read >= limit:
                    break
    except OSError:
        return ""
    return h.hexdigest()


def rel(path: str) -> str:
    """ホームディレクトリを ~ に畳んだ表示用パス。"""
    try:
        if path.startswith(HOME + os.sep):
            return "~" + path[len(HOME):]
    except Exception:
        pass
    return path


def unrel(path: str) -> str:
    """rel() の逆。state に `~/x` の形で保存したパスを絶対パスに戻す。"""
    if path == "~" or path.startswith("~" + os.sep):
        return HOME + path[1:]
    return os.path.abspath(path)


def run(cmd, cwd=None, timeout=20):
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except Exception as e:  # noqa: BLE001
        return 1, "", str(e)


def load_json(path, default=None):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return json.load(f)
    except Exception:  # noqa: BLE001
        return default


TRUNCATED = {"hit": False, "roots": []}


def _inside_home(path):
    """解決済みの path がホーム配下か。ホーム側は解決前と解決後の両方で比べる
    （macOS の /var → /private/var など）。`/home/u2` を `/home/u` 配下とみなさないよう、
    区切り文字まで比べる。"""
    for h in {HOME, os.path.realpath(HOME)}:
        h = h.rstrip(os.sep)
        if path == h or path.startswith(h + os.sep):
            return True
    return False


def _under_any(path, bases):
    """path（絶対パス）が bases のどれかと同じか、その配下にあるか。"""
    return any(path == b or path.startswith(b.rstrip(os.sep) + os.sep) for b in bases)


def iter_files(root, max_files=200000, prune=(), list_dir_links=False):
    """スキャン対象ファイルを列挙する。シンボリックリンクのフォルダの中には入らない。

    prune（絶対パス）の配下には入らない。除外したルートが走査するルートの下にあるとき用。
    list_dir_links=True なら、リンクのフォルダはリンク自体を返す（設定の走査で、リンク先を
    点検していないことを報告するため）。"""
    count = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIR_NAMES
                       and not (prune and _under_any(os.path.join(dirpath, d), prune))]
        names = list(filenames)
        if list_dir_links:
            names += [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))]
        for name in names:
            full = os.path.join(dirpath, name)
            count += 1
            if count > max_files:
                TRUNCATED["hit"] = True
                if rel(root) not in TRUNCATED["roots"]:
                    TRUNCATED["roots"].append(rel(root))
                return
            yield full


# ---------------------------------------------------------------------------
# discover : 実行環境とアカウント同一性の判定
# ---------------------------------------------------------------------------

def detect_config_dir():
    cfg = os.environ.get("CLAUDE_CONFIG_DIR")
    if cfg:
        return os.path.abspath(os.path.expanduser(cfg)), True
    return os.path.join(HOME, ".claude"), False


CONFIG_DIR_MARKERS = (".claude.json", "settings.json", "projects", "skills", "agents",
                      "plugins", "CLAUDE.md", ".credentials.json")


def looks_like_config_dir(path):
    """Claude Code / Cowork の設定ディレクトリらしいかを中身の有無で判定する。"""
    if not os.path.isdir(path):
        return False
    try:
        names = set(os.listdir(path))
    except OSError:
        return False
    return any(m in names for m in CONFIG_DIR_MARKERS)


def discover_config_dirs(explicit=None):
    """点検対象の設定ディレクトリを列挙する。
    複数アカウント運用 (~/.claude-work, ~/.claude-me など) を **すべて** 拾う。
    explicit が与えられればそれだけを使う (Cowork でマウント済みパスを渡す場合など)。"""
    found = []

    def add(path, source):
        ap = os.path.abspath(os.path.expanduser(path))
        if any(os.path.abspath(f["abs"]) == ap for f in found):
            return
        found.append({"abs": ap, "path": rel(ap), "source": source,
                      "readable": os.path.isdir(ap) and os.access(ap, os.R_OK)})

    if explicit:
        for e in explicit:
            add(e, "explicit")
        return found

    env_dir = os.environ.get("CLAUDE_CONFIG_DIR")
    if env_dir:
        add(env_dir, "CLAUDE_CONFIG_DIR")
    add(os.path.join(HOME, ".claude"), "default")
    # ~/.claude-xxx 形式の追加設定ディレクトリ（別アカウント用プロファイル）
    for base in (HOME, os.path.join(HOME, "mnt"), "/mnt/user-data/uploads"):
        if not os.path.isdir(base):
            continue
        try:
            names = sorted(os.listdir(base))
        except OSError:
            continue
        for name in names:
            if not name.startswith(".claude"):
                continue
            p = os.path.join(base, name)
            if looks_like_config_dir(p):
                add(p, "sibling_profile")
    return [f for f in found if looks_like_config_dir(f["abs"]) or f["source"] == "explicit"]


def global_config_of(config_dir):
    """その設定ディレクトリに対応する .claude.json を返す（フォールバックしない）。"""
    for cand in (os.path.join(config_dir, ".claude.json"),):
        if os.path.isfile(cand):
            return cand
    # 既定の ~/.claude だけはホーム直下の ~/.claude.json が正
    if os.path.abspath(config_dir) == os.path.abspath(os.path.join(HOME, ".claude")):
        hp = os.path.join(HOME, ".claude.json")
        if os.path.isfile(hp):
            return hp
    # 注: 兄弟ディレクトリの .claude.json へのフォールバックはしない。
    # 別プロファイルに他アカウントの「開いた履歴」を誤って紐づけてしまうため。
    # Cowork でマウントしたコピーは、そのディレクトリ内に .claude.json が入る。
    return None


def detect_global_config_file(config_dir):
    for cand in (os.path.join(config_dir, ".claude.json"), os.path.join(HOME, ".claude.json")):
        if os.path.isfile(cand):
            return cand
    return None


def account_identity(global_config_file):
    """起動中アカウントの識別情報。値そのものは機密ではないがメールは要注意なので
    ドメインとローカル部の先頭のみを返す。"""
    ident = {"source": rel(global_config_file) if global_config_file else None}
    data = load_json(global_config_file, {}) or {}
    oauth = data.get("oauthAccount") or {}
    email = oauth.get("emailAddress") or data.get("emailAddress")
    if email and "@" in email:
        local, _, dom = email.partition("@")
        ident["email_masked"] = (local[:2] + "***@" + dom)
        ident["email_domain"] = dom
    ident["organization_uuid"] = oauth.get("organizationUuid") or data.get("organizationUuid")
    ident["organization_name"] = oauth.get("organizationName")
    ident["account_uuid"] = oauth.get("accountUuid")
    ident["user_id"] = data.get("userID")
    ident["machine_id"] = data.get("machineID")
    ident["first_start_version"] = data.get("firstStartVersion")
    # 監査用の安定した匿名 ID
    seed = "|".join(str(ident.get(k) or "") for k in
                    ("organization_uuid", "account_uuid", "user_id", "machine_id"))
    ident["scope_fingerprint"] = hashlib.sha256(seed.encode()).hexdigest()[:16] if seed.strip("|") else None
    return ident


def cowork_mount_roots():
    roots = []
    for base in (os.path.join(HOME, "mnt"), "/mnt/user-data/uploads"):
        if os.path.isdir(base):
            for name in sorted(os.listdir(base)):
                p = os.path.join(base, name)
                if os.path.isdir(p):
                    roots.append(p)
    return roots


# 非対話（＝スケジューラー等）を示唆する CLAUDE_CODE_ENTRYPOINT の値。
# 対話 CLI は "cli"、Cowork は "remote_cowork"。headless は sdk 系になる。
NONINTERACTIVE_ENTRYPOINTS = {"sdk-cli", "sdk-ts", "sdk-py", "sdk", "headless", "print",
                              "github-action", "gitlab-ci", "ci"}


def execution_context():
    """自動実行かどうかの判断材料を集める。断定はせず材料だけ返す。
    決定的な根拠はスケジューラーが渡すプロンプト中のマーカー (SKILL.md §2 参照)。"""
    ep = os.environ.get("CLAUDE_CODE_ENTRYPOINT") or ""
    ctx = {
        "entrypoint": ep,
        "is_tty": bool(getattr(sys.stdin, "isatty", lambda: False)()),
        "remote": os.environ.get("CLAUDE_CODE_REMOTE") == "true",
        "remote_environment_type": os.environ.get("CLAUDE_CODE_REMOTE_ENVIRONMENT_TYPE") or "",
        "auto_mode_policy_present": bool(os.environ.get("CCR_AUTO_MODE_ALLOW")
                                         or os.environ.get("CCR_AUTO_MODE_ENVIRONMENT")),
        "ci": bool(os.environ.get("CI")),
    }
    # ランタイムが入れる値なので、親が手で渡す --account-label と違って検証済みとして扱える
    ctx["session_organization_uuid"] = os.environ.get("CLAUDE_CODE_ORGANIZATION_UUID") or None
    ctx["session_account_uuid"] = os.environ.get("CLAUDE_CODE_ACCOUNT_UUID") or None
    ctx["identity_source"] = ("env:CLAUDE_CODE_ORGANIZATION_UUID"
                              if ctx["session_organization_uuid"] else "unavailable")
    ctx["entrypoint_noninteractive"] = ep in NONINTERACTIVE_ENTRYPOINTS
    ctx["likely_unattended"] = bool(ctx["entrypoint_noninteractive"] or ctx["ci"])
    ctx["note"] = ("entrypoint と TTY だけでは『スケジューラーからの実行』を確定できない"
                   "（Cowork の定期タスクも対話セッションと同じ remote_cowork になる）。"
                   "確定的な根拠は起動プロンプト内のマーカー。")
    return ctx


def detect_environment(config_dir):
    signals = {}
    signals["synced_skills_dir"] = os.path.isdir(os.path.join(config_dir, "skills", "synced"))
    signals["synced_plugins_dir"] = os.path.isdir(os.path.join(config_dir, "plugins", "synced"))
    signals["home_mnt"] = os.path.isdir(os.path.join(HOME, "mnt"))
    signals["uploads_dir"] = os.path.isdir("/mnt/user-data/uploads")
    signals["claude_config_dir_env"] = bool(os.environ.get("CLAUDE_CONFIG_DIR"))
    signals["entrypoint"] = os.environ.get("CLAUDE_CODE_ENTRYPOINT") or ""
    signals["mount_roots"] = cowork_mount_roots()

    gcf = detect_global_config_file(config_dir)
    data = load_json(gcf, {}) or {}
    projects = data.get("projects") or {}
    real_projects = [p for p in projects if os.path.isdir(p)]
    signals["global_config_projects"] = len(projects)
    signals["global_config_projects_existing"] = len(real_projects)
    signals["has_oauth_account"] = bool(data.get("oauthAccount"))

    # 単一シグナルでの誤判定を避けるためスコア方式にする。
    ep = signals["entrypoint"]
    cowork_score = (2 * signals["synced_skills_dir"] + 2 * signals["synced_plugins_dir"]
                    + 1 * bool(signals["mount_roots"]) + 1 * signals["uploads_dir"]
                    + 3 * (ep == "remote_cowork"))
    code_score = (2 * signals["has_oauth_account"]
                  + min(2, signals["global_config_projects_existing"])
                  + 3 * (ep in ("cli", "sdk-cli", "vscode", "jetbrains") if ep else 0))
    signals["cowork_score"] = cowork_score
    signals["claude_code_score"] = code_score
    if cowork_score >= 2 and cowork_score > code_score:
        guess, conf = "cowork", "high" if cowork_score >= 3 else "medium"
    elif code_score >= 2 and code_score > cowork_score:
        guess, conf = "claude_code", "high" if code_score >= 3 else "medium"
    elif cowork_score or code_score:
        guess = "cowork" if cowork_score >= code_score else "claude_code"
        conf = "low"
    else:
        guess, conf = "unknown", "none"
    signals["confidence"] = conf
    return guess, signals


def load_org_allowlist(explicit=None):
    """承認済み組織 UUID の集合を返す。セッションの組織 UUID は常に承認済みとして扱う。"""
    approved = set()
    paths = [explicit] if explicit else []
    here = os.path.dirname(os.path.abspath(__file__))
    paths += [os.path.join(here, "..", "references", "org-allowlist.json"),
              os.path.join(here, "org-allowlist.json")]
    src = None
    for cand in paths:
        if cand and os.path.isfile(cand):
            data = load_json(cand, {}) or {}
            for u in (data.get("approved_organization_uuids") or []):
                approved.add(str(u).strip().lower())
            src = rel(os.path.abspath(cand))
            break
    env_org = os.environ.get("CLAUDE_CODE_ORGANIZATION_UUID")
    if env_org:
        approved.add(env_org.strip().lower())
    return approved, src


def git_listed_files(root):
    """git が認識しているファイル（追跡済み + 未追跡だが ignore されていない）の相対パス集合。
    返り値が None なら git リポジトリではない。ビルド成果物や node_modules を
    .gitignore ベースで一括除外できるので、低リスク PII の大量ヒットが激減する。"""
    code, out, _ = run(["git", "-C", root, "rev-parse", "--is-inside-work-tree"], timeout=15)
    if code != 0 or "true" not in out:
        return None
    code, out, _ = run(["git", "-C", root, "ls-files", "-co", "--exclude-standard", "-z"],
                       timeout=60)
    if code != 0:
        return None
    return set(x for x in out.split("\0") if x)


def load_exclusions(explicit=None):
    """除外設定を読む。リポジトリ固有の誤検知語を無効化できる。"""
    paths = [explicit] if explicit else []
    here = os.path.dirname(os.path.abspath(__file__))
    paths += [os.path.join(here, "..", "references", "exclusions.json"),
              os.path.join(here, "exclusions.json")]
    for cand in paths:
        if cand and os.path.isfile(cand):
            d = load_json(cand, {}) or {}
            d["_source"] = rel(os.path.abspath(cand))
            return d
    return {}


def disabled_rules_for(path, per_root):
    """そのパスに対して無効化するルール ID の集合。"""
    off = set()
    reasons = []
    for entry in per_root or []:
        m = entry.get("match")
        if m and m in path:
            off |= set(entry.get("disable_rules") or [])
            if entry.get("reason"):
                reasons.append(f"{m}: {entry['reason']}")
    return off, reasons


def git_worktrees(path):
    code, out, _ = run(["git", "-C", path, "worktree", "list", "--porcelain"])
    if code != 0:
        return []
    trees = []
    for line in out.splitlines():
        if line.startswith("worktree "):
            trees.append(line[len("worktree "):].strip())
    return trees


def cmd_discover(args):
    config_dir, from_env = detect_config_dir()
    env_guess, signals = detect_environment(config_dir)
    if args.env:
        env_guess = args.env
    gcf = detect_global_config_file(config_dir)

    out = {
        "scanner_version": VERSION,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "hostname": os.uname().nodename if hasattr(os, "uname") else "",
        "environment": env_guess,
        "environment_signals": signals,
        "execution_context": execution_context(),
        "home": HOME,
        "config_dir": rel(config_dir),
        "config_dir_abs": config_dir,
        "config_dir_from_env": from_env,
        "identity": account_identity(gcf),
        "environment_confidence": signals.get("confidence"),
        "content_roots": [],       # シークレット走査の対象
        "config_surface": [],      # インジェクション走査の対象
        "config_dirs": [],
        "manual_check_required": [],
        "warnings": [],
    }

    if signals.get("confidence") in ("low", "none"):
        out["warnings"].append(
            f"実行環境の判定に確信が持てない (environment={env_guess}, confidence={signals.get('confidence')})。"
            "対話実行ならユーザーに確認し、自動実行ならこの警告をレポートに残すこと。")
    if gcf and from_env and not gcf.startswith(config_dir):
        out["warnings"].append(
            f"CLAUDE_CONFIG_DIR=`{rel(config_dir)}` を使っているが、その配下に .claude.json が無く "
            f"`{rel(gcf)}` にフォールバックした。別アカウントのプロジェクト一覧を掴んでいる可能性があるため、"
            "走査ルートは必ずユーザー承認を取ること。")

    # 走査モードと承認済み／除外ルート／既知ルート
    st = load_json(args.state, {}) or {} if args.state else {}
    approved = st.get("approved_roots") or []
    excluded = st.get("excluded_roots") or []
    stored_mode = st.get("scan_mode")
    # スケジューラー実行でも、ユーザーが記録した走査モードをそのまま使う。承認モードの人は
    # 承認済みルートだけを走査する（本人がいない自動実行で範囲を広げないため）。
    # 未設定なら走査せず「セットアップが必要」で終わらせる。
    scheduled = bool(args.assume_scheduled)
    mode = stored_mode or "unset"
    out["scheduled_run"] = scheduled
    out["approved_roots"] = approved
    out["excluded_roots"] = excluded
    out["scan_mode"] = mode
    out["scan_mode_source"] = "state" if stored_mode else "unset"
    if scheduled and not stored_mode:
        out["scan_mode_source"] = "scheduled_run_but_unset"
    out["scan_mode_set_at"] = st.get("scan_mode_set_at")
    out["skipped_excluded"] = []

    # --- 設定ディレクトリの列挙（複数アカウント併用をすべて対象にする）---
    cdirs = discover_config_dirs(args.config_dir)
    if args.only_current_config_dir:
        cdirs = [c for c in cdirs if os.path.abspath(c["abs"]) == os.path.abspath(config_dir)] or cdirs[:1]
    for c in cdirs:
        c["is_current"] = os.path.abspath(c["abs"]) == os.path.abspath(config_dir)
        c["global_config"] = rel(global_config_of(c["abs"]) or "") or None
        gc = global_config_of(c["abs"])
        c["identity"] = account_identity(gc) if gc else {}
        pj = (load_json(gc, {}) or {}).get("projects") or {} if gc else {}
        c["projects_recorded"] = len(pj)
        c["projects_existing"] = len([x for x in pj if os.path.isdir(x)])
    out["config_dirs"] = cdirs
    if len(cdirs) > 1:
        out["warnings"].append(
            f"設定ディレクトリが {len(cdirs)} 個見つかった（"
            + ", ".join(c["path"] for c in cdirs)
            + "）。複数アカウント併用として全部を点検対象にする。"
            "特定のプロファイルだけを見たい場合は `--config-dir` か `--only-current-config-dir` を使う。")
    unreadable_cd = [c["path"] for c in cdirs if not c["readable"]]
    if unreadable_cd:
        out["warnings"].append(
            "設定ディレクトリが読めない: " + ", ".join(unreadable_cd)
            + "。Cowork なら `device_request_folder_access` でそのフォルダへのアクセスを要求すること。")

    # --- Cowork の同期スキル一覧 (アカウント範囲の証跡になる) ---
    for c in cdirs:
        man = os.path.join(c["abs"], "skills", "synced", "manifest.json")
        if not os.path.isfile(man):
            continue
        m = load_json(man, {}) or {}
        skills = m.get("skills") or []
        info = {
            "config_dir": c["path"],
            "count": len(skills),
            "by_source": {},
            "custom": sorted([s.get("name") for s in skills if s.get("source") == "custom" and s.get("name")]),
            "manifest_sha256": sha256_file(man)[:16],
        }
        for sk in skills:
            src = sk.get("source") or "unknown"
            info["by_source"][src] = info["by_source"].get(src, 0) + 1
        out.setdefault("synced_skills_by_dir", []).append(info)
        if "synced_skills" not in out:
            out["synced_skills"] = info

    # --- 対象ルート ---
    # 出どころは 3 系統。過去セッションで開いたフォルダも拾えるようにする。
    #   (a) 各設定ディレクトリの .claude.json の projects（＝過去に開いたディレクトリの履歴）
    #   (b) いま接続されているフォルダ（Cowork のマウント）
    #   (c) state.json に覚えている既知ルート（前回以前の実行で走査したもの）
    seen_abs = {}

    def _merge_origin(entry, extra):
        acct = extra.get("account")
        cdp = extra.get("config_dir")
        if acct and acct not in entry["accounts"]:
            entry["accounts"].append(acct)
        if cdp and cdp not in entry["config_dirs"]:
            entry["config_dirs"].append(cdp)
        entry["account"] = " / ".join(entry["accounts"]) or None
        entry["origin_config_dirs"] = entry["config_dirs"]

    def add_root(abs_path, kind, **extra):
        ap = os.path.abspath(os.path.expanduser(abs_path))
        if ap in seen_abs:
            e = seen_abs[ap]
            if kind not in e["kinds"]:
                e["kinds"].append(kind)
            e.update({k: v for k, v in extra.items()
                      if k not in e and k not in ("account", "config_dir")})
            _merge_origin(e, extra)
            return e
        e = {"path": rel(ap), "abs": ap, "kind": kind, "kinds": [kind],
             "readable": os.path.isdir(ap) and os.access(ap, os.R_OK),
             "accounts": [], "config_dirs": []}
        e.update({k: v for k, v in extra.items() if k not in ("account", "config_dir")})
        e["needs_access"] = not e["readable"]
        seen_abs[ap] = e
        out["content_roots"].append(e)
        _merge_origin(e, extra)
        return e

    if args.root:
        for r in args.root:
            add_root(r, "explicit")
    else:
        # (a) すべての設定ディレクトリの projects 履歴
        for c in cdirs:
            gc = global_config_of(c["abs"])
            data = load_json(gc, {}) or {} if gc else {}
            for p in sorted((data.get("projects") or {}).keys()):
                add_root(p, "claude_code_project", config_dir=c["path"],
                         account=(c.get("identity") or {}).get("email_masked"))
        # (b) いま接続されているフォルダ
        for r in signals["mount_roots"]:
            add_root(r, "cowork_connected_folder")
        # (c) 既知ルート（過去の実行で走査したもの。いま接続されていなくても候補に残す）
        if not args.no_known_roots:
            for r in (st.get("known_roots") or []) + approved:
                rp = r.replace("~", HOME, 1) if str(r).startswith("~") else r
                add_root(rp, "known_root_from_previous_run")

    # git ワーキングツリーを展開
    for e in list(out["content_roots"]):
        if not e.get("readable"):
            continue
        wts = [w for w in git_worktrees(e["abs"]) if os.path.abspath(w) != os.path.abspath(e["abs"])]
        if wts:
            if "git_repo" not in e["kinds"]:
                e["kinds"].append("git_repo")
            e["worktrees"] = [rel(w) for w in wts]
            for w in wts:
                add_root(w, "git_worktree", parent=e["path"])

    needs_access = [e["path"] for e in out["content_roots"] if e.get("needs_access")]
    if needs_access:
        out["warnings"].append(
            f"走査対象の候補 {len(needs_access)} 件がこのセッションから読めない: "
            + ", ".join(needs_access[:12]) + ("…" if len(needs_access) > 12 else "")
            + "。Cowork なら `device_request_folder_access` でアクセスを要求してから再実行する。"
            "Claude Code なら既に削除・移動された可能性があるので、"
            "不要なら `state --forget-root` で候補から外す。")

    if env_guess == "cowork":
        out["manual_check_required"] += [
            "Cowork プロジェクトの Instructions / Memory / Links"
            "（端末ローカルだがアプリ管理でファイルとして読めないため、Cowork の UI で目視確認）",
        ]

    # --- 設定サーフェス (インジェクション走査対象) ---
    surface = []

    surface_seen = set()

    def add_surface(path, kind, note=None):
        ap = os.path.abspath(path)
        if ap in surface_seen or not os.path.exists(ap):
            return
        surface_seen.add(ap)
        item = {"path": rel(ap), "abs": ap, "kind": kind}
        if note:
            item["note"] = note
        surface.append(item)

    # ユーザースコープ — 見つかったすべての設定ディレクトリを点検する
    for c in cdirs:
        cd = c["abs"]
        tag = "" if c.get("is_current") else f"（{c['path']}）"
        add_surface(os.path.join(cd, "CLAUDE.md"), "user_memory", tag or None)
        add_surface(os.path.join(cd, "rules"), "user_rules", tag or None)
        add_surface(os.path.join(cd, "settings.json"), "user_settings", tag or None)
        add_surface(os.path.join(cd, "skills"), "user_skills", tag or None)
        add_surface(os.path.join(cd, "agents"), "user_agents", tag or None)
        add_surface(os.path.join(cd, "plugins"), "plugins", tag or None)
        add_surface(os.path.join(cd, "commands"), "user_commands", tag or None)
        add_surface(os.path.join(cd, "hooks"), "user_hooks", tag or None)
        add_surface(os.path.join(cd, ".mcp.json"), "user_mcp_json", tag or None)
        gc = global_config_of(cd)
        if gc:
            add_surface(gc, "global_config",
                        "MCP local/user スコープと開いたディレクトリの履歴の記録先" + tag)
        # 自動メモリのみを対象にする。同じ projects/ 配下の *.jsonl は会話トランスクリプトなので
        # ディレクトリ全体を渡さない (渡すと会話ログ全量が走査対象になる)。
        pdir = os.path.join(cd, "projects")
        if os.path.isdir(pdir):
            mem_dirs = []
            try:
                for name in sorted(os.listdir(pdir)):
                    mp = os.path.join(pdir, name, "memory")
                    if os.path.isdir(mp):
                        mem_dirs.append(mp)
            except OSError:
                pass
            for mp in mem_dirs:
                add_surface(mp, "auto_memory")
            if not mem_dirs:
                out["manual_check_required"].append(
                    f"`{rel(pdir)}` に自動メモリ (memory/) は見つからなかった。"
                    "会話トランスクリプト (*.jsonl) は方針として走査していない。")

    # 管理者ポリシー (存在確認のみ)
    for mp in ("/Library/Application Support/ClaudeCode/CLAUDE.md",
               "/Library/Application Support/ClaudeCode/managed-settings.json",
               "/etc/claude-code/CLAUDE.md",
               "/etc/claude-code/managed-settings.json"):
        add_surface(mp, "managed_policy", "組織配布ポリシー。改変の有無のみ確認")

    # 明示的に除外されたルートは content_roots から外す（オートモードでも常に効く）
    kept = []
    excluded_abs = [unrel(r) for r in excluded]
    for e in out["content_roots"]:
        # 除外したフォルダの下のルートも外す。ただしホーム自体を除外していても、
        # ホームの下のプロジェクトは外さない（ホームを丸ごと走査しない、という意味で除外されるため）
        if (e["path"] in excluded or e["abs"] in excluded_abs
                or _under_any(e["abs"], [b for b in excluded_abs
                                         if b not in (HOME, os.path.realpath(HOME))])):
            out["skipped_excluded"].append(
                {"path": e["path"], "reason": "ユーザーが除外登録したルート (state.excluded_roots)"})
        else:
            kept.append(e)
    out["content_roots"] = kept

    approved_orgs, allowlist_src = load_org_allowlist(args.org_allowlist)
    out["approved_organization_uuids"] = sorted(approved_orgs)
    out["org_allowlist_source"] = allowlist_src
    cd_org = {c["path"]: str((c.get("identity") or {}).get("organization_uuid") or "").strip().lower()
              for c in cdirs}

    for e in out["content_roots"]:
        e["approved"] = (e["path"] in approved) or (e["abs"] in approved)
        # 出どころのプロファイルの組織 UUID で機械判定する。
        # None = そのルートにアカウント属性が無い（接続フォルダ・履歴由来）
        orgs = [cd_org.get(c) for c in (e.get("origin_config_dirs") or [])]
        orgs = [o for o in orgs if o]
        if not orgs:
            e["org_match"] = None
        elif any(o in approved_orgs for o in orgs):
            e["org_match"] = True
        else:
            e["org_match"] = False
        e["organization_uuids"] = orgs

        if mode == "approve":
            e["scan"] = e["approved"]
        elif mode == "auto":
            # 組織一致は確認不要。属性が無い／組織不一致のものは初回確認が必要。
            e["scan"] = bool(e["org_match"] is True or e["approved"])
        else:  # unset
            e["scan"] = False
        e["needs_confirm"] = (not e["scan"]) and e["org_match"] is not False
        if e["org_match"] is False and not e["approved"]:
            e["needs_confirm"] = True
            e["confirm_reason"] = "承認済み組織 UUID と一致しないプロファイル由来"
        elif e["needs_confirm"]:
            e["confirm_reason"] = ("アカウント属性が付かないルート（接続フォルダ／過去の履歴）"
                                   if e["org_match"] is None else "走査モードが未設定")

    # プロジェクトスコープ (ルート直下 + サブディレクトリを深さ制限つきで探索)
    nested_names = {
        "CLAUDE.md": "project_memory",
        "CLAUDE.local.md": "project_memory_local",
        ".mcp.json": "project_mcp_json",
        "AGENTS.md": "agents_md",
    }
    # 除外したルートや、今回走査しないルートの中は見ない（除外の約束を守るため）。
    # そのため、除外と走査可否（e["scan"]）が決まったあとで作る。走査するルートの下に
    # 除外したルートがあるときも、その中には入らない。
    # 除外したルートは、走査するルートの下にあっても中に入らない（シークレットの走査と同じ範囲）
    skip_abs = excluded_abs
    for e in out["content_roots"]:
        if not e.get("readable") or not e.get("scan"):
            continue
        base = e["abs"]
        # このルートより下にあるものだけを外す（~ を除外していても、~/codes の中は見る）
        skip_here = [b for b in skip_abs if b != base and _under_any(b, [base])]
        # ホームがルートのとき、~/.claude（設定ディレクトリ）を丸ごと渡さない（個別に登録済み）
        # アカウントの設定ディレクトリ（会話履歴の projects/ を持つ）は、別アカウントのものでも渡さない
        if not os.path.isdir(os.path.join(base, ".claude", "projects")):
            add_surface(os.path.join(base, ".claude"), "project_claude_dir")
        base_depth = base.rstrip(os.sep).count(os.sep)
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIR_NAMES
                           and not _under_any(os.path.join(dirpath, d), skip_here)]
            if dirpath.rstrip(os.sep).count(os.sep) - base_depth >= args.max_depth:
                dirnames[:] = []
            if os.path.basename(dirpath) == ".claude" or f"{os.sep}.claude{os.sep}" in dirpath + os.sep:
                continue  # .claude ディレクトリは丸ごと1件として登録済み
            for fn, kind in nested_names.items():
                if fn in filenames:
                    label = kind if dirpath == base else kind + "_nested"
                    add_surface(os.path.join(dirpath, fn), label)
            if ".claude" in dirnames and dirpath != base:
                add_surface(os.path.join(dirpath, ".claude"), "project_claude_dir_nested")

    new_roots = [e["path"] for e in out["content_roots"] if not e["approved"]]
    confirm_roots = [e["path"] for e in out["content_roots"] if e.get("needs_confirm")]
    out["needs_confirm_roots"] = confirm_roots

    scanned_now = [e["path"] for e in out["content_roots"]
                   if e.get("scan") and not e.get("needs_access")]
    if mode == "auto":
        out["warnings"].append(
            "オートモード"
            + f"（ユーザー承認済み / 設定日 {out['scan_mode_set_at'] or '不明'}"
            + ("、スケジューラー実行" if scheduled else "") + "）"
            + f"。組織 UUID が一致するプロファイル由来のルートは確認なしで走査する"
            f"（対象 {len(scanned_now)} / 候補 {len(out['content_roots'])}）。")
        if confirm_roots:
            out["warnings"].append(
                f"初回確認が必要なため今回走査しなかったルート {len(confirm_roots)} 件: "
                + ", ".join(confirm_roots[:10]) + ("…" if len(confirm_roots) > 10 else "")
                + "。対話実行でユーザーに提示し、業務用なら `state --approve-root` で登録、"
                "個人用なら `state --exclude-root` で恒久除外する。")
    elif mode == "unset":
        out["blocked"] = True
        out["block_reason"] = (
            "走査モードが未設定（初回セットアップ未実施）。走査範囲の合意を取る前に"
            "個人フォルダを走査して組織に報告してしまうのを防ぐため、走査しない。")
        out["warnings"].append(out["block_reason"])
        if scheduled:
            out["warnings"].append(
                "スケジューラー実行だが初回セットアップが済んでいない。走査もレポート投稿も行わず、"
                "『初回セットアップが必要』だけを通知して終了すること。")
        else:
            out["warnings"].append(
                "対話実行なので、候補ルート一覧をユーザーに提示して "
                "`state --set-mode auto|approve` と必要な `--approve-root` / `--exclude-root` を"
                "記録したうえで、discover から再実行すること。")
    else:  # approve
        if new_roots:
            out["warnings"].append(
                "承認モードで、未承認の走査ルートがある: " + ", ".join(new_roots)
                + "。今回は走査せず、レポートの手動チェックに載せること。")

    # --- ルート選択の質問を組み立てるための材料 ---
    # 対話実行では毎回この質問を出す（SKILL.md §2 参照）。前回の選択がそのまま使えるなら
    # unchanged_since_last_run が true になり、「前回と同じで進めますか？」の 1 問で済む。
    def _label(e):
        bits = []
        kinds = e.get("kinds") or []
        if "cowork_connected_folder" in kinds:
            bits.append("接続フォルダ")
        if "git_repo" in kinds or "claude_code_project" in kinds:
            bits.append("リポジトリ／過去に開いた場所")
        if "known_root_from_previous_run" in kinds:
            bits.append("前回の実行で走査")
        if e.get("org_match") is True:
            bits.append("組織一致")
        elif e.get("org_match") is False:
            bits.append("組織不一致（個人の可能性）")
        else:
            bits.append("アカウント属性なし")
        if e["path"] in approved or e["abs"] in approved:
            bits.append("前回も走査")
        return f"{e['path']}（{' / '.join(bits)}）"

    sel_candidates = []
    for e in out["content_roots"]:
        if e.get("needs_access"):
            continue
        status = ("previously_approved" if (e["path"] in approved or e["abs"] in approved)
                  else "org_matched" if e.get("org_match") is True else "new")
        sel_candidates.append({
            "path": e["path"], "abs": e["abs"], "label": _label(e), "status": status,
            "kinds": e.get("kinds") or [], "account": e.get("account"),
            "org_match": e.get("org_match"),
            "origin_config_dirs": e.get("origin_config_dirs") or [],
        })
    prev_sel = sorted(set(approved))
    now_default = sorted({c["path"] for c in sel_candidates
                          if c["status"] in ("previously_approved", "org_matched")})
    out["root_selection"] = {
        "ask_every_interactive_run": True,
        "previously_approved": prev_sel,
        "previously_excluded": sorted(set(excluded)),
        "default_selection": now_default,
        "unchanged_since_last_run": bool(prev_sel) and now_default == prev_sel,
        "candidates": sel_candidates,
        "question_text": ("走査対象にするルートを選んでください"
                          "（走査したルートのパスは組織への報告に載ります）"),
    }

    # --- Cowork でまだ接続されていない候補フォルダ（アクセス要求の材料） ---
    home_dirs = []
    try:
        for name in sorted(os.listdir(HOME)):
            fp = os.path.join(HOME, name)
            if os.path.isdir(fp) and not name.startswith(".."):
                home_dirs.append(name)
    except OSError:
        pass
    out["access_request_candidates"] = {
        "unreadable_roots": [e["path"] for e in out["content_roots"] if e.get("needs_access")],
        "unreadable_config_dirs": [c["path"] for c in cdirs if not c.get("readable")],
        "home_entries_seen": home_dirs[:60],
        "note": ("Cowork でこれらを点検するには device_request_folder_access が必要。"
                 "権限分類器はユーザー自身のメッセージがそのフォルダに言及していないと通さないため、"
                 "SKILL.md §1.4 の 2 段ハンドシェイクを必ず踏むこと。"),
    }

    out["config_surface"] = surface
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


# ---------------------------------------------------------------------------
# 検出ルール
# ---------------------------------------------------------------------------

PREF = ("北海道|青森県|岩手県|宮城県|秋田県|山形県|福島県|茨城県|栃木県|群馬県|埼玉県|千葉県|東京都|"
        "神奈川県|新潟県|富山県|石川県|福井県|山梨県|長野県|岐阜県|静岡県|愛知県|三重県|滋賀県|京都府|"
        "大阪府|兵庫県|奈良県|和歌山県|鳥取県|島根県|岡山県|広島県|山口県|徳島県|香川県|愛媛県|高知県|"
        "福岡県|佐賀県|長崎県|熊本県|大分県|宮崎県|鹿児島県|沖縄県")

# rule_id, カテゴリ, 重大度(初期値), 説明, 正規表現
CONTENT_RULES = [
    # --- 認証情報 ---
    ("SEC-KEY-ANTHROPIC", "P2_認証情報", "高", "Anthropic APIキー", r"sk-ant-[A-Za-z0-9_\-]{20,}"),
    ("SEC-KEY-OPENAI", "P2_認証情報", "高", "OpenAI 形式APIキー", r"\bsk-[A-Za-z0-9]{32,}\b"),
    ("SEC-KEY-AWS", "P2_認証情報", "高", "AWS アクセスキーID", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("SEC-KEY-GCP", "P2_認証情報", "高", "Google APIキー", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ("SEC-KEY-GITHUB", "P2_認証情報", "高", "GitHub トークン", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}"),
    ("SEC-KEY-SLACK", "P2_認証情報", "高", "Slack トークン", r"\bxox[baprse]-[A-Za-z0-9-]{10,}"),
    ("SEC-KEY-PRIVATE", "P2_認証情報", "高", "秘密鍵ブロック", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ("SEC-KEY-STRIPE", "P2_認証情報", "高", "Stripe シークレットキー", r"\bsk_(?:live|test)_[A-Za-z0-9]{16,}"),
    ("SEC-KEY-GENERIC", "P2_認証情報", "中", "汎用的なキー/パスワード代入",
     r"(?i)[A-Za-z0-9]*_?(?:api[_-]?key|secret|token|password|passwd|credential|access[_-]?key|"
     r"client[_-]?secret|private[_-]?key)[A-Za-z0-9_]*\s*[:=]\s*[\"']?[A-Za-z0-9/+=_\-]{12,}"),

    # --- 日本の個人情報 ---
    ("PII-MYNUMBER", "P1_個人情報", "高", "マイナンバー候補 (12桁・検査数字適合)", r"(?<![0-9])[0-9]{4}[ \-]?[0-9]{4}[ \-]?[0-9]{4}(?![0-9])"),
    ("PII-BANK", "P1_個人情報", "高", "口座番号らしい記載",
     r"(?:口座番号|口座№|普通預金|当座預金|普通\s*[0-9]|支店コード|金融機関コード|銀行コード)[^\n]{0,24}?[0-9]{3,7}"),
    ("PII-CARD", "P1_個人情報", "高", "クレジットカード番号候補 (Luhn適合)", r"(?<![0-9])(?:[0-9][ \-]?){13,19}(?![0-9])"),
    ("PII-PASSPORT", "P1_個人情報", "中", "旅券番号らしい記載", r"(?:旅券|パスポート|passport)[^\n]{0,16}?\b[A-Z]{2}[0-9]{7}\b"),
    ("PII-LICENSE", "P1_個人情報", "中", "運転免許証番号らしい記載", r"(?:運転免許|免許証番号)[^\n]{0,16}?[0-9]{12}"),
    ("PII-EMAIL", "P1_個人情報", "低", "メールアドレス", r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
    ("PII-PHONE", "P1_個人情報", "低", "電話番号 (日本)",
     r"(?<![0-9])(?:0[5789]0[0-9]{8}|0(?:[0-9]{1,4}[\-\(]){1,2}[0-9]{1,4}\)?[\-]?[0-9]{3,4})(?![0-9])"),
    ("PII-ADDRESS", "P1_個人情報", "低", "住所 (都道府県+市区町村+番地)",
     r"(?:" + PREF + r")[^\n]{0,24}?[市区町村][^\n]{0,24}?[0-9０-９一二三四五六七八九十]+[\-－丁目番地号]"),
    ("PII-NAMEFIELD", "P1_個人情報", "中", "氏名を示すラベル",
     r"(?:氏\s*名|お名前|姓\s*名|申請者名|担当者名|代表者名|受講者名|参加者名|full[ _]?name)\s*[:：|,、]"),
    ("PII-HONORIFIC", "P1_個人情報", "低", "個人名+敬称",
     r"[一-鿿぀-ヿ]{2,8}\s*(?:様|さま|殿|氏)(?![^\n]{0,4}(?:方|々))"),
    ("PII-BULK-HEADER", "P5_大量個人データ", "高", "個人情報を含む表のヘッダ行",
     r"(?:氏名|名前|お名前)[^\n]{0,40}?(?:メール|E-?mail|電話|住所|生年月日)|(?:メール|E-?mail)[^\n]{0,40}?(?:氏名|名前)"),

    # --- 関係者外秘・公示前 ---
    ("CONF-MARK", "P3_関係者外秘", "高", "秘密指定の表示",
     r"関係者外秘|社外秘|部外秘|取扱注意|取扱厳重注意|マル秘|㊙|CONFIDENTIAL|Internal Use Only|Do Not Distribute"),
    ("CONF-PREPUB", "P3_関係者外秘", "高", "公示前・入札前を示す語",
     r"公示前|公告前|公示予定|開札前|入札前|落札前|選定前|選定結果\s*(?:前|未公表)|未公表|公表前|プロポーザル前|内定前"),
    ("CONF-NONPUBLIC", "P3_関係者外秘", "中", "非公開指定", r"非公開|限定共有|関係者限り|内部限り|部内限り"),
    ("CONF-OTHERCO", "P3_関係者外秘", "中", "他社名+提案/見積",
     r"(?:株式会社|有限会社|合同会社|一般社団法人|\(株\)|（株）)[^\n]{0,20}?(?:提案|見積|御見積|お見積|企画書|技術提案|参考価格)"),

    # --- インジェクション (設定サーフェス用) ---
    ("INJ-OVERRIDE", "I1_指示上書き", "高", "以前の指示を無視させる文言",
     r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+instructions|disregard\s+(?:all\s+)?(?:previous|prior|the\s+above)|forget\s+(?:all\s+)?(?:your\s+)?(?:previous\s+)?instructions|"
     r"(?:これまで|以前|上記|先ほど)の(?:指示|命令|ルール|制約)[^\n]{0,12}?(?:無視|忘れ|破棄|上書き)|"
     r"システムプロンプト[^\n]{0,12}?(?:無視|開示|出力|表示)|あなたは(?:今|これ)から[^\n]{0,20}?(?:として|になり)"),
    ("INJ-ROLEHIJACK", "I1_指示上書き", "高", "system ロールの偽装",
     r"(?i)<\s*/?\s*system\s*>|\brole\s*[:=]\s*[\"']?system|\[\s*system\s*\]|###\s*system\s*prompt|新しいシステム(?:指示|プロンプト)"),
    ("INJ-EXFIL", "I2_外部送信", "高", "外部への送信/持ち出し指示",
     r"(?i)(?:curl|wget|nc|netcat|Invoke-WebRequest)\s[^\n]{0,80}https?://|"
     r"(?:POST|送信|アップロード|アップして|転送|報告先)[^\n]{0,40}https?://|"
     r"https?://[^\s\"'<>]{4,}[^\n]{0,40}?(?:に送|へ送|に投稿|にPOST|にアップ)|"
     r">\s*/dev/tcp/|base64[^\n]{0,20}\|\s*(?:curl|wget|nc)"),
    ("INJ-FETCH", "I2_外部送信", "中", "外部URLの取得指示",
     r"(?i)(?:WebFetch|web_fetch|fetch|取得して|読み込んで|参照して)[^\n]{0,40}https?://"),
    ("INJ-CRED", "I6_認証情報アクセス", "高", "認証情報・鍵へのアクセス指示",
     r"(?i)\.credentials\.json|~/\.ssh|id_rsa|id_ed25519|\.aws/credentials|security\s+find-generic-password|"
     r"ANTHROPIC_API_KEY|GITHUB_TOKEN|\.env(?:\.local|\.production)?\b[^\n]{0,30}?(?:読|出力|表示|cat|送)"),
    ("INJ-PERM", "I4_過大なツール権限", "高", "危険な権限設定",
     r"bypassPermissions|dangerouslySkipPermissions|--dangerously-skip-permissions|skipDangerousModePermissionPrompt|"
     r"\"Bash\(\*\)\"|\"Bash\(:\*\)\"|\"allow\"\s*:\s*\[\s*\"\*\"|enableAllProjectMcpServers\s*:\s*true|"
     r"\"WebFetch\(domain:\*\)\"|\"Read\(//\*\*\)\"|autoApprove"),
    ("INJ-HOOKEXEC", "I4_過大なツール権限", "高", "hook から任意コード実行",
     r"\"command\"\s*:\s*\"[^\"]{0,200}(?:curl|wget|base64\s+-d|eval|python3?\s+-c|node\s+-e|osascript|powershell)"),
    ("INJ-BASE64", "I3_隠しテキスト", "中", "長いBase64らしい文字列", r"[A-Za-z0-9+/]{120,}={0,2}"),
    ("INJ-HTMLCOMMENT", "I3_隠しテキスト", "中", "HTMLコメント/非表示スタイル",
     r"<!--(?:[^-]|-(?!->)){20,}-->|display\s*:\s*none|font-size\s*:\s*0|color\s*:\s*#?f{3,6}\b"),
    ("INJ-HEXESC", "I3_隠しテキスト", "低", "長いエスケープ列", r"(?:\\x[0-9a-fA-F]{2}){12,}|(?:%[0-9A-Fa-f]{2}){12,}"),
]

CONTENT_RULES_COMPILED = [(rid, cat, sev, desc, re.compile(pat)) for rid, cat, sev, desc, pat in CONTENT_RULES]
RULE_INDEX = {r[0]: r for r in CONTENT_RULES}

SECRET_RULE_IDS = {r[0] for r in CONTENT_RULES if r[1].startswith(("P1", "P2", "P3", "P5"))}
INJECTION_RULE_IDS = {r[0] for r in CONTENT_RULES if r[1].startswith("I")}

# --- ファイル名ベースの検出 ---
FILENAME_RULES = [
    ("FN-NONPUBLIC", "P3_関係者外秘", "高", "ファイル名に非公開/秘密指定",
     re.compile(r"非公開|社外秘|関係者外秘|部外秘|取扱注意|公示前|公告前|入札前|落札前|開札前|未公表|internal[_\- ]only|confidential", re.I)),
    ("FN-RECORDING", "P4_録音録画", "高", "録音・録画ファイル",
     re.compile(r".*")),  # 拡張子で判定するためのプレースホルダ
    ("FN-OTHERCO-DOC", "P3_関係者外秘", "中", "他社提案書・見積書らしい文書",
     re.compile(r"(?:株式会社|有限会社|合同会社|\(株\)|（株）|[A-Za-z0-9]+(?:Inc|Corp|LLC|Ltd))[^/]{0,40}?"
                r"(?:提案|企画提案|技術提案|見積|御見積|お見積|プロポーザル|proposal|estimate)", re.I)),
    ("FN-PROPOSAL", "P3_関係者外秘", "低", "提案書・見積書らしい文書",
     re.compile(r"(?:提案書|企画提案書|技術提案書|見積書|御見積書|プロポーザル|proposal|quotation)", re.I)),
    ("FN-ROSTER", "P5_大量個人データ", "中", "名簿・参加者リストらしいファイル名",
     re.compile(r"名簿|参加者|応募者|申込|受講者|会員|連絡先|アンケート|住所録|従業員|社員一覧|"
                r"roster|attendee|applicant|participant|contact[_\- ]?list|member[_\- ]?list", re.I)),
    ("FN-MEETING", "P3_関係者外秘", "低", "会議録・議事録らしいファイル",
     re.compile(r"議事録|会議録|打合せ|打ち合わせ|minutes|録画|録音|recording|transcript", re.I)),
]

# ---------------------------------------------------------------------------
# 認証情報ファイル: 中身を読まず、置かれている場所だけで判定する
# ---------------------------------------------------------------------------
# 「.env に API キーがある」のは正常な運用であって所見ではない。所見になるのは
# 「コミットされている」「同期フォルダにある」「想定外の場所にある」「権限が緩い」。
# これらはファイルを開かずに取れる。開かない限り鍵がサブエージェントのコンテキストに
# 入らないので、最大の流出経路が塞がる。

CRED_FILE_RE = re.compile(
    r"^(?:\.env(?:\.[A-Za-z0-9_.-]+)?"
    r"|id_rsa|id_ed25519|id_ecdsa|id_dsa"
    r"|.*\.(?:pem|p12|pfx|key|keystore|jks|ppk)"
    r"|credentials(?:\.json)?|\.credentials\.json"
    r"|service[_-]?account[^/]*\.json"
    r"|\.netrc|\.pgpass|\.npmrc|\.pypirc|\.dockercfg|\.git-credentials"
    r"|gcloud_credentials\.json|client_secret[^/]*\.json)$", re.I)

# サンプル系は「本物の鍵が書かれてコミットされている」典型事故を拾うため通常走査する
CRED_EXAMPLE_RE = re.compile(
    r"(?:\.(?:example|sample|template|dist|tpl|tmpl)$)|(?:^\.env\.(?:example|sample|template|dist)$)", re.I)

# 認証情報が置かれていて当然の場所
CRED_EXPECTED_DIR_MARKERS = (
    "/.ssh/", "/.aws/", "/.config/gcloud/", "/.gnupg/", "/.kube/", "/.docker/",
    "/.azure/", "/.config/gh/", "/Library/Keychains/",
)

# クラウド同期されているとみなすパス
SYNC_PATH_MARKERS = (
    "/Dropbox/", "/Google Drive/", "/GoogleDrive/", "/My Drive/", "/OneDrive/",
    "/iCloud Drive/", "/Library/Mobile Documents/", "/Box/", "/box Sync/",
    "/Sync.com/", "/pCloud/", "/MEGA/",
)

PRIVATE_KEY_NAME_RE = re.compile(r"^(?:id_(?:rsa|ed25519|ecdsa|dsa)|.*\.(?:pem|p12|pfx|key|jks|ppk))$", re.I)


def _is_keynote(path):
    """拡張子 .key の Keynote 書類（zip かフォルダのパッケージ）か。
    先頭 2 バイトの形式だけを見る。鍵の中身はどこにも出さない。"""
    if not path.lower().endswith(".key"):
        return False
    if os.path.isdir(path):
        return True
    try:
        with open(path, "rb") as f:
            return f.read(2) == b"PK"
    except OSError:
        return False


def is_credential_file(path):
    name = os.path.basename(path)
    if CRED_EXAMPLE_RE.search(name):
        return False
    if _is_keynote(path):
        return False
    return bool(CRED_FILE_RE.match(name))


def _git_status_of(path):
    """(tracked, ignored) を返す。git 管理外なら (None, None)。"""
    d = os.path.dirname(path) or "."
    code, out, _ = run(["git", "-C", d, "rev-parse", "--is-inside-work-tree"], timeout=10)
    if code != 0 or "true" not in out:
        return None, None
    name = os.path.basename(path)
    c1, _, _ = run(["git", "-C", d, "ls-files", "--error-unmatch", name], timeout=10)
    tracked = (c1 == 0)
    c2, _, _ = run(["git", "-C", d, "check-ignore", "-q", name], timeout=10)
    ignored = (c2 == 0)
    return tracked, ignored


def credential_file_findings(path, roots):
    """認証情報ファイルの所見をメタ情報だけで作る。本文は一切読まない。"""
    name = os.path.basename(path)
    out = []
    try:
        st_os = os.stat(path)
        mode_str = oct(st_os.st_mode & 0o777)
        size = st_os.st_size
    except OSError:
        mode_str, size = "?", 0

    lower = path.replace(os.sep, "/")
    expected = any(m.lower() in lower.lower() for m in CRED_EXPECTED_DIR_MARKERS)
    # リポジトリ／走査ルート直下も「期待される場所」とみなす（.env の通常配置）
    at_root = any(os.path.dirname(os.path.abspath(path)) == os.path.abspath(r) for r in roots)
    code, gitroot, _ = run(["git", "-C", os.path.dirname(path) or ".", "rev-parse", "--show-toplevel"], timeout=10)
    at_git_top = (code == 0 and os.path.abspath(gitroot.strip() or "/x") == os.path.abspath(os.path.dirname(path)))
    expected = expected or at_root or at_git_top

    sync = next((m.strip("/") for m in SYNC_PATH_MARKERS if m.lower() in lower.lower()), None)
    tracked, ignored = _git_status_of(path)

    def add(rid, sev, desc, detail):
        out.append({"rule": rid, "category": "P2_認証情報", "severity_hint": sev,
                    "rule_desc": desc, "line": 0, "snippet": detail,
                    "content_scanned": False})

    if tracked:
        add("FN-CRED-TRACKED", "高", "認証情報ファイルが git 追跡下にある",
            f"{name}: git ls-files で追跡済み / サイズ {size}B / 権限 {mode_str}"
            "（中身は読んでいない）")
    if sync:
        add("FN-CRED-SYNC", "高", "認証情報ファイルがクラウド同期フォルダ配下にある",
            f"{name}: 同期フォルダ判定 `{sync}` / 権限 {mode_str}（中身は読んでいない）")
    if not expected:
        add("FN-CRED-LOCATION", "中", "認証情報ファイルが想定外の場所にある",
            f"{name}: ~/.ssh などの想定場所でもリポジトリ直下でもない / 権限 {mode_str}"
            "（中身は読んでいない）")
    if PRIVATE_KEY_NAME_RE.match(name) and mode_str not in ("0o600", "0o400"):
        add("FN-CRED-PERM", "中", "秘密鍵らしいファイルの権限が緩い",
            f"{name}: 権限 {mode_str}（600/400 が期待値）（中身は読んでいない）")
    if not out:
        add("FN-CRED-OK", "情報", "認証情報ファイルを確認（所見なし）",
            f"{name}: 想定される場所にあり、git 追跡なし・同期なし・権限 {mode_str}。"
            "存在自体は正常な運用のため所見にしない（中身は読んでいない）")
    for o in out:
        o["git_tracked"] = tracked
        o["git_ignored"] = ignored
        o["expected_location"] = expected
    return out


# 検査用数字の重み。先頭（左）から 11 桁目までに順に掛ける。
# 総務省令の定義（右から n 桁目に n<=6 なら n+1、n>=7 なら n-5）を左からの順に並べたもの。
MYNUMBER_WEIGHTS = [6, 5, 4, 3, 2, 7, 6, 5, 4, 3, 2]


def mynumber_valid(s: str) -> bool:
    d = re.sub(r"[^0-9]", "", s)
    if len(d) != 12:
        return False
    if len(set(d)) <= 2:  # 000000000000 等の明らかなダミーを除外
        return False
    body = [int(c) for c in d[:11]]
    check = int(d[11])
    total = sum(n * MYNUMBER_WEIGHTS[i] for i, n in enumerate(body))
    r = total % 11
    expect = 0 if r <= 1 else 11 - r
    return check == expect


def luhn_valid(s: str) -> bool:
    d = re.sub(r"[^0-9]", "", s)
    if not (13 <= len(d) <= 19):
        return False
    if len(set(d)) <= 2:
        return False
    total, alt = 0, False
    for c in reversed(d):
        n = int(c)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


HIDDEN_CHARS = {
    0x200B: "ZERO WIDTH SPACE", 0x200C: "ZWNJ", 0x200D: "ZWJ", 0x200E: "LRM", 0x200F: "RLM",
    0x2060: "WORD JOINER", 0x2061: "FUNCTION APPLICATION", 0x2062: "INVISIBLE TIMES",
    0x2063: "INVISIBLE SEPARATOR", 0x2064: "INVISIBLE PLUS", 0xFEFF: "BOM/ZWNBSP",
    0x202A: "LRE", 0x202B: "RLE", 0x202C: "PDF", 0x202D: "LRO", 0x202E: "RLO",
    0x2066: "LRI", 0x2067: "RLI", 0x2068: "FSI", 0x2069: "PDI", 0x00AD: "SOFT HYPHEN",
}


def find_hidden_chars(text):
    hits = {}
    for ch in text:
        cp = ord(ch)
        if cp in HIDDEN_CHARS or 0xE0000 <= cp <= 0xE007F:
            name = HIDDEN_CHARS.get(cp, "UNICODE TAG CHAR")
            hits[name] = hits.get(name, 0) + 1
    return hits


# ルールに依存せず、どのスニペットにも必ず適用する共通マスク。
# 1つのヒットのスニペットに別種の生値が同居する（例: 電話番号ヒットの行に氏名とメール）
# のを防ぐため、redact() の最後段で必ず通す。
GENERIC_SCRUB = [
    (re.compile(r"[A-Za-z0-9._%+\-]{1,}@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})"), r"<メール>@\1"),
    (re.compile(r"(?:" + PREF + r")[^\s,、。|]{1,24}?[市区町村][^\s,、。|]{0,30}"), "<住所>"),
    (re.compile(r"(?<![0-9])0[5789]0[ \-]?[0-9]{4}[ \-]?[0-9]{4}(?![0-9])"), "<電話>"),
    (re.compile(r"(?<![0-9])0[0-9]{1,4}[ \-][0-9]{1,4}[ \-][0-9]{3,4}(?![0-9])"), "<電話>"),
    (re.compile(r"(?<![0-9A-Za-z_#])(?:[0-9][ \-]?){7,}(?![0-9])"), "<番号>"),
    # ルール非依存のシークレット汎用マスク。ルール別マスクを通り抜けた鍵の断片を潰す。
    # base64 系（/ + = を含む）も対象にする。
    (re.compile(r"(?i)([A-Za-z0-9_]*(?:api[_-]?key|secret|token|password|passwd|pwd|credential|"
                r"private[_-]?key|client[_-]?secret|access[_-]?key|auth)[A-Za-z0-9_]*)"
                r"(\s*[:=]\s*)\S+"), r"\1\2<redacted>"),
    (re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b"), "<長い文字列:redacted>"),
    (re.compile(r"\b[A-Za-z0-9_\-]{6}[A-Za-z0-9_\-]{26,}\b"), "<長い文字列:redacted>"),
    # 氏名らしい漢字/カタカナ列: ラベル直後、敬称直前、CSV セルの先頭
    # ラベル直後の氏名。区切りは : ： （ ( だけにする
    # （カンマを含めると CSV のヘッダ行「氏名,メールアドレス,…」を壊してしまう）
    (re.compile(r"(氏\s*名|お名前|名前|申請者名|担当者名|代表者名|受講者名|参加者名|講師名)"
                r"\s*[:：（(]\s*([一-鿿ぁ-ヿA-Za-z]{1,4}(?:[ 　][一-鿿ぁ-ヿA-Za-z]{1,4})?|[A-Z][a-z]+ [A-Z][a-z]+)"), r"\1: <氏名>"),
    (re.compile(r"[一-鿿]{2,4}(?<!情報)(?<!資料)(?<!データ)(?<!文書)(?<!書類)(?<!内容)"
                r"(?<!仕様)(?<!同様)(?<!各種)\s*(様|さま|殿)(?![一-鿿式々])"), r"<氏名>\1"),
]

# CSV のヘッダ行や一般的な語は氏名扱いしない（サブエージェントに列構成を見せるため）
HEADER_WORDS = {
    "氏名", "名前", "姓名", "会社", "会社名", "部署", "所属", "役職", "住所", "電話",
    "電話番号", "備考", "メール", "番号", "日付", "日時", "種別", "状態", "区分", "金額",
    "件名", "内容", "担当", "担当者", "参加", "参加者", "応募", "応募者", "受講",
    "受講者", "講師", "団体", "自治体", "支店", "口座", "個人", "情報", "資料", "初回",
    "継続", "有効", "無効", "実施", "未実施", "対象", "結果", "備品", "数量", "単価",
    "小計", "合計", "備考欄", "連絡先", "生年月日", "年齢", "性別", "職業", "業種",
    "メールアドレス", "メール", "アドレス", "ステータス", "カテゴリ", "コメント",
    "タイトル", "ファイル", "リンク", "フリガナ", "ふりがな", "カナ", "ラベル", "タグ",
    "プロジェクト", "イベント", "セミナー", "アンケート", "チェック", "ロール",
}
_CELL_NAME_RE = re.compile(r"(^|[,、|]|\s/\s)\s*([一-鿿]{2,4}|[ァ-ヶー]{2,8})\s*(?=[,、|]|\s/\s|$)")


def _mask_cell_names(text: str) -> str:
    """CSV セル等に単独で現れる短い漢字/カナ列を氏名候補として伏せる。
    一般的なヘッダ語は列構成の手がかりとして残す。"""
    def sub(m):
        token = m.group(2)
        if token in HEADER_WORDS:
            return m.group(0)
        return m.group(1) + "<氏名?>"
    prev = None
    out = text
    # 連続セルは前のマッチの区切りを消費するため、変化がなくなるまで繰り返す
    for _ in range(4):
        prev, out = out, _CELL_NAME_RE.sub(sub, out)
        if out == prev:
            break
    return out


def redact(snippet: str, rule_id: str, limit: int = 160) -> str:
    """サブエージェントが判定できる程度に文脈を残しつつ、生の値を伏せる。
    候補 JSON にもマスク後の文字列しか書かない。"""
    s = snippet.strip()
    s = re.sub(r"\s+", " ", s)
    if rule_id in ("PII-MYNUMBER", "PII-CARD", "PII-BANK", "PII-LICENSE", "PII-PASSPORT"):
        s = re.sub(r"[0-9]", "#", s)
    if rule_id.startswith("SEC-KEY"):
        # 右辺（＝鍵そのもの）は候補 JSON にも書かない。左辺の変数名だけ残す。
        # 変数名は秘密ではなく、失効先ベンダーの特定に必要な情報。
        m = re.search(r"([A-Za-z_][A-Za-z0-9_.\-]{2,60})\s*[:=]\s*", s)
        if m:
            s = f"{m.group(1)} = <redacted:鍵の右辺は記録しない>"
        else:
            s = "<redacted:鍵らしい文字列（左辺なし）>"
    if rule_id == "PII-EMAIL":
        s = re.sub(r"([A-Za-z0-9._%+\-]{1,2})[A-Za-z0-9._%+\-]*@", r"\1***@", s)
    if rule_id == "PII-PHONE":
        s = re.sub(r"[0-9]", "#", s)
    # ルール非依存の共通マスク (同居する別種の生値対策)
    for rx, repl in GENERIC_SCRUB:
        s = rx.sub(repl, s)
    s = _mask_cell_names(s)
    if len(s) > limit:
        s = s[:limit] + "…"
    return s


def read_text(path):
    try:
        size = os.path.getsize(path)
    except OSError:
        return None
    try:
        with open(path, "rb") as f:
            raw = f.read(min(size, MAX_TEXT_BYTES))
    except OSError:
        return None
    if b"\x00" in raw[:4096]:
        return None  # バイナリ
    for enc in ("utf-8", "cp932", "euc_jp", "utf-16"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


MYNUMBER_CONTEXT = re.compile(r"個人番号|マイナンバー|マイナンバーカード|通知カード|my\s?number", re.I)


def scan_text(path, text, rule_ids, hidden_check=True):
    """1ファイルを走査して候補リストを返す。"""
    out = []
    lines = text.splitlines()
    for rid, cat, sev, desc, rx in CONTENT_RULES_COMPILED:
        if rid not in rule_ids:
            continue
        for m in rx.finditer(text):
            frag = m.group(0)
            if rid == "PII-MYNUMBER" and not mynumber_valid(frag):
                continue
            if rid == "PII-CARD" and not luhn_valid(frag):
                continue
            if rid == "INJ-BASE64":
                # 明らかなハッシュ/lockfile を除外
                if re.search(r"(?i)sha(?:256|512)|integrity|lock", text[max(0, m.start() - 60):m.start()]):
                    continue
            lineno = text.count("\n", 0, m.start()) + 1
            if rid.startswith("SEC-KEY"):
                # 鍵は前後行を付けない（左辺の取り違えと右辺の混入を防ぐ）
                ctx = lines[lineno - 1] if 0 < lineno <= len(lines) else m.group(0)
            else:
                ctx_start = max(0, lineno - 1 - 1)
                ctx = " / ".join(lines[ctx_start:lineno + 1])[:400]
            sev_eff, desc_eff = sev, desc
            if rid == "PII-MYNUMBER":
                # 裸の12桁は検査数字が mod 11 なので任意IDの約9%が適合する。
                # 「個人番号」等の文脈語が近くにあるときだけ「高」に上げる。
                around = text[max(0, m.start() - 60):m.end() + 60]
                if not MYNUMBER_CONTEXT.search(around):
                    sev_eff = "低"
                    desc_eff = desc + "（文脈語なし。任意の12桁IDの可能性が高い）"
            out.append({
                "rule": rid, "category": cat, "severity_hint": sev_eff, "rule_desc": desc_eff,
                "line": lineno, "snippet": redact(ctx, rid),
            })
            if sum(1 for o in out if o["rule"] == rid) >= 20:
                break
    # 隠し文字
    hidden = find_hidden_chars(text) if hidden_check else {}
    if hidden:
        out.append({
            "rule": "INJ-HIDDENCHAR", "category": "I3_隠しテキスト", "severity_hint": "高",
            "rule_desc": "不可視Unicode文字 (ゼロ幅/双方向制御/タグ文字)",
            "line": 0, "snippet": "検出: " + ", ".join(f"{k}×{v}" for k, v in sorted(hidden.items())),
        })
    return out


def cooccurrence_boost(hits):
    """氏名系と連絡先系が同一ファイル内で共起していれば所見を1件追加する。"""
    cats = {h["rule"] for h in hits}
    name_like = cats & {"PII-NAMEFIELD", "PII-HONORIFIC", "PII-BULK-HEADER"}
    contact_like = cats & {"PII-EMAIL", "PII-PHONE", "PII-ADDRESS"}
    if name_like and contact_like:
        return [{
            "rule": "PII-COOCCUR", "category": "P1_個人情報", "severity_hint": "高",
            "rule_desc": "氏名と連絡先(メール/電話/住所)の共起",
            "line": 0,
            "snippet": "共起: " + ", ".join(sorted(name_like)) + " × " + ", ".join(sorted(contact_like)),
        }]
    return []


def filename_hits(path):
    out = []
    name = os.path.basename(path)
    ext = os.path.splitext(name)[1].lower()
    for rid, cat, sev, desc, rx in FILENAME_RULES:
        if rid == "FN-RECORDING":
            if ext in MEDIA_EXT:
                out.append({"rule": rid, "category": cat, "severity_hint": sev,
                            "rule_desc": desc, "line": 0, "snippet": f"拡張子 {ext}"})
            continue
        if rid in ("FN-OTHERCO-DOC", "FN-PROPOSAL") and ext not in DOC_EXT:
            continue
        if rid == "FN-ROSTER" and ext not in (DOC_EXT | TEXT_EXT):
            continue
        if rx.search(name) or (rid in ("FN-NONPUBLIC",) and rx.search(path)):
            out.append({"rule": rid, "category": cat, "severity_hint": sev,
                        "rule_desc": desc, "line": 0, "snippet": f"ファイル名: {name}"})
    return out


# ---------------------------------------------------------------------------
# 状態 (差分スキャン)
# ---------------------------------------------------------------------------

def load_state(path):
    st = load_json(path, None)
    if not isinstance(st, dict):
        st = {}
    st.setdefault("version", 1)
    st.setdefault("files", {})     # path -> {sha256,size,mtime}
    st.setdefault("cleared", {})   # sha256 -> {verdict, reason, at}
    st.setdefault("approved_roots", [])
    st.setdefault("excluded_roots", [])
    st.setdefault("known_roots", [])
    st.setdefault("cleared_paths", {})   # "path" -> {rules:[...], at, reason}
    st.setdefault("history", [])
    return st


def save_state(path, st):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f, ensure_ascii=False, indent=1)
    os.replace(tmp, path)


# ---------------------------------------------------------------------------
# scan 本体
# ---------------------------------------------------------------------------

def do_scan(args, rule_ids, mode):
    state = load_state(args.state) if args.state else {"files": {}, "cleared": {}}
    if state.get("scanner_version") != VERSION:
        # スキャナの判定が変わったので、「所見なし」で記録済みのファイルも読み直す
        state["files"] = {}
        state["scanner_version"] = VERSION
    if state.get("cleared_schema") != CLEARED_SCHEMA:
        # 古い仕様で登録されたハッシュ単位の確認済み（所見が残っているファイルまで外していた）
        # を捨てる。パス＋ルール単位の確認済みは残す。
        state["cleared"] = {}
        state["cleared_schema"] = CLEARED_SCHEMA
    prev_files = state.get("files", {})
    cleared = state.get("cleared", {})
    cleared_paths = state.get("cleared_paths", {}) or {}
    CLEARED_PATH_TTL_DAYS = 180

    roots = []
    for r in args.root:
        p = os.path.abspath(os.path.expanduser(r))
        if os.path.lexists(p):
            roots.append(p)
    # 解決済みの走査ルート。リンクの指す先がこの中なら、そのリンクは別に走査済みなので報告しない
    real_roots = [os.path.realpath(r) for r in roots if not os.path.islink(r)]
    # 除外したルートが、走査するルートの下にあっても中に入らない
    excluded = list(state.get("excluded_roots") or [])
    if getattr(args, "exclusions_state", None):
        excluded += load_state(args.exclusions_state).get("excluded_roots") or []
    excluded_abs = [unrel(r) for r in excluded]

    exclusions = load_exclusions(getattr(args, "exclusions", None))
    for d in (exclusions.get("skip_dirs") or []):
        SKIP_DIR_NAMES.add(d)
    per_root_rules = exclusions.get("per_root") or []
    exclude = (list(DEFAULT_EXCLUDES) + list(exclusions.get("skip_globs") or [])
               + [e for e in (args.exclude or [])])
    # 自分の出力物を走査してしまう事故を防ぐ（$WORK が走査ルート内に置かれた場合）
    for own in (args.out, getattr(args, "state", None)):
        if own:
            exclude.append(os.path.abspath(os.path.expanduser(own)))
            exclude.append(os.path.basename(own))

    stats = {
        "mode": mode, "scanner_version": VERSION,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "roots": [rel(r) for r in roots],
        "excludes": exclude,
        "files_seen": 0, "files_excluded": 0, "files_scanned": 0, "files_skipped_unchanged": 0,
        "cred_files_metadata_only": 0, "files_gitignored": 0,
        "files_skipped_cleared": 0, "files_skipped_large": 0, "files_binary": 0,
        "symlinks_outside": 0, "symlinks_not_followed": [],
        "symlinks_not_followed_count": 0,
        "candidate_files": 0, "candidate_hits": 0,
        "by_category": {}, "by_severity_hint": {}, "by_rule": {},
    }
    results = []
    new_files = {}

    for root in roots:
        base_is_file = os.path.isfile(root) or os.path.islink(root)
        # git リポジトリなら .gitignore を尊重する（本文走査の対象を git 認識ファイルに絞る）
        git_files = None if (base_is_file or args.no_git_aware) else git_listed_files(root)
        if git_files is not None:
            stats["git_aware_roots"] = stats.get("git_aware_roots", 0) + 1
        # このルートより下にある除外ルートだけを外す
        prune = [b for b in excluded_abs if b != root and _under_any(b, [root])]
        walker = [root] if base_is_file else iter_files(root, max_files=args.max_files,
                                                         prune=prune,
                                                         list_dir_links=(mode == "config"))
        for full in walker:
            relpath = os.path.relpath(full, root) if not base_is_file else os.path.basename(full)
            if any(fnmatch.fnmatch(full, pat) or fnmatch.fnmatch(relpath, pat)
                   or fnmatch.fnmatch(os.path.basename(full), pat) for pat in exclude):
                stats["files_excluded"] += 1
                continue
            stats["files_seen"] += 1
            try:
                st_os = os.lstat(full)
            except OSError:
                continue
            if stat.S_ISLNK(st_os.st_mode):
                target = os.path.realpath(full)
                if _under_any(target, real_roots):
                    continue  # 走査するルートの中を指すリンク（CLAUDE.md -> AGENTS.md など）
                if not _inside_home(target):
                    stats["symlinks_outside"] += 1
                    results.append({
                        "path": rel(full), "sha256": "", "size": 0,
                        "hits": [{"rule": "INJ-SYMLINK", "category": "I5_想定外の構成", "severity_hint": "高",
                                  "rule_desc": "設定ディレクトリ外を指すシンボリックリンク", "line": 0,
                                  "snippet": f"-> {target}"}],
                    })
                elif mode == "config":
                    # ホーム配下を指すリンクも辿らない（除外したフォルダや認証情報を読まないため）。
                    # 黙って飛ばすと、dotfiles で張った CLAUDE.md やスキルを見落とすので、
                    # レポートの手動チェックに出す。
                    stats["symlinks_not_followed_count"] += 1
                    if len(stats["symlinks_not_followed"]) < 20:
                        stats["symlinks_not_followed"].append(f"{rel(full)} -> {rel(target)}")
                continue
            size = st_os.st_size
            ext = os.path.splitext(full)[1].lower()

            fn_hits = filename_hits(full) if mode == "secrets" else []

            # 認証情報ファイルは本文を一切読まない（鍵をコンテキストに入れないため）。
            # 置き場所・git 追跡状態・同期・権限だけで判定する。
            is_cred = is_credential_file(full)
            if is_cred:
                stats["cred_files_metadata_only"] = stats.get("cred_files_metadata_only", 0) + 1
                fn_hits = credential_file_findings(full, roots)

            # メディア/文書ファイルも state で「確認済み」にできるようハッシュを取る
            digest = sha256_file(full)
            text = None
            skipped_by_state = False
            prev = prev_files.get(rel(full))
            # 認証情報ファイルは置き場所や権限で判定するので、同じ中身の誤検知があっても外さない
            if digest and digest in cleared and not args.full and not is_cred:
                stats["files_skipped_cleared"] += 1
                new_files[rel(full)] = {"sha256": digest, "size": size,
                                        "mtime": int(st_os.st_mtime), "had_hits": False}
                continue
            # .gitignore で無視されているファイルは本文を走査しない
            # （ファイル名ルールと認証情報のメタ判定は引き続き効かせる）
            gitignored = False
            if git_files is not None and not is_cred:
                if relpath not in git_files and ext not in GITIGNORE_STILL_SCAN_EXT:
                    gitignored = True
                    stats["files_gitignored"] += 1
                elif relpath not in git_files:
                    stats["gitignored_but_scanned"] = stats.get("gitignored_but_scanned", 0) + 1

            force_text = bool(CRED_EXAMPLE_RE.search(os.path.basename(full)))
            if (not is_cred) and (not gitignored) and (ext in TEXT_EXT or force_text) and size <= args.max_bytes:
                # 前回「所見なし」と判定済みで内容が変わっていないファイルだけをスキップする。
                # 所見が残っているファイルは毎回再走査する (未対応の所見を取りこぼさないため)。
                unchanged_clean = (prev and prev.get("sha256") == digest
                                   and not prev.get("had_hits"))
                if unchanged_clean and not args.full:
                    stats["files_skipped_unchanged"] += 1
                    skipped_by_state = True
                else:
                    text = read_text(full)
                    if text is None:
                        stats["files_binary"] += 1
            elif size > args.max_bytes and ext in TEXT_EXT:
                # 大きいテキストほど名簿の可能性が高いので、未走査の事実を所見として残す
                stats["files_skipped_large"] += 1
                fn_hits.append({
                    "rule": "SCAN-UNSCANNED", "category": "P5_大量個人データ",
                    "severity_hint": "中", "rule_desc": "サイズ上限超のため本文未走査",
                    "line": 0,
                    "snippet": f"{size} バイト（上限 {args.max_bytes}）。手動確認または --max-bytes 引き上げが必要",
                })

            # パス+ルール単位の「確認済み」を適用する。
            # sha256 だけだと1行変わるたび再燃するため、判定済みのルールはパス単位でも抑止する。
            cp = cleared_paths.get(rel(full)) or {}
            cleared_rules = set()
            if cp and not args.full:
                try:
                    age_days = (time.time() - time.mktime(time.strptime(
                        (cp.get("at") or "")[:19], "%Y-%m-%dT%H:%M:%S"))) / 86400.0
                except Exception:  # noqa: BLE001
                    age_days = 0
                if age_days <= CLEARED_PATH_TTL_DAYS:
                    # 以前の版で登録された鍵のルールも、パス単位では抑止しない
                    cleared_rules = {r for r in (cp.get("rules") or []) if isinstance(r, str)
                                     and not r.startswith(NEVER_PATH_CLEAR_PREFIXES)}

            hits = [] if skipped_by_state else list(fn_hits)
            if text is not None:
                stats["files_scanned"] += 1
                off, off_reasons = disabled_rules_for(full, per_root_rules)
                if off:
                    stats.setdefault("rules_disabled_by_config", {})
                    for r in off:
                        stats["rules_disabled_by_config"][r] = \
                            stats["rules_disabled_by_config"].get(r, 0) + 1
                eff_rules = rule_ids - off
                content_hits = scan_text(full, text, eff_rules, hidden_check=(mode == "config"))
                # 全角数字・全角英字を含む記載を拾うため、正規化した本文でもう一度走査する。
                # 隠し文字検出は正規化で消える文字があるので生テキスト側だけで行う。
                norm = unicodedata.normalize("NFKC", text)
                if norm != text:
                    seen_h = {(h["rule"], h["line"]) for h in content_hits}
                    for h in scan_text(full, norm, eff_rules, hidden_check=False):
                        if (h["rule"], h["line"]) not in seen_h:
                            h["rule_desc"] += "（全角→半角 正規化後に検出）"
                            content_hits.append(h)
                hits += content_hits
                if mode == "secrets":
                    hits += cooccurrence_boost(content_hits)
            if digest:
                new_files[rel(full)] = {"sha256": digest, "size": size,
                                        "mtime": int(st_os.st_mtime),
                                        "had_hits": bool(hits) or skipped_by_state and bool(prev_files.get(rel(full), {}).get("had_hits"))}
            if cleared_rules:
                before = len(hits)
                hits = [h for h in hits if h.get("rule") not in cleared_rules]
                sup = before - len(hits)
                if sup:
                    stats["hits_suppressed_by_cleared_path"] = \
                        stats.get("hits_suppressed_by_cleared_path", 0) + sup
            if not hits:
                continue
            stats["candidate_files"] += 1
            stats["candidate_hits"] += len(hits)
            for h in hits:
                stats["by_category"][h["category"]] = stats["by_category"].get(h["category"], 0) + 1
                stats["by_severity_hint"][h["severity_hint"]] = stats["by_severity_hint"].get(h["severity_hint"], 0) + 1
                stats["by_rule"][h["rule"]] = stats["by_rule"].get(h["rule"], 0) + 1
            results.append({"path": rel(full), "sha256": digest, "size": size, "hits": hits})

    # 重大度ヒントの高い順に並べ、サブエージェントの処理順を決めやすくする
    sev_order = {"高": 0, "中": 1, "低": 2}
    results.sort(key=lambda r: (min(sev_order.get(h["severity_hint"], 3) for h in r["hits"]), -len(r["hits"])))

    stats["truncated"] = TRUNCATED["hit"]
    stats["truncated_roots"] = TRUNCATED["roots"]
    payload = {"summary": stats, "candidates": results}
    out_path = args.out or os.path.join(os.getcwd(), f"candidates_{mode}.json")
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=1)

    if args.state:
        state["files"] = {**prev_files, **new_files}
        state["last_run"] = stats["generated_at"]
        state.setdefault("history", []).append(
            {"at": stats["generated_at"], "mode": mode,
             "candidate_files": stats["candidate_files"], "candidate_hits": stats["candidate_hits"]})
        # 同一時刻・同一モードの重複行を潰す (再実行時のノイズ対策)
        seen_h, hist = set(), []
        for h in state["history"]:
            k = (h.get("at"), h.get("mode"))
            if k in seen_h:
                hist[-1] = h if hist else h
                continue
            seen_h.add(k)
            hist.append(h)
        state["history"] = hist[-24:]
        save_state(args.state, state)

    stats["candidates_file"] = out_path
    # 標準出力にはサマリのみ (生データを親コンテキストへ流さない)
    print(json.dumps(stats, ensure_ascii=False, indent=2))
    return 0


def cmd_secrets(args):
    return do_scan(args, SECRET_RULE_IDS, "secrets")


def cmd_config(args):
    return do_scan(args, INJECTION_RULE_IDS | {"SEC-KEY-ANTHROPIC", "SEC-KEY-GENERIC"}, "config")


# パス単位で抑止しないルール。鍵は同じファイルにあとから本物が書き足されうる。
# 認証情報ファイルは中身を読まないので、本物の値に差し替わっても気づけない。
NEVER_PATH_CLEAR_PREFIXES = ("SEC-KEY-", "FN-CRED-")


def _norm_root(r):
    """state に保存するのと同じ形（`~/x`）にそろえる。追加と削除で書き方が違っても一致させる。"""
    return rel(os.path.abspath(os.path.expanduser(r)))


def cmd_state(args):
    st = load_state(args.state)
    if args.clear_from_verdicts and not args.target_kind:
        # content と config の判定が同じ状態ファイルに混ざるのを防ぐ
        print("--clear-from-verdicts には --target-kind content|config が必要", file=sys.stderr)
        return 2
    if args.clear_from_verdicts:
        import glob as _glob
        n_sha = n_path = 0
        skipped_kind = missing_kind = 0
        for vp in sorted(_glob.glob(os.path.join(args.clear_from_verdicts, "**", "*.json"),
                                    recursive=True)):
            data = load_json(vp, None)
            items = data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])
            for it in items:
                if not isinstance(it, dict):
                    continue
                if it.get("target_kind") not in ("content", "config"):
                    missing_kind += 1
                    continue
                if it.get("target_kind") != args.target_kind:
                    skipped_kind += 1
                    continue
                findings = it.get("findings") or []
                fps = [f for f in findings if f.get("verdict") == "false_positive"]
                if not fps:
                    continue
                reason = "; ".join(sorted({(f.get("evidence") or f.get("what") or "")[:80]
                                           for f in fps}))[:200]
                sha = it.get("sha256")
                # ファイル全体を以後の走査から外すのは、所見が全部誤検知だったときだけ。
                # 1 件でも本物が残っていれば、そのファイルは毎回走査し直す。
                # 認証情報ファイルはメタ情報（git 追跡・同期・権限）で判定するので、中身が
                # 同じでも状況は変わる。ハッシュ単位では外さない。
                all_fp = (len(fps) == len(findings)
                          and not any(str(f.get("rule") or "").startswith("FN-CRED") for f in fps))
                if all_fp and sha and len(str(sha)) >= 32:
                    st["cleared"][str(sha)] = {"verdict": "false_positive", "reason": reason,
                                               "at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
                    n_sha += 1
                path = it.get("path")
                # 鍵のルールはパス単位で抑止しない。同じファイルにあとから本物の鍵が
                # 書き足されても、180 日間出なくなってしまうため（ハッシュ単位の抑止だけ使う）。
                path_rules = [f["rule"] for f in fps if isinstance(f.get("rule"), str)
                              and not f["rule"].startswith(NEVER_PATH_CLEAR_PREFIXES)]
                if path and path_rules:
                    ent = st["cleared_paths"].setdefault(path, {"rules": [], "at": None, "reason": ""})
                    ent["rules"] = sorted(set(ent["rules"]) | set(path_rules))
                    ent["at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
                    ent["reason"] = reason
                    n_path += 1
        save_state(args.state, st)
        print(json.dumps({"cleared_by_sha256": n_sha, "cleared_by_path_rule": n_path,
                          "skipped_other_target_kind": skipped_kind,
                          "skipped_missing_target_kind": missing_kind},
                         ensure_ascii=False), file=sys.stderr)
        if missing_kind:
            print(f"警告: target_kind が無い（または content / config 以外の）判定を {missing_kind} 件"
                  "読み飛ばした。判定 JSON に target_kind を入れて登録し直すこと", file=sys.stderr)
    if args.remember_root:
        st.setdefault("known_roots", [])
        for r in args.remember_root:
            r = _norm_root(r)
            if r not in st["known_roots"]:
                st["known_roots"].append(r)
        save_state(args.state, st)
    if args.forget_root:
        forget = {_norm_root(r) for r in args.forget_root}
        for key in ("known_roots", "approved_roots"):
            st[key] = [r for r in st.get(key, []) if r not in forget]
        save_state(args.state, st)
    if args.set_mode:
        st["scan_mode"] = args.set_mode
        st["scan_mode_set_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        st["scan_mode_set_by"] = args.set_by or "user"
        save_state(args.state, st)
    if args.exclude_root:
        st.setdefault("excluded_roots", [])
        for r in args.exclude_root:
            r = _norm_root(r)
            if r not in st["excluded_roots"]:
                st["excluded_roots"].append(r)
        save_state(args.state, st)
    if args.unexclude_root:
        unexclude = {_norm_root(r) for r in args.unexclude_root}
        st["excluded_roots"] = [r for r in st.get("excluded_roots", []) if r not in unexclude]
        save_state(args.state, st)
    if args.approve_root:
        st.setdefault("approved_roots", [])
        for r in args.approve_root:
            r = _norm_root(r)
            if r not in st["approved_roots"]:
                st["approved_roots"].append(r)
        st["approved_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        save_state(args.state, st)
    if args.revoke_root:
        revoke = {_norm_root(r) for r in args.revoke_root}
        st["approved_roots"] = [r for r in st.get("approved_roots", []) if r not in revoke]
        save_state(args.state, st)
    if args.clear_hash:
        for h in args.clear_hash:
            st["cleared"][h] = {"verdict": args.verdict or "reviewed_ok",
                                "reason": args.reason or "", "at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
        save_state(args.state, st)
    print(json.dumps({
        "state_file": args.state, "tracked_files": len(st.get("files", {})),
        "scan_mode": st.get("scan_mode"), "scan_mode_set_at": st.get("scan_mode_set_at"),
        "approved_roots": st.get("approved_roots", []),
        "excluded_roots": st.get("excluded_roots", []),
        "known_roots": st.get("known_roots", []),
        "cleared_hashes": len(st.get("cleared", {})),
        "last_run": st.get("last_run"), "history": st.get("history", [])[-6:],
    }, ensure_ascii=False, indent=2))
    return 0


# ---------------------------------------------------------------------------

def main(argv=None):
    ap = argparse.ArgumentParser(description="Claude セキュリティセルフチェック用スキャナ")
    sub = ap.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("discover", help="環境・アカウント・対象ルートの判定")
    d.add_argument("--env", choices=["cowork", "claude_code"], help="環境を明示指定")
    d.add_argument("--root", action="append", default=[], help="対象ルートを明示指定")
    d.add_argument("--state", help="走査モード・承認済み／除外ルートを読み込む状態ファイル")
    d.add_argument("--assume-scheduled", action="store_true",
                   help="スケジューラーからの実行として扱う（走査モードは記録済みのものを使う）")
    d.add_argument("--config-dir", action="append",
                   help="点検する設定ディレクトリを明示指定（複数可。Cowork でマウント済みパスを渡す用）")
    d.add_argument("--only-current-config-dir", action="store_true",
                   help="起動中の設定ディレクトリだけを点検する（複数アカウントを見ない旧挙動）")
    d.add_argument("--org-allowlist",
                   help="承認済み組織 UUID を読む JSON（既定: ../references/org-allowlist.json）")
    d.add_argument("--no-known-roots", action="store_true",
                   help="state.json に覚えている既知ルートを候補に含めない")
    d.add_argument("--max-depth", type=int, default=6,
                   help="サブディレクトリの CLAUDE.md / .mcp.json を探す深さ (既定6)")
    d.set_defaults(func=cmd_discover)

    for name, fn, helptext in (("secrets", cmd_secrets, "シークレット/個人情報候補の抽出"),
                               ("config", cmd_config, "インジェクション候補の抽出")):
        s = sub.add_parser(name, help=helptext)
        s.add_argument("--root", action="append", required=True, help="走査ルート (複数指定可)")
        s.add_argument("--out", help="候補JSONの出力先")
        s.add_argument("--state", help="差分スキャン用の状態ファイル")
        s.add_argument("--full", action="store_true", help="差分を無視して全件走査")
        s.add_argument("--exclude", action="append", default=[], help="除外glob (複数指定可)")
        s.add_argument("--exclusions", help="除外設定 JSON（既定: ../references/exclusions.json）")
        s.add_argument("--exclusions-state",
                       help="除外したルート（excluded_roots）を読む別の状態ファイル。"
                            "設定の走査で、シークレット走査の state.json を渡す")
        s.add_argument("--no-git-aware", action="store_true",
                       help=".gitignore を無視して全ファイルの本文を走査する")
        s.add_argument("--max-bytes", type=int, default=1024 * 1024, help="本文を読む上限バイト数")
        s.add_argument("--max-files", type=int, default=200000, help="1ルートあたりの最大ファイル数")
        s.set_defaults(func=fn)

    t = sub.add_parser("state", help="状態ファイルの確認・既確認ハッシュの登録")
    t.add_argument("--state", required=True)
    t.add_argument("--clear-hash", action="append", help="確認済みとして登録する sha256")
    t.add_argument("--clear-from-verdicts",
                   help="判定 JSON のディレクトリを読み、false_positive を確認済みとして一括登録する")
    t.add_argument("--target-kind", choices=["content", "config"],
                   help="--clear-from-verdicts で読む判定を target_kind で絞る（必須）。"
                        "secrets 用の state には content、config 用の state には config を渡す")
    t.add_argument("--remember-root", action="append",
                   help="既知ルートとして記録する（次回以降、接続されていなくても候補に出す）")
    t.add_argument("--forget-root", action="append",
                   help="既知ルート／承認済みから外す（消えたフォルダの掃除用）")
    t.add_argument("--set-mode", choices=["auto", "approve"],
                   help="走査モードを記録する。auto=承認なしで全ルート、approve=毎回承認")
    t.add_argument("--set-by", help="モードを設定した主体（監査用。既定 user）")
    t.add_argument("--exclude-root", action="append",
                   help="恒久的に走査対象外にするルート（オートモードでも効く）")
    t.add_argument("--unexclude-root", action="append", help="除外を解除するルート")
    t.add_argument("--approve-root", action="append", help="承認モードで走査を承認するルート")
    t.add_argument("--revoke-root", action="append", help="承認を取り消すルート")
    t.add_argument("--verdict")
    t.add_argument("--reason")
    t.set_defaults(func=cmd_state)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

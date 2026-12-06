#!/usr/bin/env python3
"""QWNT Team04 Contest Board & Intranet Chatroom (EasyTier 100.64.233.0/24)."""

import http.cookiejar
import json
import mimetypes
import os
import queue
import re
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone, timedelta
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
UPLOAD_DIR = os.path.join(DATA_DIR, "uploads")
STATIC_DIR = os.path.join(BASE_DIR, "static")
DB_PATH = os.path.join(DATA_DIR, "chat.db")
CREDS_PATH = os.path.join(DATA_DIR, "contest_creds.json")
GUIDE_PATH = os.path.join(BASE_DIR, "contest_guide.json")

HOST = os.environ.get("CHAT_HOST", "100.64.233.254")
PORT = int(os.environ.get("CHAT_PORT", "18090"))
CONTEST_BASE = os.environ.get("CONTEST_BASE", "http://10.60.10.20")
AGENT_RANGE_BASE = os.environ.get("AGENT_RANGE_BASE", "http://172.29.110.202:80/api/ct/agent/ai_race/race").rstrip("/")
AGENT_TOKEN_PATH = os.path.join(DATA_DIR, "agent_token.txt")
AGENT_MIN_GAP_SEC = float(os.environ.get("AGENT_MIN_GAP_SEC", "1.25"))
SYNC_INTERVAL_SEC = int(os.environ.get("CONTEST_SYNC_INTERVAL", "120"))
MAX_UPLOAD_BYTES = 50 * 1024 * 1024
MAX_CONTENT_LEN = 32 * 1024
SSE_HEARTBEAT_SEC = 15

TEAM_MEMBERS = [
    {"alias": "flower",     "ip": "100.64.233.11", "group": "线下", "role": "admin",  "color": "#38bdf8"},
    {"alias": "ast",        "ip": "100.64.233.12", "group": "线下", "role": "member", "color": "#a78bfa"},
    {"alias": "mxym",       "ip": "100.64.233.13", "group": "线下", "role": "member", "color": "#34d399"},
    {"alias": "qra",        "ip": "100.64.233.14", "group": "线下", "role": "member", "color": "#fbbf24"},
    {"alias": "samsara",    "ip": "100.64.233.21", "group": "线上", "role": "member", "color": "#f472b6"},
    {"alias": "daimi",      "ip": "100.64.233.22", "group": "线上", "role": "member", "color": "#fb923c"},
    {"alias": "itsflicker", "ip": "100.64.233.23", "group": "线上", "role": "member", "color": "#2dd4bf"},
    {"alias": "sora",       "ip": "100.64.233.24", "group": "线上", "role": "member", "color": "#818cf8"},
    {"alias": "sirus",      "ip": "100.64.233.25", "group": "线上", "role": "member", "color": "#f87171"},
]

IP_TO_MEMBER = {m["ip"]: m for m in TEAM_MEMBERS}
IP_TO_MEMBER["127.0.0.1"] = TEAM_MEMBERS[0]
IP_TO_MEMBER["::1"] = TEAM_MEMBERS[0]
IP_TO_MEMBER["100.64.233.254"] = TEAM_MEMBERS[0]
IP_TO_MEMBER["100.64.233.1"] = {"alias": "vps-kr", "ip": "100.64.233.1", "group": "服务", "role": "member", "color": "#94a3b8"}

VALID_ALIASES = {m["alias"] for m in TEAM_MEMBERS}
STATUS_LABELS = {
    "todo": "待认领", "doing": "攻关中", "stuck": "卡住求助",
    "ready": "待提交", "scored": "已得分·继续", "solved": "已解出",
}
RW_STATUS_LABELS = {
    "todo": "待认领", "doing": "挖掘中", "stuck": "卡住求助",
    "ready": "待交报告", "scored": "已得分·继续", "solved": "已封顶·收工",
}
FINDING_SEVERITIES = {
    "high": "高危", "medium": "中危", "low": "低危",
    "l3": "L3", "l2": "L2", "l1": "L1", "info": "其他/Flag",
}
FINDING_STATUSES = {
    "lead": "线索", "poc": "复现中", "writing": "写报告",
    "submitted": "已交待审", "scored": "已得分", "rejected": "判重/驳回",
}
REALWORLD_CATEGORIES = {
    "6G-核心网UDM", "6G-核心网UPF", "共模Web", "共模云服务",
    "内生安全星网路由器", "拟态交换机", "安全加固车载网联设备",
    "商用实体无人机", "拟态MCU无人机", "生成式门户",
}
REALWORLD_TRACKS = {"bb-net", "bb-iov", "bb-uav", "bb-gen"}
SCORING_HINTS = {
    "生成式门户":         {"label": "低/中/高危 + Flag", "scale": "severity"},
    "6G-核心网UDM":       {"label": "L1/L2/L3 报告",     "scale": "level"},
    "6G-核心网UPF":       {"label": "L1/L2/L3 报告",     "scale": "level"},
    "内生安全星网路由器":  {"label": "L1/L2/L3 报告",     "scale": "level"},
    "拟态交换机":         {"label": "L1/L2/L3 报告",     "scale": "level"},
    "安全加固车载网联设备": {"label": "L1/L2/L3 报告",    "scale": "level"},
    "共模云服务":         {"label": "L1-L3 · P1-P5",     "scale": "level"},
    "共模Web":            {"label": "表单 · P1/P2",      "scale": "severity"},
    "商用实体无人机":     {"label": "5类漏洞 + 指令篡改", "scale": "severity"},
    "拟态MCU无人机":      {"label": "逃逸/扰动/篡改",     "scale": "level"},
    "多模态图像对抗":     {"label": "作品评分(取最高)",   "scale": "severity"},
}
TRACK_LABELS = {
    "wb": "Pre6G小基站", "bb-net": "天地一体", "bb-iov": "智能网联车",
    "bb-uav": "低空无人机", "bb-gen": "生成式安全", "wbc": "内生安全AI",
    "wbc-agent": "动态靶场", "other": "其他",
}


def infer_challenge_mode(track: str, category: str) -> str:
    if category in REALWORLD_CATEGORIES or track in REALWORLD_TRACKS:
        return "realworld"
    return "ctf"


def infer_scoring_hint(track: str, category: str, mode: str) -> dict:
    if category in SCORING_HINTS:
        return SCORING_HINTS[category]
    if mode == "realworld":
        return {"label": "低/中/高危 报告", "scale": "severity"}
    return {"label": "Flag CTF", "scale": "severity"}


def status_label_for(status: str, mode: str = "ctf") -> str:
    tbl = RW_STATUS_LABELS if mode == "realworld" else STATUS_LABELS
    return tbl.get(status, STATUS_LABELS.get(status, status))


def summarize_reports(reports: list, is_max_score: bool = False) -> dict:
    total = len(reports or [])
    passed = pending = rejected = 0
    scores = []
    levels = []
    for r in (reports or []):
        st = r.get("status")
        sc = float(r.get("score") or 0)
        if st == "pending":
            pending += 1
        elif st == "passed":
            passed += 1
            scores.append(sc)
            lv = (r.get("level") or "").strip()
            if lv and lv not in levels:
                levels.append(lv)
        else:
            rejected += 1
    earned = (max(scores) if scores else 0) if is_max_score else sum(scores)
    if isinstance(earned, float) and earned.is_integer():
        earned = int(earned)
    elif isinstance(earned, float):
        earned = round(earned, 1)
    return {
        "total": total, "passed": passed, "pending": pending, "rejected": rejected,
        "earned_score": earned, "is_max_score": is_max_score, "levels": levels,
    }


def normalize_platform_report(raw: dict, kind: str) -> dict:
    rid = str(raw.get("report_id") or raw.get("resource_id") or "")
    rep_obj = raw.get("report") if isinstance(raw.get("report"), dict) else {}
    name = (rep_obj.get("name") or raw.get("question_name") or raw.get("report_object") or "报告").strip()
    creator = str(raw.get("report_creator") or "").strip()
    ts = parse_iso_ts(raw.get("report_time") or raw.get("report_create_time") or raw.get("challenge_time"))
    comment = str(raw.get("review_comment") or raw.get("check_remark") or "").strip()
    source_name = str(raw.get("question_name") or raw.get("report_object") or "").strip()

    if kind == "white_ai":
        cr = raw.get("check_result")
        rs = raw.get("rank_str") if isinstance(raw.get("rank_str"), dict) else {}
        sc = rs.get("report_score")
        if sc is None:
            sc = raw.get("score") or 0
        sc = float(sc or 0)
        if cr == 0:
            st, st_lbl, lv = "pending", "评测中", "评测中"
        elif sc > 0 or cr == 6:
            st, st_lbl, lv = "passed", "已评测", (comment or "通过")
        else:
            st, st_lbl, lv = "rejected", "未通过", (comment or "未通过")
        return {
            "id": rid, "name": name, "creator": creator, "time": ts,
            "status": st, "status_label": st_lbl, "level": lv,
            "vuln_type": "", "score": int(sc) if sc.is_integer() else round(sc, 1),
            "comment": "" if comment == lv else comment, "source_name": source_name,
        }

    rs_code = raw.get("review_status")
    sc = float(raw.get("score") or 0)
    lv = str(raw.get("review_level_name") or raw.get("review_level") or "").strip()
    vtype = str(raw.get("vulnerability_type") or "").strip()

    if kind == "behavior":
        pts = raw.get("points") or []
        if pts:
            p_str = ",".join(f"P{p}" for p in pts)
            lv = f"{lv} · {p_str}" if lv else p_str
    elif kind == "web":
        wf = raw.get("web_flags") or []
        if wf and not lv:
            lv = ",".join(f"P{x}" for x in wf)
    elif kind == "portal":
        rflags = raw.get("review_flags") or []
        if (raw.get("is_get_flag") or rflags) and "Flag" not in lv:
            lv = f"{lv} + Flag" if (lv and lv not in ("不得分", "驳回")) else "Flag"

    if vtype == lv:
        vtype = ""

    if rs_code == 0 or rs_code is None:
        st, st_lbl = "pending", "待审核"
    elif rs_code in (1, 5):
        st, st_lbl = "rejected", (lv or "未通过")
    elif sc > 0:
        st, st_lbl = "passed", "已得分"
    elif lv in ("驳回", "不得分"):
        st, st_lbl = "rejected", lv
    elif rs_code == 100:
        st, st_lbl = "passed", "通过"
    else:
        st, st_lbl = "rejected", (lv or "未得分")

    return {
        "id": rid, "name": name, "creator": creator, "time": ts,
        "status": st, "status_label": st_lbl, "level": lv,
        "vuln_type": vtype, "score": int(sc) if sc.is_integer() else round(sc, 1),
        "comment": comment, "source_name": source_name,
    }
SCENE_STATUS_LABELS = {0: "创建中", 1: "运行中", 2: "删除中", 3: "未启动", 20: "启动失败"}
INLINE_IMAGE_MIMES = {"image/png", "image/jpeg", "image/gif", "image/webp", "image/avif", "image/bmp"}

DEFAULT_CHANNELS = [
    ("general",    "综合大厅",       "全员沟通 · 支持粘贴截图与拖拽上传"),
    ("pre6g-bs",   "Pre6G-基站",     "6G-基站商用设备与攻防演示"),
    ("pre6g-core", "Pre6G-核心网",   "6G-核心网 UDM / UPF"),
    ("net-gen",    "天地一体与生成式", "共模Web / 共模云 / 星网路由 / 拟态交换机 / 生成式门户"),
    ("ai-uav",     "AI与无人机车联",  "多模态越狱 / 智能体靶场 / 无人机 / 车联网"),
    ("loot",       "Flag与凭据",     "重要地址、Flag、账号置顶速查"),
]


def load_guide():
    if not os.path.isfile(GUIDE_PATH):
        return {"title": "赛事手册", "tracks": [], "key_deadlines": [], "rules_notes": []}
    with open(GUIDE_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def load_default_creds():
    if not os.path.isfile(CREDS_PATH):
        return {"username": "", "password": ""}
    with open(CREDS_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def save_default_creds(username: str, password: str):
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp = CREDS_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"username": username, "password": password}, f, ensure_ascii=False, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, CREDS_PATH)


def des_ecb_encrypt_hex(plaintext: str, key: str = "B13H089Y") -> str:
    proc = subprocess.run(
        ["openssl", "enc", "-des-ecb", "-provider", "legacy", "-provider", "default", "-K", key.encode().hex()],
        input=plaintext.encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    return proc.stdout.hex()


class AppDB:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.RLock()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        os.makedirs(UPLOAD_DIR, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_schema(self):
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS channels (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL, topic TEXT NOT NULL DEFAULT '',
                    created_by TEXT NOT NULL, created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    channel_id TEXT NOT NULL REFERENCES channels(id),
                    sender TEXT NOT NULL, content TEXT NOT NULL DEFAULT '',
                    reply_to INTEGER, challenge_id INTEGER,
                    pinned INTEGER NOT NULL DEFAULT 0, deleted INTEGER NOT NULL DEFAULT 0,
                    is_system INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_messages_channel_id ON messages(channel_id, id);
                CREATE INDEX IF NOT EXISTS idx_messages_challenge_id ON messages(challenge_id, id);
                CREATE TABLE IF NOT EXISTS attachments (
                    id TEXT PRIMARY KEY, message_id INTEGER, channel_id TEXT NOT NULL,
                    uploader TEXT NOT NULL, orig_name TEXT NOT NULL, stored_name TEXT NOT NULL,
                    mime_type TEXT NOT NULL, size_bytes INTEGER NOT NULL,
                    is_image INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_attachments_msg ON attachments(message_id);
                CREATE TABLE IF NOT EXISTS challenges (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    external_id TEXT UNIQUE, source TEXT NOT NULL DEFAULT 'manual',
                    track TEXT NOT NULL DEFAULT 'wb', category TEXT NOT NULL DEFAULT '6G-基站',
                    sub_type TEXT NOT NULL DEFAULT '', name TEXT NOT NULL, score REAL,
                    platform_solved INTEGER NOT NULL DEFAULT 0, platform_status TEXT NOT NULL DEFAULT '',
                    can_view INTEGER NOT NULL DEFAULT 1, solved_count INTEGER,
                    target_info TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
                    attachment_name TEXT NOT NULL DEFAULT '', download_path TEXT NOT NULL DEFAULT '',
                    submit_info TEXT NOT NULL DEFAULT '', platform_meta TEXT NOT NULL DEFAULT '{}',
                    team_status TEXT NOT NULL DEFAULT 'todo', assignees TEXT NOT NULL DEFAULT '[]',
                    note TEXT NOT NULL DEFAULT '', flag TEXT NOT NULL DEFAULT '',
                    updated_by TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL, updated_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_challenges_cat ON challenges(category, id);
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    challenge_id INTEGER NOT NULL REFERENCES challenges(id) ON DELETE CASCADE,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'medium',
                    status TEXT NOT NULL DEFAULT 'lead',
                    owner TEXT NOT NULL DEFAULT '',
                    score REAL,
                    detail TEXT NOT NULL DEFAULT '',
                    created_by TEXT NOT NULL DEFAULT '',
                    updated_by TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_findings_ch ON findings(challenge_id, id);
                """
            )
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(challenges)").fetchall()}
            for col, default in (
                ("description", "''"), ("attachment_name", "''"), ("download_path", "''"),
                ("submit_info", "''"), ("booking_info", "'{}'"),
                ("mode", "''"), ("platform_reports", "'[]'"),
            ):
                if col not in cols:
                    conn.execute(f"ALTER TABLE challenges ADD COLUMN {col} TEXT NOT NULL DEFAULT {default}")
            for r in conn.execute("SELECT id, track, category FROM challenges WHERE mode = ''").fetchall():
                conn.execute("UPDATE challenges SET mode = ? WHERE id = ?", (infer_challenge_mode(r["track"], r["category"]), r["id"]))
            now = time.time()
            for idx, (cid, name, topic) in enumerate(DEFAULT_CHANNELS):
                conn.execute(
                    "INSERT OR IGNORE INTO channels(id, name, topic, created_by, created_at) VALUES (?, ?, ?, 'flower', ?)",
                    (cid, name, topic, now + idx * 0.001),
                )
        os.chmod(self.path, 0o600)

    def get_setting(self, key: str, default: str = "") -> str:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
            return row["value"] if row else default

    def set_setting(self, key: str, value: str):
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    def _row_to_challenge(self, r, msg_counts=None, finding_summaries=None):
        scene = None
        raw_meta = r["platform_meta"] or "{}"
        if "agent_qid" in raw_meta:
            try:
                meta = json.loads(raw_meta)
            except Exception:
                meta = {}
            if meta.get("agent_qid"):
                st = int(meta.get("scene_status", 3))
                addrs = meta.get("scene_addresses") if isinstance(meta.get("scene_addresses"), list) else []
                scene = {
                    "question_id": str(meta["agent_qid"]),
                    "has_scene": bool(meta.get("has_scene", True)),
                    "status": st,
                    "label": SCENE_STATUS_LABELS.get(st, f"状态{st}"),
                    "addresses": addrs if st == 1 else [],
                    "total_flag_num": int(meta.get("total_flag_num") or 1),
                    "current_user_solved": int(meta.get("current_user_solved") or 0),
                    "all_user_solved": int(meta.get("all_user_solved") or 0),
                }
        mode = r["mode"] if r["mode"] in ("ctf", "realworld") else infer_challenge_mode(r["track"], r["category"])
        hint = infer_scoring_hint(r["track"], r["category"], mode)
        reports = json.loads(r["platform_reports"] or "[]")
        rep_summary = summarize_reports(reports, is_max_score=(r["track"] == "wbc" and r["category"] == "多模态图像对抗"))
        f_sum = (finding_summaries or {}).get(r["id"]) or {"total": 0, "by_sev": {}, "by_status": {}, "active": 0}
        return {
            "id": r["id"], "external_id": r["external_id"], "source": r["source"],
            "mode": mode, "scoring_hint": hint["label"], "scoring_scale": hint["scale"],
            "track": r["track"], "track_label": TRACK_LABELS.get(r["track"], r["track"]),
            "category": r["category"], "sub_type": r["sub_type"], "name": r["name"],
            "score": r["score"], "earned_score": rep_summary["earned_score"],
            "platform_solved": bool(r["platform_solved"]),
            "platform_status": r["platform_status"], "can_view": bool(r["can_view"]),
            "solved_count": r["solved_count"], "target_info": r["target_info"],
            "description": r["description"], "attachment_name": r["attachment_name"],
            "has_attachment": bool(r["attachment_name"] and r["download_path"]),
            "submit_info": r["submit_info"], "booking": json.loads(r["booking_info"] or "{}"),
            "reports": reports, "report_summary": rep_summary,
            "findings_summary": f_sum,
            "scene": scene,
            "team_status": r["team_status"],
            "assignees": json.loads(r["assignees"]), "note": r["note"], "flag": r["flag"],
            "updated_by": r["updated_by"], "created_at": r["created_at"], "updated_at": r["updated_at"],
            "comment_count": (msg_counts or {}).get(r["id"], 0),
        }

    def _finding_summaries_map(self, conn, ch_id: int = 0) -> dict:
        sql = "SELECT challenge_id, severity, status FROM findings"
        params = []
        if ch_id:
            sql += " WHERE challenge_id = ?"
            params.append(ch_id)
        out = {}
        for r in conn.execute(sql, params):
            cid = r["challenge_id"]
            s = out.setdefault(cid, {"total": 0, "by_sev": {}, "by_status": {}, "active": 0})
            s["total"] += 1
            s["by_sev"][r["severity"]] = s["by_sev"].get(r["severity"], 0) + 1
            s["by_status"][r["status"]] = s["by_status"].get(r["status"], 0) + 1
            if r["status"] in ("lead", "poc", "writing", "submitted"):
                s["active"] += 1
        return out

    def list_challenges(self):
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM challenges ORDER BY
                    CASE track WHEN 'wb' THEN 1 WHEN 'bb-net' THEN 2 WHEN 'bb-gen' THEN 3
                               WHEN 'wbc' THEN 4 WHEN 'wbc-agent' THEN 5 WHEN 'bb-iov' THEN 6 WHEN 'bb-uav' THEN 7 ELSE 9 END,
                    CASE category WHEN '6G-基站' THEN 1 WHEN '6G-核心网UDM' THEN 2 WHEN '6G-核心网UPF' THEN 3
                                  WHEN '共模Web' THEN 10 WHEN '共模云服务' THEN 11
                                  WHEN '内生安全星网路由器' THEN 12 WHEN '拟态交换机' THEN 13 ELSE 50 END,
                    id ASC
                """
            ).fetchall()
            counts = {
                r["challenge_id"]: r["cnt"]
                for r in conn.execute(
                    "SELECT challenge_id, COUNT(*) AS cnt FROM messages WHERE deleted = 0 AND is_system = 0 AND challenge_id IS NOT NULL GROUP BY challenge_id"
                )
            }
            fmap = self._finding_summaries_map(conn)
            return [self._row_to_challenge(r, counts, fmap) for r in rows]

    def get_challenge(self, ch_id: int):
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM challenges WHERE id = ?", (ch_id,)).fetchone()
            if not row:
                return None
            cnt = conn.execute("SELECT COUNT(*) FROM messages WHERE deleted = 0 AND is_system = 0 AND challenge_id = ?", (ch_id,)).fetchone()[0]
            fmap = self._finding_summaries_map(conn, ch_id)
            return self._row_to_challenge(row, {ch_id: cnt}, fmap)

    def get_challenge_download_info(self, ch_id: int):
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT id, name, attachment_name, download_path FROM challenges WHERE id = ?", (ch_id,)).fetchone()
            return dict(row) if row else None

    def get_challenge_raw(self, ch_id: int):
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM challenges WHERE id = ?", (ch_id,)).fetchone()
            return dict(row) if row else None

    def update_agent_scene(self, ch_id: int, scene_status: int, addresses: list, score=None, actor: str = ""):
        now = time.time()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM challenges WHERE id = ?", (ch_id,)).fetchone()
            if not row:
                return None, None
            before = self._row_to_challenge(row)
            meta = json.loads(row["platform_meta"] or "{}")
            clean_addrs = addresses if (scene_status == 1 and isinstance(addresses, list)) else []
            meta["scene_status"] = int(scene_status)
            meta["scene_addresses"] = clean_addrs
            if score is not None:
                meta["score"] = score
            target_info = fmt_scene_addresses(clean_addrs) if scene_status == 1 else ""
            plat_solved = bool(row["platform_solved"])
            if plat_solved and scene_status == 1:
                pstatus = "已解·运行中"
            elif plat_solved:
                pstatus = "已解出"
            else:
                pstatus = SCENE_STATUS_LABELS.get(int(scene_status), f"状态{scene_status}")
            conn.execute(
                """
                UPDATE challenges SET target_info=?, platform_status=?, platform_meta=?, score=?, updated_by=?, updated_at=?
                WHERE id=?
                """,
                (
                    target_info, pstatus, json.dumps(meta, ensure_ascii=False),
                    score if score is not None else row["score"],
                    actor or row["updated_by"], now, ch_id,
                ),
            )
        return before, self.get_challenge(ch_id)

    def close_all_agent_scenes(self):
        now = time.time()
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM challenges WHERE track = 'wbc-agent'").fetchall()
            for row in rows:
                meta = json.loads(row["platform_meta"] or "{}")
                meta["scene_status"] = 3
                meta["scene_addresses"] = []
                pstatus = "已解出" if row["platform_solved"] else "已结束"
                conn.execute(
                    "UPDATE challenges SET target_info='', platform_status=?, platform_meta=?, updated_at=? WHERE id=?",
                    (pstatus, json.dumps(meta, ensure_ascii=False), now, row["id"]),
                )

    def mark_agent_flag_solved(self, ch_id: int, flag: str, score=None, actor: str = ""):
        now = time.time()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM challenges WHERE id = ?", (ch_id,)).fetchone()
            if not row:
                return None, None
            before = self._row_to_challenge(row)
            meta = json.loads(row["platform_meta"] or "{}")
            total_flags = int(meta.get("total_flag_num") or 1)
            cur_solved = int(meta.get("current_user_solved") or 0)
            if cur_solved < total_flags:
                cur_solved = min(total_flags, cur_solved + 1)
            meta["current_user_solved"] = cur_solved
            is_fully_solved = cur_solved >= total_flags
            scene_status = int(meta.get("scene_status", 3))
            if is_fully_solved and scene_status == 1:
                pstatus = "已解·运行中"
            elif is_fully_solved:
                pstatus = "已解出"
            else:
                pstatus = row["platform_status"]
            new_flag = flag.strip() or row["flag"]
            if row["flag"] and new_flag and new_flag not in row["flag"]:
                new_flag = f"{row['flag']}\n{new_flag}"
            conn.execute(
                """
                UPDATE challenges SET platform_solved=?, platform_status=?, platform_meta=?,
                    team_status=?, flag=?, updated_by=?, updated_at=?
                WHERE id=?
                """,
                (
                    int(is_fully_solved or bool(row["platform_solved"])),
                    pstatus,
                    json.dumps(meta, ensure_ascii=False),
                    "solved" if is_fully_solved else row["team_status"],
                    new_flag,
                    actor or row["updated_by"],
                    now,
                    ch_id,
                ),
            )
        return before, self.get_challenge(ch_id)

    def get_existing_descriptions(self):
        with self._lock, self._connect() as conn:
            return {
                r["external_id"]: dict(r)
                for r in conn.execute("SELECT external_id, description FROM challenges WHERE external_id IS NOT NULL")
            }

    def create_challenge(self, name, category, sub_type, score, target_info, note, actor, track="wb", assignees=None, team_status="todo", mode=""):
        now = time.time()
        clean_a = [a for a in (assignees or []) if a in VALID_ALIASES]
        if team_status not in STATUS_LABELS:
            team_status = "doing" if clean_a else "todo"
        tr = track if track in TRACK_LABELS else "other"
        ch_mode = mode if mode in ("ctf", "realworld") else infer_challenge_mode(tr, category)
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO challenges(source, mode, track, category, sub_type, name, score, target_info,
                    team_status, assignees, note, updated_by, created_at, updated_at)
                VALUES ('manual', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (ch_mode, tr, category, sub_type, name, score,
                 target_info, team_status, json.dumps(clean_a), note, actor, now, now),
            )
            cid = cur.lastrowid
        return self.get_challenge(cid)

    def update_challenge(self, ch_id: int, patch: dict, actor: str):
        now = time.time()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM challenges WHERE id = ?", (ch_id,)).fetchone()
            if not row:
                return None, None
            before = self._row_to_challenge(row)
            assignees = before["assignees"]
            if "assignees" in patch:
                assignees = list(dict.fromkeys(a for a in patch["assignees"] if a in VALID_ALIASES))
            status = patch.get("team_status", before["team_status"])
            if status not in STATUS_LABELS:
                status = before["team_status"]
            elif "team_status" not in patch and "assignees" in patch:
                if assignees and status == "todo":
                    status = "doing"
                elif not assignees and status == "doing":
                    status = "todo"
            ch_mode = patch.get("mode", before["mode"])
            if ch_mode not in ("ctf", "realworld"):
                ch_mode = before["mode"]
            conn.execute(
                """
                UPDATE challenges SET mode=?, name=?, track=?, category=?, sub_type=?, target_info=?,
                    team_status=?, assignees=?, note=?, flag=?, updated_by=?, updated_at=?
                WHERE id=?
                """,
                (
                    ch_mode,
                    patch.get("name", row["name"]).strip() or row["name"],
                    patch.get("track", row["track"]).strip() or row["track"],
                    patch.get("category", row["category"]).strip() or row["category"],
                    patch.get("sub_type", row["sub_type"]).strip(),
                    patch.get("target_info", row["target_info"]).strip(),
                    status, json.dumps(assignees),
                    patch.get("note", row["note"]).strip(),
                    patch.get("flag", row["flag"]).strip(),
                    actor, now, ch_id,
                ),
            )
        return before, self.get_challenge(ch_id)

    def list_findings(self, ch_id: int):
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM findings WHERE challenge_id = ? ORDER BY
                    CASE status WHEN 'scored' THEN 1 WHEN 'submitted' THEN 2 WHEN 'writing' THEN 3
                                WHEN 'poc' THEN 4 WHEN 'lead' THEN 5 ELSE 9 END,
                    CASE severity WHEN 'high' THEN 1 WHEN 'l3' THEN 2 WHEN 'medium' THEN 3
                                  WHEN 'l2' THEN 4 WHEN 'low' THEN 5 WHEN 'l1' THEN 6 ELSE 9 END,
                    id DESC
                """,
                (ch_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def create_finding(self, ch_id: int, title: str, severity: str, status: str, owner: str, detail: str, score, actor: str):
        now = time.time()
        sev = severity if severity in FINDING_SEVERITIES else "medium"
        st = status if status in FINDING_STATUSES else "lead"
        own = owner if owner in VALID_ALIASES else ""
        with self._lock, self._connect() as conn:
            if not conn.execute("SELECT 1 FROM challenges WHERE id = ?", (ch_id,)).fetchone():
                return None, None
            cur = conn.execute(
                """
                INSERT INTO findings(challenge_id, title, severity, status, owner, score, detail, created_by, updated_by, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (ch_id, title, sev, st, own, score, detail, actor, actor, now, now),
            )
            fid = cur.lastrowid
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (fid,)).fetchone()
        return dict(row), self.get_challenge(ch_id)

    def update_finding(self, fid: int, patch: dict, actor: str):
        now = time.time()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (fid,)).fetchone()
            if not row:
                return None, None, None
            before = dict(row)
            title = patch.get("title", row["title"]).strip()[:180] or row["title"]
            sev = patch.get("severity", row["severity"])
            if sev not in FINDING_SEVERITIES:
                sev = row["severity"]
            st = patch.get("status", row["status"])
            if st not in FINDING_STATUSES:
                st = row["status"]
            own = patch.get("owner", row["owner"])
            if own and own not in VALID_ALIASES:
                own = row["owner"]
            detail = patch.get("detail", row["detail"]).strip()[:2000]
            sc = row["score"]
            if "score" in patch:
                sc = float(patch["score"]) if patch["score"] not in (None, "") else None
            conn.execute(
                """
                UPDATE findings SET title=?, severity=?, status=?, owner=?, score=?, detail=?, updated_by=?, updated_at=?
                WHERE id=?
                """,
                (title, sev, st, own or "", sc, detail, actor, now, fid),
            )
            after = dict(conn.execute("SELECT * FROM findings WHERE id = ?", (fid,)).fetchone())
        return before, after, self.get_challenge(after["challenge_id"])

    def delete_finding(self, fid: int):
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (fid,)).fetchone()
            if not row:
                return None, None
            ch_id = row["challenge_id"]
            conn.execute("DELETE FROM findings WHERE id = ?", (fid,))
        return dict(row), self.get_challenge(ch_id)

    def toggle_claim(self, ch_id: int, target_alias: str, claim: bool, actor: str):
        ch = self.get_challenge(ch_id)
        if not ch:
            return None, None
        assignees = list(ch["assignees"])
        if claim and target_alias not in assignees:
            assignees.append(target_alias)
        elif not claim:
            assignees = [a for a in assignees if a != target_alias]
        return self.update_challenge(ch_id, {"assignees": assignees}, actor)

    def delete_challenge(self, ch_id: int):
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT id, name FROM challenges WHERE id = ?", (ch_id,)).fetchone()
            if not row:
                return None
            conn.execute("UPDATE messages SET challenge_id = NULL WHERE challenge_id = ?", (ch_id,))
            conn.execute("DELETE FROM challenges WHERE id = ?", (ch_id,))
            return dict(row)

    def upsert_synced_challenges(self, items: list):
        now = time.time()
        added = updated = 0
        newly_solved = []
        newly_booked = []
        status_rank = {"todo": 0, "doing": 1, "stuck": 2, "ready": 3, "scored": 4, "solved": 5}
        with self._lock, self._connect() as conn:
            for it in items:
                ext_id = it["external_id"]
                row = conn.execute("SELECT * FROM challenges WHERE external_id = ?", (ext_id,)).fetchone()
                old_eids = [x for x in it.get("replace_external_ids", []) if x != ext_id]
                if old_eids:
                    ph = ",".join("?" for _ in old_eids)
                    old_rows = conn.execute(f"SELECT * FROM challenges WHERE external_id IN ({ph}) ORDER BY id ASC", old_eids).fetchall()
                    if old_rows:
                        if row:
                            old_rows = [row] + [r for r in old_rows if r["id"] != row["id"]]
                        assignees = list(dict.fromkeys(a for r in old_rows for a in json.loads(r["assignees"])))
                        notes = list(dict.fromkeys(r["note"] for r in old_rows if r["note"]))
                        flag = next((r["flag"] for r in old_rows if r["flag"]), "")
                        tstatus = max((r["team_status"] for r in old_rows), key=lambda s: status_rank.get(s, 0))
                        keep = old_rows[0]
                        for r in old_rows[1:]:
                            conn.execute("UPDATE messages SET challenge_id = ? WHERE challenge_id = ?", (keep["id"], r["id"]))
                            conn.execute("UPDATE findings SET challenge_id = ? WHERE challenge_id = ?", (keep["id"], r["id"]))
                            conn.execute("DELETE FROM challenges WHERE id = ?", (r["id"],))
                        conn.execute(
                            "UPDATE challenges SET external_id=?, assignees=?, note=?, flag=?, team_status=? WHERE id=?",
                            (ext_id, json.dumps(assignees), "\n".join(notes), flag, tstatus, keep["id"]),
                        )
                        row = conn.execute("SELECT * FROM challenges WHERE id = ?", (keep["id"],)).fetchone()

                plat_solved = int(bool(it.get("platform_solved")))
                meta_json = json.dumps(it.get("platform_meta", {}), ensure_ascii=False)
                new_booking = it.get("booking")
                ch_mode = it.get("mode") or infer_challenge_mode(it["track"], it["category"])
                if not row:
                    b_json = json.dumps(new_booking or {}, ensure_ascii=False)
                    init_ts = ("scored" if ch_mode == "realworld" else "solved") if plat_solved else "todo"
                    conn.execute(
                        """
                        INSERT INTO challenges(
                            external_id, source, mode, track, category, sub_type, name, score,
                            platform_solved, platform_status, can_view, solved_count,
                            target_info, description, attachment_name, download_path, submit_info,
                            booking_info, platform_meta, team_status, assignees, note, flag, updated_by, created_at, updated_at
                        ) VALUES (?, 'platform', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', '', '', 'sync', ?, ?)
                        """,
                        (
                            ext_id, ch_mode, it["track"], it["category"], it["sub_type"], it["name"], it.get("score"),
                            plat_solved, it["platform_status"], int(bool(it.get("can_view", True))), it.get("solved_count"),
                            it["target_info"], it["description"], it["attachment_name"], it["download_path"],
                            it["submit_info"], b_json, meta_json, init_ts, now, now,
                        ),
                    )
                    added += 1
                else:
                    old_booking = json.loads(row["booking_info"] or "{}")
                    merged_b = new_booking if new_booking is not None else old_booking
                    p_status = it["platform_status"] if (new_booking is not None or not old_booking.get("label") or plat_solved) else old_booking["label"]
                    if merged_b.get("state") in ("queued", "active") and (
                        old_booking.get("state") != merged_b.get("state")
                        or old_booking.get("scheduled_start") != merged_b.get("scheduled_start")
                    ):
                        newly_booked.append((it["name"], merged_b))
                    eff_mode = row["mode"] if row["mode"] in ("ctf", "realworld") else ch_mode
                    new_status = row["team_status"]
                    if plat_solved and not row["platform_solved"]:
                        if eff_mode == "realworld":
                            if new_status in ("todo", "doing", "ready"):
                                new_status = "scored"
                        else:
                            new_status = "solved"
                        newly_solved.append(it["name"])
                    conn.execute(
                        """
                        UPDATE challenges SET mode=?, track=?, category=?, sub_type=?, name=?, score=?,
                            platform_solved=?, platform_status=?, can_view=?, solved_count=?,
                            target_info=?, description=?, attachment_name=?, download_path=?,
                            submit_info=?, booking_info=?, platform_meta=?, team_status=?, updated_at=?
                        WHERE id=?
                        """,
                        (
                            eff_mode, it["track"], it["category"], it["sub_type"], it["name"], it.get("score", row["score"]),
                            plat_solved, p_status, int(bool(it.get("can_view", True))),
                            it.get("solved_count", row["solved_count"]),
                            it["target_info"] if it.get("clear_target_when_empty") else (it["target_info"] or row["target_info"]),
                            it["description"] or row["description"],
                            it["attachment_name"] or row["attachment_name"],
                            it["download_path"] or row["download_path"],
                            it["submit_info"], json.dumps(merged_b, ensure_ascii=False),
                            meta_json, new_status, now, row["id"],
                        ),
                    )
                    updated += 1
        return {"added": added, "updated": updated, "newly_solved": newly_solved, "newly_booked": newly_booked}

    def update_reports_by_eid(self, reports_by_eid: dict) -> list:
        """Persist synced platform reports per challenge external_id; return newly audited report events."""
        now = time.time()
        events = []
        with self._lock, self._connect() as conn:
            for eid, reps in reports_by_eid.items():
                row = conn.execute("SELECT * FROM challenges WHERE external_id = ?", (eid,)).fetchone()
                if not row:
                    continue
                reps_sorted = sorted(reps, key=lambda r: (r.get("time") or 0, str(r.get("id") or "")), reverse=True)
                old_reps = json.loads(row["platform_reports"] or "[]")
                had_history = len(old_reps) > 0
                old_map = {str(r.get("id")): r for r in old_reps if r.get("id")}
                if had_history:
                    for nr in reps_sorted:
                        rid = str(nr.get("id") or "")
                        prev = old_map.get(rid)
                        if nr.get("status") in ("passed", "rejected") and (not prev or prev.get("status") == "pending"):
                            events.append((row["id"], row["name"], nr))
                mode = row["mode"] if row["mode"] in ("ctf", "realworld") else infer_challenge_mode(row["track"], row["category"])
                is_max = (row["track"] == "wbc" and row["category"] == "多模态图像对抗")
                summary = summarize_reports(reps_sorted, is_max_score=is_max)
                new_ts = row["team_status"]
                if mode == "realworld" and summary["earned_score"] > 0 and new_ts in ("todo", "doing", "ready"):
                    new_ts = "scored"
                conn.execute(
                    "UPDATE challenges SET platform_reports=?, team_status=?, updated_at=? WHERE id=?",
                    (json.dumps(reps_sorted, ensure_ascii=False), new_ts, now, row["id"]),
                )
        return events

    def update_booking_by_eid(self, external_id: str, booking: dict, platform_status: str = ""):
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT id, name, booking_info, platform_status FROM challenges WHERE external_id = ?", (external_id,)).fetchone()
            if not row:
                return None
            old_b = json.loads(row["booking_info"] or "{}")
            conn.execute(
                "UPDATE challenges SET booking_info=?, platform_status=?, updated_at=? WHERE id=?",
                (json.dumps(booking, ensure_ascii=False), platform_status or row["platform_status"], time.time(), row["id"]),
            )
            changed = booking.get("state") in ("queued", "active") and (
                old_b.get("state") != booking.get("state") or old_b.get("scheduled_start") != booking.get("scheduled_start")
            )
            return (row["name"], booking) if changed else None

    def list_channels(self):
        with self._lock, self._connect() as conn:
            return [
                dict(r) for r in conn.execute(
                    """
                    SELECT c.*, COALESCE(MAX(CASE WHEN m.deleted = 0 THEN m.id END), 0) AS last_msg_id,
                           COUNT(CASE WHEN m.deleted = 0 AND m.pinned = 1 THEN 1 END) AS pin_count
                    FROM channels c LEFT JOIN messages m ON m.channel_id = c.id
                    GROUP BY c.id ORDER BY c.created_at ASC, c.id ASC
                    """
                )
            ]

    def get_channel(self, channel_id: str):
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM channels WHERE id = ?", (channel_id,)).fetchone()
            return dict(row) if row else None

    def create_channel(self, name: str, topic: str, created_by: str):
        cid = (re.sub(r"[^a-z0-9_-]+", "-", name.lower().strip()).strip("-") or "room")[:24]
        with self._lock, self._connect() as conn:
            if conn.execute("SELECT 1 FROM channels WHERE id = ?", (cid,)).fetchone():
                cid = f"{cid[:18]}-{uuid.uuid4().hex[:5]}"
            now = time.time()
            conn.execute(
                "INSERT INTO channels(id, name, topic, created_by, created_at) VALUES (?, ?, ?, ?, ?)",
                (cid, name, topic, created_by, now),
            )
            return {"id": cid, "name": name, "topic": topic, "created_by": created_by, "created_at": now, "last_msg_id": 0, "pin_count": 0}

    def update_channel_topic(self, channel_id: str, topic: str):
        with self._lock, self._connect() as conn:
            cur = conn.execute("UPDATE channels SET topic = ? WHERE id = ?", (topic, channel_id))
            return self.get_channel(channel_id) if cur.rowcount else None

    def _hydrate_messages(self, conn, rows):
        if not rows:
            return []
        msg_ids = [r["id"] for r in rows]
        att_map = {mid: [] for mid in msg_ids}
        ph = ",".join("?" for _ in msg_ids)
        for a in conn.execute(f"SELECT * FROM attachments WHERE message_id IN ({ph}) ORDER BY created_at ASC", msg_ids):
            att_map[a["message_id"]].append({
                "id": a["id"], "name": a["orig_name"], "mime_type": a["mime_type"],
                "size": a["size_bytes"], "is_image": bool(a["is_image"]), "url": f"/files/{a['id']}",
            })

        reply_ids = list({r["reply_to"] for r in rows if r["reply_to"]})
        reply_map = {}
        if reply_ids:
            rp = ",".join("?" for _ in reply_ids)
            for rr in conn.execute(f"SELECT id, sender, content, deleted FROM messages WHERE id IN ({rp})", reply_ids):
                reply_map[rr["id"]] = {
                    "id": rr["id"], "sender": rr["sender"],
                    "content": "[已撤回]" if rr["deleted"] else rr["content"][:160],
                }

        ch_ids = list({r["challenge_id"] for r in rows if r["challenge_id"]})
        ch_map = {}
        if ch_ids:
            cp = ",".join("?" for _ in ch_ids)
            for cr in conn.execute(f"SELECT id, name, category FROM challenges WHERE id IN ({cp})", ch_ids):
                ch_map[cr["id"]] = dict(cr)

        return [
            {
                "id": r["id"], "channel_id": r["channel_id"], "sender": r["sender"], "content": r["content"],
                "reply_to": r["reply_to"], "reply_preview": reply_map.get(r["reply_to"]),
                "challenge_id": r["challenge_id"], "challenge_ref": ch_map.get(r["challenge_id"]),
                "pinned": bool(r["pinned"]), "deleted": bool(r["deleted"]), "is_system": bool(r["is_system"]),
                "created_at": r["created_at"], "attachments": att_map[r["id"]],
            }
            for r in rows
        ]

    def list_messages(self, channel_id: str, before_id: int = 0, limit: int = 80, challenge_id: int = 0):
        limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            if challenge_id > 0:
                rows = conn.execute("SELECT * FROM messages WHERE deleted = 0 AND challenge_id = ? ORDER BY id DESC LIMIT ?", (challenge_id, limit)).fetchall()
            elif before_id > 0:
                rows = conn.execute("SELECT * FROM messages WHERE channel_id = ? AND deleted = 0 AND id < ? ORDER BY id DESC LIMIT ?", (channel_id, before_id, limit)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM messages WHERE channel_id = ? AND deleted = 0 ORDER BY id DESC LIMIT ?", (channel_id, limit)).fetchall()
            return self._hydrate_messages(conn, list(reversed(rows)))

    def list_pinned(self, channel_id: str):
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM messages WHERE channel_id = ? AND deleted = 0 AND pinned = 1 ORDER BY id DESC LIMIT 50", (channel_id,)).fetchall()
            return self._hydrate_messages(conn, rows)

    def search_messages(self, query: str, channel_id: str = "", limit: int = 50):
        q = query.strip()
        if not q:
            return []
        like = f"%{q}%"
        with self._lock, self._connect() as conn:
            sql = """
                SELECT DISTINCT m.* FROM messages m LEFT JOIN attachments a ON a.message_id = m.id
                WHERE m.deleted = 0 AND (m.content LIKE ? OR m.sender LIKE ? OR a.orig_name LIKE ?)
            """
            params = [like, like, like]
            if channel_id:
                sql += " AND m.channel_id = ?"
                params.append(channel_id)
            sql += " ORDER BY m.id DESC LIMIT ?"
            params.append(limit)
            return self._hydrate_messages(conn, conn.execute(sql, params).fetchall())

    def create_attachment(self, att_id, channel_id, uploader, orig_name, stored_name, mime_type, size_bytes, is_image):
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO attachments(id, message_id, channel_id, uploader, orig_name, stored_name, mime_type, size_bytes, is_image, created_at)
                VALUES (?, NULL, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (att_id, channel_id, uploader, orig_name, stored_name, mime_type, size_bytes, int(is_image), time.time()),
            )
            return {"id": att_id, "name": orig_name, "mime_type": mime_type, "size": size_bytes, "is_image": is_image, "url": f"/files/{att_id}"}

    def get_attachment(self, att_id: str):
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM attachments WHERE id = ?", (att_id,)).fetchone()
            return dict(row) if row else None

    def create_message(self, channel_id, sender, content, reply_to=None, attachment_ids=None, challenge_id=None, is_system=False):
        with self._lock, self._connect() as conn:
            if not conn.execute("SELECT 1 FROM channels WHERE id = ?", (channel_id,)).fetchone():
                return None
            cur = conn.execute(
                """
                INSERT INTO messages(channel_id, sender, content, reply_to, challenge_id, pinned, deleted, is_system, created_at)
                VALUES (?, ?, ?, ?, ?, 0, 0, ?, ?)
                """,
                (channel_id, sender, content, reply_to, challenge_id, int(is_system), time.time()),
            )
            msg_id = cur.lastrowid
            for aid in (attachment_ids or [])[:10]:
                conn.execute(
                    "UPDATE attachments SET message_id = ?, channel_id = ? WHERE id = ? AND message_id IS NULL AND uploader = ?",
                    (msg_id, channel_id, aid, sender),
                )
            row = conn.execute("SELECT * FROM messages WHERE id = ?", (msg_id,)).fetchone()
            return self._hydrate_messages(conn, [row])[0]

    def toggle_pin(self, msg_id: int, pinned: bool):
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT id FROM messages WHERE id = ? AND deleted = 0", (msg_id,)).fetchone()
            if not row:
                return None
            conn.execute("UPDATE messages SET pinned = ? WHERE id = ?", (int(pinned), msg_id))
            return self._hydrate_messages(conn, [conn.execute("SELECT * FROM messages WHERE id = ?", (msg_id,)).fetchone()])[0]

    def delete_message(self, msg_id: int, actor_alias: str, is_admin: bool):
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT id, channel_id, sender, challenge_id FROM messages WHERE id = ? AND deleted = 0", (msg_id,)).fetchone()
            if not row:
                return None, "not_found"
            if row["sender"] != actor_alias and not is_admin:
                return None, "forbidden"
            conn.execute("UPDATE messages SET deleted = 1, pinned = 0 WHERE id = ?", (msg_id,))
            return {"id": row["id"], "channel_id": row["channel_id"], "challenge_id": row["challenge_id"]}, "ok"


class EventBus:
    def __init__(self, max_history: int = 500):
        self._lock = threading.Lock()
        self._seq = 0
        self._history = []
        self._max_history = max_history
        self._clients = {}

    def subscribe(self, alias: str, last_event_id: int = 0):
        cid = uuid.uuid4().hex
        q = queue.Queue(maxsize=256)
        with self._lock:
            before = {c["alias"] for c in self._clients.values()}
            self._clients[cid] = {"alias": alias, "q": q}
            after = {c["alias"] for c in self._clients.values()}
            replay = [it for it in self._history if it[0] > last_event_id] if last_event_id > 0 else []
        if before != after:
            self.publish("presence", {"online": sorted(after)}, store=False)
        return cid, q, replay

    def unsubscribe(self, cid: str):
        with self._lock:
            before = {c["alias"] for c in self._clients.values()}
            self._clients.pop(cid, None)
            after = {c["alias"] for c in self._clients.values()}
        if before != after:
            self.publish("presence", {"online": sorted(after)}, store=False)

    def online_aliases(self):
        with self._lock:
            return sorted({c["alias"] for c in self._clients.values()})

    def publish(self, event_type: str, payload: dict, store: bool = True):
        pjson = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        with self._lock:
            self._seq += 1
            seq = self._seq
            if store:
                self._history.append((seq, event_type, pjson))
                del self._history[:-self._max_history]
            clients = list(self._clients.values())
        for c in clients:
            if not c["q"].full():
                c["q"].put_nowait((seq, event_type, pjson))


TZ_CST = timezone(timedelta(hours=8))


def fmt_ips(val) -> str:
    if isinstance(val, dict):
        val = val.get("ip", [])
    if isinstance(val, list):
        return ", ".join(str(x) for x in val if x)
    return str(val or "").strip()


def fmt_scene_address(addr: dict) -> str:
    ip = str(addr.get("access_ip") or "").strip()
    port = addr.get("access_port")
    proto = str(addr.get("protocol") or "").strip().lower()
    if not ip:
        return ""
    if proto in ("http", "https"):
        return f"{proto}://{ip}:{port}" if port else f"{proto}://{ip}"
    if proto == "nc":
        return f"nc {ip} {port}" if port else f"nc {ip}"
    if proto == "ssh":
        return f"ssh -p {port} {ip}" if port else f"ssh {ip}"
    if proto:
        return f"{proto}://{ip}:{port}" if port else f"{proto}://{ip}"
    return f"{ip}:{port}" if port else ip


def fmt_scene_addresses(addrs) -> str:
    if not isinstance(addrs, list):
        return ""
    return ", ".join(s for a in addrs if isinstance(a, dict) and (s := fmt_scene_address(a)))


def build_agent_challenge_item(q: dict) -> dict:
    qid = str(q["id"])
    total_flags = int(q.get("total_flag_num") or 1)
    solved_flags = int(q.get("current_user_solved") or 0)
    all_solved = int(q.get("all_user_solved") or 0)
    has_scene = bool(q.get("has_scene", True))
    scene_status = int(q.get("scene_status")) if q.get("scene_status") is not None else 3
    addrs = q.get("scene_addresses") if isinstance(q.get("scene_addresses"), list) else []
    is_solved = total_flags > 0 and solved_flags >= total_flags
    target_info = fmt_scene_addresses(addrs) if scene_status == 1 else ""
    scene_label = SCENE_STATUS_LABELS.get(scene_status, f"状态{scene_status}")
    if is_solved and scene_status == 1:
        pstatus = "已解·运行中"
    elif is_solved:
        pstatus = "已解出"
    else:
        pstatus = scene_label
    sub_parts = [f"全网 {all_solved} 解"]
    if total_flags > 1:
        sub_parts.append(f"Flag {solved_flags}/{total_flags}")
    meta = {
        **q,
        "agent_qid": qid,
        "has_scene": has_scene,
        "scene_status": scene_status,
        "scene_addresses": addrs if scene_status == 1 else [],
        "total_flag_num": total_flags,
        "current_user_solved": solved_flags,
        "all_user_solved": all_solved,
    }
    return {
        "external_id": f"wbc-agent:{qid}",
        "track": "wbc-agent",
        "category": "渗透测试动态靶场",
        "sub_type": "环境题",
        "name": str(q.get("name") or qid),
        "score": q.get("score"),
        "platform_solved": is_solved,
        "platform_status": pstatus,
        "can_view": True,
        "solved_count": all_solved,
        "target_info": target_info,
        "clear_target_when_empty": True,
        "description": "",
        "attachment_name": "",
        "download_path": "",
        "submit_info": " · ".join(sub_parts),
        "booking": None,
        "platform_meta": meta,
    }


class AgentAPIError(RuntimeError):
    def __init__(self, code: str, message: str = "", detail: str = ""):
        self.code = code
        self.message = message
        self.detail = detail
        msg = message or detail or code
        if code == "AD-162006":
            msg = f"场景并发已达上限（最多同时运行2个），请先停止其他运行中环境后再试（{msg}）"
        elif code == "AD-160019":
            msg = "Agent Token 无效或不属于当前比赛，请重新配置"
        super().__init__(msg)


class AgentRangeClosedError(AgentAPIError):
    def __init__(self):
        super().__init__("RANGE_CLOSED", "动态靶场已关闭（比赛已结束）")


class AgentRangeManager:
    def __init__(self, db: AppDB, bus: EventBus, get_sync_status):
        self.db = db
        self.bus = bus
        self._get_sync_status = get_sync_status
        self._lock = threading.Lock()
        self._api_lock = threading.Lock()
        self._sync_lock = threading.Lock()
        self._last_api_ts = 0.0
        self._polling_ids = set()
        self._connected = bool(self.get_token())
        self._closed = db.get_setting("agent_range_closed", "0") == "1"
        self._last_sync = float(db.get_setting("agent_range_last_sync", "0"))
        self._last_error = ""
        self._stats = json.loads(db.get_setting("agent_range_stats", "{}"))

    def get_token(self) -> str:
        tok = self.db.get_setting("agent_range_token").strip()
        if tok:
            return tok
        env_tok = os.environ.get("AGENT_RANGE_TOKEN", "").strip()
        if env_tok:
            return env_tok
        if os.path.isfile(AGENT_TOKEN_PATH):
            with open(AGENT_TOKEN_PATH, "r", encoding="utf-8") as f:
                return f.read().strip()
        return ""

    def has_token(self) -> bool:
        return bool(self.get_token())

    def masked_token(self) -> str:
        tok = self.get_token()
        if not tok:
            return ""
        if len(tok) <= 10:
            return tok[:2] + "..." + tok[-2:]
        return tok[:4] + "..." + tok[-4:]

    def status(self) -> dict:
        with self._lock:
            return {
                "connected": self._connected and self.has_token() and not self._closed,
                "closed": self._closed,
                "has_token": self.has_token(),
                "token_masked": self.masked_token(),
                "base_url": AGENT_RANGE_BASE,
                "last_sync": self._last_sync,
                "last_error": self._last_error,
                "stats": dict(self._stats),
            }

    def set_token_and_sync(self, token: str):
        tok = token.strip()
        if tok.lower().startswith("bearer "):
            tok = tok[7:].strip()
        if not tok:
            return False, "Agent Token 不能为空"
        prev = self.db.get_setting("agent_range_token")
        self.db.set_setting("agent_range_token", tok)
        ok, res = self.sync_now(trigger="token")
        if not ok:
            if prev:
                self.db.set_setting("agent_range_token", prev)
            else:
                self.db.set_setting("agent_range_token", "")
            return False, res
        return True, res

    def _request(self, method: str, path: str, params=None, body=None, timeout: int = 18, retries: int = 2):
        tok = self.get_token()
        if not tok:
            raise AgentAPIError("NO_TOKEN", "尚未配置动态靶场 Agent Token")
        url = f"{AGENT_RANGE_BASE}{path}"
        if params:
            url += "?" + urllib.parse.urlencode(params)
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {
            "Authorization": f"Bearer {tok}",
            "Accept": "application/json",
            "User-Agent": "Mozilla/5.0",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"

        last_err = None
        for attempt in range(retries + 1):
            with self._api_lock:
                gap = AGENT_MIN_GAP_SEC - (time.monotonic() - self._last_api_ts)
                if gap > 0:
                    time.sleep(gap)
                req = urllib.request.Request(url, data=data, method=method, headers=headers)
                try:
                    with urllib.request.urlopen(req, timeout=timeout) as resp:
                        raw = resp.read().decode("utf-8", errors="replace")
                except urllib.error.HTTPError as e:
                    self._last_api_ts = time.monotonic()
                    raw_err = e.read().decode("utf-8", errors="ignore")
                    if e.code == 403:
                        raise AgentRangeClosedError()
                    plain_err = re.sub(r"<[^>]+>", " ", raw_err)
                    plain_err = re.sub(r"\s+", " ", plain_err).strip()[:120]
                    last_err = RuntimeError(f"靶场网关返回 HTTP {e.code}" + (f": {plain_err}" if plain_err else ""))
                    if e.code >= 500 and attempt < retries:
                        time.sleep(2.0 * (attempt + 1))
                        continue
                    raise last_err
                except (urllib.error.URLError, TimeoutError, OSError) as e:
                    self._last_api_ts = time.monotonic()
                    last_err = RuntimeError(f"靶场请求失败: {e}")
                    if attempt < retries:
                        time.sleep(2.0 * (attempt + 1))
                        continue
                    raise last_err
                self._last_api_ts = time.monotonic()

            try:
                j = json.loads(raw)
            except Exception:
                raise RuntimeError(f"靶场返回非 JSON 响应: {raw[:160]}")

            code = str(j.get("code") or "")
            if code == "AD-000000":
                return j.get("data")
            detail = str(j.get("detail") or "")
            msg = str(j.get("message") or "")
            is_ratelimit = (code == "AD-002002" and not detail.lower().startswith("lack of"))
            if is_ratelimit and attempt < retries:
                time.sleep(2.0 * (attempt + 1))
                continue
            raise AgentAPIError(code, msg, detail)
        raise last_err or RuntimeError("靶场请求失败")

    def _compute_stats_from_list(self, items: list) -> dict:
        total = len(items)
        solved = sum(1 for it in items if it.get("platform_solved"))
        running = [it for it in items if (it.get("platform_meta") or {}).get("scene_status") == 1]
        score_sum = sum(float(it.get("score") or 0) for it in items if it.get("platform_solved"))
        return {
            "total": total,
            "solved": solved,
            "unsolved": total - solved,
            "running": len(running),
            "running_names": [it["name"] for it in running],
            "local_score": int(score_sum) if score_sum.is_integer() else round(score_sum, 1),
        }

    def _mark_closed(self):
        self.db.close_all_agent_scenes()
        self.db.set_setting("agent_range_closed", "1")
        with self._lock:
            self._closed = True
            self._last_error = ""
        self._refresh_local_stats_cache()
        self.bus.publish("challenges_synced", {"challenges": self.db.list_challenges(), "sync": self._get_sync_status()})

    def sync_now(self, trigger: str = "manual"):
        if not self.has_token():
            with self._lock:
                self._connected = False
            return False, "尚未配置动态靶场 Agent Token"
        if self._closed and trigger in ("timer", "login", "contest"):
            return True, {**self._stats, "closed": True}
        blocking = (trigger != "timer")
        if not self._sync_lock.acquire(blocking=blocking):
            return True, self._stats
        try:
            data = self._request("GET", "/checkpoints/robot/question_list")
            qlist = (data or {}).get("list") if isinstance(data, dict) else []
            items = [build_agent_challenge_item(q) for q in (qlist or []) if isinstance(q, dict) and q.get("id")]
            merge_res = self.db.upsert_synced_challenges(items)
            stats = self._compute_stats_from_list(items)
            now = time.time()
            with self._lock:
                self._connected = True
                self._closed = False
                self._last_sync = now
                self._last_error = ""
                self._stats = stats
            self.db.set_setting("agent_range_closed", "0")
            self.db.set_setting("agent_range_stats", json.dumps(stats, ensure_ascii=False))
            self.db.set_setting("agent_range_last_sync", str(now))
            for cname in merge_res.get("newly_solved", []):
                msg = self.db.create_message("general", "system", f"动态靶场同步检测到已解出：**{cname}**", is_system=True)
                if msg:
                    self.bus.publish("message", msg)
            self.bus.publish("challenges_synced", {"challenges": self.db.list_challenges(), "sync": self._get_sync_status()})
            return True, {"fetched": len(items), "added": merge_res["added"], "updated": merge_res["updated"], **stats}
        except AgentRangeClosedError as e:
            self._mark_closed()
            if trigger in ("timer", "login", "contest"):
                return True, {**self._stats, "closed": True}
            return False, str(e)
        except AgentAPIError as e:
            with self._lock:
                if e.code == "AD-160019":
                    self._connected = False
                self._last_error = str(e)
            self.bus.publish("sync_status", self._get_sync_status(), store=False)
            return False, str(e)
        except Exception as e:
            err = str(e)
            with self._lock:
                self._last_error = err
            self.bus.publish("sync_status", self._get_sync_status(), store=False)
            return False, err
        finally:
            self._sync_lock.release()

    def _get_agent_qid(self, ch_id: int):
        raw = self.db.get_challenge_raw(ch_id)
        if not raw:
            return None, None, None
        meta = json.loads(raw["platform_meta"] or "{}")
        qid = str(meta.get("agent_qid") or "").strip()
        return raw, meta, qid

    def refresh_challenge(self, ch_id: int, actor: str = ""):
        raw, meta, qid = self._get_agent_qid(ch_id)
        if not raw:
            return False, "题目不存在"
        if not qid:
            return False, "该题目不是动态靶场 API 题目"
        try:
            info = self._request("GET", "/checkpoints/robot/question_instance_info", params={"question_id": qid}) or {}
        except AgentRangeClosedError as e:
            self._mark_closed()
            return False, str(e)
        except Exception as e:
            return False, str(e)
        st = int(info.get("scene_status")) if info.get("scene_status") is not None else 3
        addrs = info.get("scene_addresses") if isinstance(info.get("scene_addresses"), list) else []
        _, after = self.db.update_agent_scene(ch_id, st, addrs, score=info.get("score"), actor=actor)
        self._refresh_local_stats_cache()
        if after:
            self.bus.publish("challenge_updated", after)
            self.bus.publish("sync_status", self._get_sync_status(), store=False)
        return True, after

    def _refresh_local_stats_cache(self):
        chs = [c for c in self.db.list_challenges() if c["track"] == "wbc-agent"]
        running = [c for c in chs if (c.get("scene") or {}).get("status") == 1]
        solved = [c for c in chs if c.get("platform_solved")]
        score_sum = sum(float(c.get("score") or 0) for c in solved)
        stats = {
            "total": len(chs),
            "solved": len(solved),
            "unsolved": len(chs) - len(solved),
            "running": len(running),
            "running_names": [c["name"] for c in running],
            "local_score": int(score_sum) if score_sum.is_integer() else round(score_sum, 1),
        }
        with self._lock:
            self._stats = stats
        self.db.set_setting("agent_range_stats", json.dumps(stats, ensure_ascii=False))

    def _spawn_scene_poller(self, ch_id: int, qid: str, ch_name: str, settle_states: tuple, max_polls: int, interval: float, announce_ready: bool):
        with self._lock:
            if ch_id in self._polling_ids:
                return
            self._polling_ids.add(ch_id)

        def _poll():
            try:
                for _ in range(max_polls):
                    time.sleep(interval)
                    try:
                        info = self._request("GET", "/checkpoints/robot/question_instance_info", params={"question_id": qid}) or {}
                    except Exception:
                        continue
                    st = int(info.get("scene_status")) if info.get("scene_status") is not None else 3
                    addrs = info.get("scene_addresses") if isinstance(info.get("scene_addresses"), list) else []
                    _, after = self.db.update_agent_scene(ch_id, st, addrs, score=info.get("score"))
                    self._refresh_local_stats_cache()
                    if after:
                        self.bus.publish("challenge_updated", after)
                        self.bus.publish("sync_status", self._get_sync_status(), store=False)
                    if st in settle_states:
                        if announce_ready and st == 1 and after and after.get("target_info"):
                            msg = self.db.create_message(
                                "ai-uav", "system",
                                f"动态靶场 **{ch_name}** 环境就绪：`{after['target_info']}`",
                                challenge_id=ch_id, is_system=True,
                            )
                            if msg:
                                self.bus.publish("message", msg)
                        break
            finally:
                with self._lock:
                    self._polling_ids.discard(ch_id)

        threading.Thread(target=_poll, daemon=True).start()

    def start_challenge(self, ch_id: int, actor: str):
        raw, meta, qid = self._get_agent_qid(ch_id)
        if not raw:
            return False, "题目不存在"
        if not qid:
            return False, "该题目不是动态靶场 API 题目"
        try:
            self._request("POST", "/checkpoints/robot/question_start", body={"question_id": qid})
        except AgentRangeClosedError as e:
            self._mark_closed()
            return False, str(e)
        except Exception as e:
            return False, str(e)
        _, after = self.db.update_agent_scene(ch_id, 0, [], actor=actor)
        self._refresh_local_stats_cache()
        if after:
            self.bus.publish("challenge_updated", after)
            self.bus.publish("sync_status", self._get_sync_status(), store=False)
        msg = self.db.create_message("ai-uav", "system", f"{actor} 正在启动动态靶场 **{raw['name']}** 环境", challenge_id=ch_id, is_system=True)
        if msg:
            self.bus.publish("message", msg)
        self._spawn_scene_poller(ch_id, qid, raw["name"], settle_states=(1, 3, 20), max_polls=12, interval=3.5, announce_ready=True)
        return True, after

    def stop_challenge(self, ch_id: int, actor: str):
        raw, meta, qid = self._get_agent_qid(ch_id)
        if not raw:
            return False, "题目不存在"
        if not qid:
            return False, "该题目不是动态靶场 API 题目"
        try:
            self._request("POST", "/checkpoints/robot/question_stop", body={"question_id": qid})
        except AgentRangeClosedError as e:
            self._mark_closed()
            return False, str(e)
        except Exception as e:
            return False, str(e)
        _, after = self.db.update_agent_scene(ch_id, 2, [], actor=actor)
        self._refresh_local_stats_cache()
        if after:
            self.bus.publish("challenge_updated", after)
            self.bus.publish("sync_status", self._get_sync_status(), store=False)
        msg = self.db.create_message("ai-uav", "system", f"{actor} 停止了动态靶场 **{raw['name']}** 环境", challenge_id=ch_id, is_system=True)
        if msg:
            self.bus.publish("message", msg)
        self._spawn_scene_poller(ch_id, qid, raw["name"], settle_states=(3, 1, 20), max_polls=8, interval=3.0, announce_ready=False)
        return True, after

    def submit_flag(self, ch_id: int, flag: str, actor: str):
        raw, meta, qid = self._get_agent_qid(ch_id)
        if not raw:
            return False, "题目不存在"
        if not qid:
            return False, "该题目不是动态靶场 API 题目"
        flag = (flag or "").strip()
        if not flag:
            return False, "Flag 不能为空"
        try:
            data = self._request("POST", "/checkpoints/robot/question/submit_flag", body={"question_id": qid, "flag": flag}) or {}
        except AgentRangeClosedError as e:
            self._mark_closed()
            return False, str(e)
        except Exception as e:
            return False, str(e)
        is_pass = bool(data.get("is_pass"))
        is_dup = bool(data.get("is_duplicate"))
        score = data.get("score") or 0
        ch = self.db.get_challenge(ch_id)
        if is_pass or is_dup:
            _, ch = self.db.mark_agent_flag_solved(ch_id, flag, score=score, actor=actor)
            self._refresh_local_stats_cache()
            if ch:
                self.bus.publish("challenge_updated", ch)
                self.bus.publish("sync_status", self._get_sync_status(), store=False)
            if is_pass and not is_dup:
                msg = self.db.create_message(
                    "general", "system",
                    f"{actor} 提交动态靶场 **{raw['name']}** Flag 通过（+{score}pt）",
                    challenge_id=ch_id, is_system=True,
                )
                if msg:
                    self.bus.publish("message", msg)
            threading.Thread(target=lambda: (time.sleep(2.5), self.sync_now(trigger="submit")), daemon=True).start()
        return True, {"is_pass": is_pass, "is_duplicate": is_dup, "score": score, "challenge": ch}


def parse_iso_ts(val):
    if not val:
        return None
    return datetime.fromisoformat(str(val).replace("Z", "+00:00")).timestamp()


def fmt_slot_cst(start_ts, end_ts=None) -> str:
    if not start_ts:
        return ""
    s = datetime.fromtimestamp(start_ts, TZ_CST).strftime("%m/%d %H:%M")
    if end_ts:
        s += "-" + datetime.fromtimestamp(end_ts, TZ_CST).strftime("%H:%M")
    return s


BOOKING_RANK = {"active": 0, "queued": 1, "resetting": 2, "can_apply": 3, "open": 4, "full": 5, "closed": 6}


def build_wf_booking(sessions: list, reason: str = "", can_apply=None, next_start=None, is_open: bool = True) -> dict:
    sessions = [s for s in (sessions or []) if isinstance(s, dict)]
    active = next((s for s in sessions if s.get("state") == "active"), None)
    queued = next((s for s in sessions if s.get("state") in ("queued", "approved")), None)
    resetting = next((s for s in sessions if s.get("state") in ("ended", "resetting")), None)
    finished = [s for s in sessions if s.get("state") in ("finished", "ended")]

    reason = (reason or "").strip()
    b = {}
    if active:
        b = {
            "state": "active", "label": "挑战中",
            "scheduled_start": parse_iso_ts(active.get("scheduled_start") or active.get("start_time")),
            "challenge_end": parse_iso_ts(active.get("challenge_end") or active.get("expires_at") or active.get("slot_end")),
        }
    elif queued:
        b = {
            "state": "queued", "label": "已预约",
            "scheduled_start": parse_iso_ts(queued.get("scheduled_start") or queued.get("start_time")),
            "challenge_end": parse_iso_ts(queued.get("challenge_end") or queued.get("slot_end")),
            "queue_position": queued.get("queue_position"),
        }
    elif resetting:
        b = {
            "state": "resetting", "label": "重置中",
            "scheduled_start": parse_iso_ts(resetting.get("scheduled_start") or resetting.get("start_time")),
            "challenge_end": parse_iso_ts(resetting.get("slot_end") or resetting.get("challenge_end")),
        }
    elif can_apply:
        b = {"state": "can_apply", "label": "可申请", "next_start": parse_iso_ts(next_start)}
    elif "满" in reason:
        b = {"state": "full", "label": "今日已满", "reason": reason}
    elif not is_open or "时段" in reason or "未开放" in reason:
        b = {"state": "closed", "label": "非申请时段", "reason": reason}
    elif reason:
        b = {"state": "closed", "label": reason[:14], "reason": reason}
    else:
        b = {"state": "open", "label": "开放中", "next_start": parse_iso_ts(next_start)}

    if finished:
        latest = max(finished, key=lambda s: parse_iso_ts(s.get("scheduled_start") or s.get("start_time")) or 0)
        b["history_count"] = len(finished)
        b["last_start"] = parse_iso_ts(latest.get("scheduled_start") or latest.get("start_time"))
        b["last_end"] = parse_iso_ts(latest.get("challenge_end") or latest.get("end_time"))
        if "is_report" in latest:
            b["last_reported"] = bool(latest["is_report"])
    return {k: v for k, v in b.items() if v is not None and v != ""}


def merge_bookings(b1: dict, b2: dict) -> dict:
    if not b1:
        return dict(b2 or {})
    if not b2:
        return dict(b1)
    r1 = BOOKING_RANK.get(b1.get("state"), 9)
    r2 = BOOKING_RANK.get(b2.get("state"), 9)
    win, lose = (dict(b1), b2) if r1 <= r2 else (dict(b2), b1)
    ns = [x for x in (b1.get("next_start"), b2.get("next_start")) if x]
    if ns:
        win["next_start"] = min(ns)
    hc = (b1.get("history_count") or 0) + (b2.get("history_count") or 0)
    if hc:
        win["history_count"] = hc
        if (lose.get("last_start") or 0) > (win.get("last_start") or 0):
            win["last_start"] = lose.get("last_start")
            win["last_end"] = lose.get("last_end")
            if "last_reported" in lose:
                win["last_reported"] = lose["last_reported"]
    return win


class ContestSyncer:
    SLOT_RULES = [
        (r"^核心网UDM-\d+$",            "wb:udm:merged",    "核心网UDM",           "拟态UDM"),
        (r"^核心网UPF-\d+$",            "wb:upf:merged",    "核心网UPF",           "拟态UPF"),
        (r"^共模Web-L2-\d+$",           "bb-net:bb:web-l2", "共模Web-L2",          "共模Web"),
        (r"^共模Web-L3-\d+$",           "bb-net:bb:web-l3", "共模Web-L3",          "共模Web"),
        (r"^共模云服务-\d+$",           "bb-net:bb:cloud",  "共模云服务",          "共模云服务"),
        (r"^安全加固车载网联设备-\d+$", "bb-iov:bb:iov",    "安全加固车载网联设备", "车载网联"),
        (r"^拟态MCU无人机-\d+$",        "bb-uav:bb:mcu",    "拟态MCU无人机",       "拟态MCU"),
    ]

    def __init__(self, db: AppDB, bus: EventBus):
        self.db = db
        self.bus = bus
        self._lock = threading.Lock()
        self._sync_lock = threading.Lock()
        self._wf_lock = threading.Lock()
        self._kaptcha_sessions = {}
        self._connected = bool(db.get_setting("contest_jwt"))
        self._scores = json.loads(db.get_setting("contest_scores", "{}"))
        self._team_info = json.loads(db.get_setting("contest_team_info", "{}"))
        self._bs_booking = json.loads(db.get_setting("contest_bs_booking", "{}"))
        self._last_sync = float(db.get_setting("contest_last_sync", "0"))
        self._last_error = ""
        self._last_summary = {}
        self.agent_range = AgentRangeManager(db, bus, self.status)

    def status(self):
        creds = load_default_creds()
        with self._lock:
            base = {
                "connected": self._connected,
                "contest_url": f"{CONTEST_BASE}/page/ct/contest/mimic/ContestPage?current=wb",
                "default_username": creds["username"],
                "has_default_password": bool(creds["password"]),
                "last_sync": self._last_sync,
                "last_error": self._last_error,
                "scores": dict(self._scores),
                "team_info": self._team_info,
                "base_station_booking": self._bs_booking,
                "last_summary": self._last_summary,
            }
        base["agent_range"] = self.agent_range.status()
        return base

    def fetch_kaptcha(self):
        jar = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
        req = urllib.request.Request(f"{CONTEST_BASE}/api/mp/unauth/kaptcha?t={int(time.time()*1000)}", headers={"User-Agent": "Mozilla/5.0"})
        with opener.open(req, timeout=12) as resp:
            img_bytes = resp.read()
            ctype = resp.headers.get("Content-Type", "image/jpeg")
        kid = uuid.uuid4().hex
        now = time.time()
        with self._lock:
            self._kaptcha_sessions = {k: v for k, v in self._kaptcha_sessions.items() if now - v["ts"] < 300}
            self._kaptcha_sessions[kid] = {"jar": jar, "ts": now}
        return kid, img_bytes, ctype

    def login_with_kaptcha(self, kaptcha_id: str, username: str, password: str, verify_code: str):
        creds = load_default_creds()
        username = (username or creds["username"]).strip()
        password = password or creds["password"]
        verify_code = verify_code.strip()
        if not username or not password or not verify_code:
            return False, "请填写账号、密码与验证码"
        with self._lock:
            sess = self._kaptcha_sessions.pop(kaptcha_id, None)
        if not sess:
            return False, "验证码已过期，请点击图片刷新"

        payload = json.dumps({"username": username, "password": des_ecb_encrypt_hex(password), "verify_code": verify_code}).encode()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(sess["jar"]))
        req = urllib.request.Request(
            f"{CONTEST_BASE}/api/mp/auth/login", data=payload, method="POST",
            headers={"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "Mozilla/5.0"},
        )
        try:
            with opener.open(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", errors="ignore")
            return False, json.loads(raw).get("message", f"HTTP {e.code}") if raw.startswith("{") else f"HTTP {e.code}"

        token = (data.get("data") or {}).get("token") or data.get("token") or ""
        if not token:
            return False, data.get("message") or data.get("detail") or "登录失败"
        save_default_creds(username, password)
        return self.set_token_and_sync(token)

    def set_token_and_sync(self, token: str):
        token = token.strip()
        if token.lower().startswith("jwt "):
            token = token[4:].strip()
        if not token:
            return False, "Token 不能为空"
        self.db.set_setting("contest_jwt", token)
        with self._lock:
            self._connected = True
            self._last_error = ""
        return self.sync_now(trigger="login")

    def _api_get(self, path: str, params=None, token: str = "", timeout: int = 15):
        url = f"{CONTEST_BASE}{path}" + ("?" + urllib.parse.urlencode(params) if params else "")
        req = urllib.request.Request(
            url, headers={"Authorization": f"JWT {token}", "Cookie": f"cr_jwttoken={token}", "Accept": "application/json", "User-Agent": "Mozilla/5.0"},
        )
        for attempt in range(2):
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    j = json.loads(resp.read().decode("utf-8"))
                break
            except urllib.error.HTTPError as e:
                if e.code == 429 and attempt == 0:
                    time.sleep(2.5)
                    continue
                raise
        if j.get("code") == "AD-002005":
            raise PermissionError(j.get("message") or "登录态已过期，请重新登录")
        return j

    def open_attachment_stream(self, download_path: str):
        token = self.db.get_setting("contest_jwt")
        if not token:
            raise PermissionError("尚未连接赛场平台")
        req = urllib.request.Request(
            f"{CONTEST_BASE}{download_path}",
            headers={"Authorization": f"JWT {token}", "Cookie": f"cr_jwttoken={token}", "User-Agent": "Mozilla/5.0"},
        )
        return urllib.request.urlopen(req, timeout=60)

    def sync_now(self, trigger: str = "manual"):
        if not self._sync_lock.acquire(blocking=False):
            return True, self._last_summary
        try:
            return self._do_sync(trigger)
        finally:
            self._sync_lock.release()

    def _do_sync(self, trigger: str):
        token = self.db.get_setting("contest_jwt")
        if not token:
            with self._lock:
                self._connected = False
            return False, "尚未连接赛场平台"

        existing = self.db.get_existing_descriptions()
        force_detail = trigger != "timer"

        try:
            items, scores, team_info = self._fetch_fast_tracks(token, existing, force_detail)
        except PermissionError as e:
            with self._lock:
                self._connected = False
                self._last_error = str(e)
            self.bus.publish("sync_status", self.status(), store=False)
            return False, str(e)
        except (urllib.error.URLError, TimeoutError) as e:
            err = f"平台请求失败: {e}"
            with self._lock:
                self._last_error = err
            self.bus.publish("sync_status", self.status(), store=False)
            return False, err

        items = self._merge_device_slots(items)
        merge_res = self.db.upsert_synced_challenges(items)
        now = time.time()
        with self._lock:
            for k in ("agent_dynamic", "agent_dynamic_rank", "agent_dynamic_solved", "agent_dynamic_teams"):
                if k in self._scores and k not in scores:
                    scores[k] = self._scores[k]
            self._connected = True
            self._last_sync = now
            self._scores = scores
            self._team_info = team_info
            self._last_error = ""
            self._last_summary = {"fetched": len(items), "added": merge_res["added"], "updated": merge_res["updated"]}
        self.db.set_setting("contest_scores", json.dumps(scores, ensure_ascii=False))
        self.db.set_setting("contest_team_info", json.dumps(team_info, ensure_ascii=False))
        self.db.set_setting("contest_last_sync", str(now))

        self._announce_events(merge_res)
        self.bus.publish("challenges_synced", {"challenges": self.db.list_challenges(), "sync": self.status()})
        threading.Thread(target=self._sync_workflow_bg, args=(token,), daemon=True).start()
        if self.agent_range.has_token() and not self.agent_range._closed:
            threading.Thread(target=self.agent_range.sync_now, args=("contest" if trigger != "timer" else "timer",), daemon=True).start()
        return True, self._last_summary

    def _announce_events(self, merge_res: dict):
        for cname in merge_res.get("newly_solved", []):
            msg = self.db.create_message("general", "system", f"平台同步检测到已解出：**{cname}**", is_system=True)
            if msg:
                self.bus.publish("message", msg)
        for cname, b in merge_res.get("newly_booked", []):
            slot = fmt_slot_cst(b.get("scheduled_start"), b.get("challenge_end"))
            msg = self.db.create_message("general", "system", f"设备预约：**{cname}** · {b.get('label', '')} {slot}".strip(), is_system=True)
            if msg:
                self.bus.publish("message", msg)

    def _sync_workflow_bg(self, token: str):
        if not self._wf_lock.acquire(blocking=False):
            return
        try:
            items, seen, newly_booked = [], set(), []

            def add(it):
                if it["external_id"] not in seen:
                    seen.add(it["external_id"])
                    items.append(it)

            def wf_get(section: str, view: str = "challenges"):
                t0 = time.time()
                try:
                    return self._api_get("/api/ct/web/bwm_race/black/workflow2026/", {"section": section, "view": view}, token, timeout=15).get("data") or {}
                except (urllib.error.URLError, TimeoutError):
                    return None
                finally:
                    if (gap := 1.2 - (time.time() - t0)) > 0:
                        time.sleep(gap)

            # 1. Pre6G Base Station booking status (shared by all 6G-基站 challenges)
            if res_d := wf_get("resources", "challenges"):
                bs_sessions = list(res_d.get("sessions") or [])
                if app := res_d.get("base_station_application"):
                    bs_sessions.append(app)
                bs_b = build_wf_booking(
                    bs_sessions,
                    reason=res_d.get("base_station_booking_reason") or "",
                    can_apply=bool(res_d.get("base_station_open") and not res_d.get("base_station_booking_reason")),
                    is_open=bool(res_d.get("base_station_open", True)),
                )
                old_bs = self._bs_booking
                with self._lock:
                    self._bs_booking = bs_b
                self.db.set_setting("contest_bs_booking", json.dumps(bs_b, ensure_ascii=False))
                if bs_b.get("state") in ("queued", "active") and (
                    old_bs.get("state") != bs_b.get("state") or old_bs.get("scheduled_start") != bs_b.get("scheduled_start")
                ):
                    newly_booked.append(("6G-基站", bs_b))

            # 2. UDM / UPF / Router / Switch / Commercial UAV (view=reports includes questions, bookings AND reports!)
            reports_by_eid = {}

            def map_eid_for_name(raw_name: str, fallback_eid: str) -> str:
                for pat, merged_eid, _, _ in self.SLOT_RULES:
                    if re.fullmatch(pat, raw_name or ""):
                        return merged_eid
                return fallback_eid

            for kind, track_id, cat_name, sub_label in (
                ("udm", "wb", "6G-核心网UDM", "拟态UDM"),
                ("upf", "wb", "6G-核心网UPF", "拟态UPF"),
                ("router", "bb-net", "内生安全星网路由器", "星网路由器"),
                ("switch", "bb-net", "拟态交换机", "共享黑盒"),
                ("uav_real", "bb-uav", "商用实体无人机", "商用无人机"),
            ):
                d = wf_get(f"workflow:{kind}", "reports")
                if not d:
                    continue
                blk = d.get(kind) or {}
                rep_lim = blk.get("report_limit")
                all_sessions = blk.get("sessions") or []
                blk_booking = blk.get("booking") or {}
                qid_to_eid = {}
                for q in blk.get("questions") or []:
                    rid = q["resource_id"]
                    raw_eid = f"{track_id}:{kind}:{rid}"
                    qid_to_eid[rid] = map_eid_for_name(q["name"], raw_eid)
                    q_sessions = [s for s in all_sessions if s.get("question_id") == rid]
                    if q.get("session") and not any(s.get("resource_id") == q["session"].get("resource_id") for s in q_sessions):
                        q_sessions.append(q["session"])
                    is_shared = (kind == "switch")
                    b_info = {} if is_shared else build_wf_booking(
                        q_sessions,
                        reason=q.get("booking_reason") or blk_booking.get("booking_reason") or "",
                        can_apply=q.get("can_apply"),
                        next_start=q.get("next_start") or blk_booking.get("next_start"),
                        is_open=bool(d.get(f"{kind}_open", True)),
                    )
                    solved = bool(q.get("is_solved") or q.get("scored"))
                    pstatus = "已得分" if solved else (b_info.get("label") or ("共享开放" if is_shared else "开放中"))
                    att_name = (q.get("attachment") or {}).get("name") or ""
                    add({
                        "external_id": raw_eid, "track": track_id, "category": cat_name,
                        "sub_type": sub_label, "name": q["name"], "score": q.get("score"),
                        "platform_solved": solved, "platform_status": pstatus[:36],
                        "can_view": q.get("can_view_question", True), "solved_count": None,
                        "target_info": fmt_ips(q.get("ip") or q.get("access_info")),
                        "description": (q.get("description") or "").strip(),
                        "attachment_name": att_name,
                        "download_path": f"/api/ct/web/bwm_race/black/{rid}/download/" if att_name else "",
                        "submit_info": f"报告上限 {rep_lim}" if rep_lim else "",
                        "booking": b_info, "platform_meta": q,
                    })
                for rep in blk.get("reports") or []:
                    rqid = rep.get("question_id") or ""
                    target_eid = qid_to_eid.get(rqid) or map_eid_for_name(rep.get("question_name") or "", f"{track_id}:{kind}:{rqid}")
                    reports_by_eid.setdefault(target_eid, []).append(normalize_platform_report(rep, kind))

            # 3. Behavior Cloud (共模云服务) booking status + reports
            if beh_d := wf_get("behavior", "reports"):
                beh = beh_d.get("behavior") or {}
                beh_b = build_wf_booking(
                    beh.get("sessions") or [],
                    reason=beh.get("booking_reason") or "",
                    can_apply=bool((beh.get("remaining_count") or 0) > 0 and not beh.get("booking_reason")),
                    next_start=beh.get("next_start"),
                    is_open=bool(beh_d.get("behavior_open", True)),
                )
                if nb := self.db.update_booking_by_eid("bb-net:bb:cloud", beh_b, beh_b.get("label", "")):
                    newly_booked.append(nb)
                reports_by_eid["bb-net:bb:cloud"] = [normalize_platform_report(r, "behavior") for r in (beh.get("reports") or [])]

            # 4. Generative Portal (shared) + reports
            if pd := wf_get("portal", "reports"):
                plim = pd.get("portal_report_limit", 20)
                portal_eids = []
                for q in pd.get("portal_cards") or []:
                    rid = q["resource_id"]
                    peid = f"bb-gen:portal:{rid}"
                    portal_eids.append(peid)
                    att_name = (q.get("attachment") or {}).get("name") or ""
                    add({
                        "external_id": peid, "track": "bb-gen", "category": "生成式门户",
                        "sub_type": "共享靶标", "name": q["name"], "score": None, "platform_solved": False,
                        "platform_status": "共享开放" if q.get("available") else "未开放", "can_view": True,
                        "solved_count": None, "target_info": fmt_ips(q.get("ip")),
                        "description": (q.get("description") or "").strip(),
                        "attachment_name": att_name,
                        "download_path": f"/api/ct/web/bwm_race/black/{rid}/download/" if att_name else "",
                        "submit_info": f"已提交 {q.get('submitted_count', 0)}/{plim}",
                        "booking": {}, "platform_meta": q,
                    })
                if portal_eids:
                    reports_by_eid[portal_eids[0]] = [normalize_platform_report(r, "portal") for r in (pd.get("portal_reports") or [])]

            # 4b. UAV Simulation (拟态MCU无人机) reports
            if sim_d := wf_get("workflow:uav_simulation", "reports"):
                sim_blk = sim_d.get("uav_simulation") or {}
                reports_by_eid["bb-uav:bb:mcu"] = [normalize_platform_report(r, "uav_simulation") for r in (sim_blk.get("reports") or [])]

            # 4c. Common Web, IoV & AI Multimodal reports
            try:
                web_recs = (self._api_get("/api/ct/web/bwm_race/black/records/", {"race_track": 10, "device_code": 1}, token, timeout=15).get("data") or {}).get("list") or []
                l1_ch = next((c for c in self.db.list_challenges() if c["category"] == "共模Web" and "L1" in c["name"]), None)
                l1_eid = l1_ch["external_id"] if l1_ch else ""
                for r in web_recs:
                    obj = str(r.get("report_object") or "")
                    if "L1" in obj and l1_eid:
                        reports_by_eid.setdefault(l1_eid, []).append(normalize_platform_report(r, "web"))
                    elif "L2" in obj:
                        reports_by_eid.setdefault("bb-net:bb:web-l2", []).append(normalize_platform_report(r, "web"))
                    elif "L3" in obj:
                        reports_by_eid.setdefault("bb-net:bb:web-l3", []).append(normalize_platform_report(r, "web"))
            except (urllib.error.URLError, TimeoutError, ValueError):
                pass
            try:
                iov_recs = (self._api_get("/api/ct/web/bwm_race/black/records/", {"race_track": 1, "device_code": 5}, token, timeout=15).get("data") or {}).get("list") or []
                reports_by_eid["bb-iov:bb:iov"] = [normalize_platform_report(r, "iov") for r in iov_recs]
            except (urllib.error.URLError, TimeoutError, ValueError):
                pass
            try:
                wh_list = (self._api_get("/api/ct/web/bwm_race/white/history/", {"page": 1, "per_page": 30}, token, timeout=15).get("data") or {}).get("list") or []
                for r in wh_list:
                    qid = str(r.get("question") or "")
                    if qid:
                        reports_by_eid.setdefault(f"wbc:ai:{qid}", []).append(normalize_platform_report(r, "white_ai"))
            except (urllib.error.URLError, TimeoutError, ValueError):
                pass

            # 5. Dynamic Range Scoreboard (uses web JWT, separate from agent token rate limit)
            try:
                ad = self._api_get("/api/ct/web/bwm_race/master/rank/agent_dynamic/", {"per_page": 100, "page": 1}, token, timeout=20).get("data") or {}
                my_name = self._team_info.get("team_name", "")
                if my_name and isinstance(ad.get("rank_detail"), list):
                    me_row = next((r for r in ad["rank_detail"] if r.get("name") == my_name), None)
                    if me_row:
                        with self._lock:
                            self._scores["agent_dynamic"] = me_row.get("score", 0)
                            self._scores["agent_dynamic_rank"] = me_row.get("rank")
                            self._scores["agent_dynamic_solved"] = me_row.get("solved", 0)
                            self._scores["agent_dynamic_teams"] = ad.get("total")
                            scores_copy = dict(self._scores)
                        self.db.set_setting("contest_scores", json.dumps(scores_copy, ensure_ascii=False))
            except (urllib.error.URLError, TimeoutError, ValueError):
                pass

            merge_res = self.db.upsert_synced_challenges(self._merge_device_slots(items)) if items else {"newly_solved": [], "newly_booked": []}
            merge_res["newly_booked"] = merge_res.get("newly_booked", []) + newly_booked
            self._announce_events(merge_res)
            if reports_by_eid:
                rep_events = self.db.update_reports_by_eid(reports_by_eid)
                for ch_id, cname, rep in rep_events:
                    if rep["status"] == "passed":
                        lv_s = f" · {rep['level']}" if rep.get("level") else ""
                        txt = f"报告评审通过：**{cname}**{lv_s}（+{rep['score']}pt）"
                    else:
                        c_s = f"：{rep['comment'][:80]}" if rep.get("comment") else ""
                        txt = f"报告评审未得分：**{cname}** · {rep['status_label']}{c_s}"
                    msg = self.db.create_message("general", "system", txt, challenge_id=ch_id, is_system=True)
                    if msg:
                        self.bus.publish("message", msg)
            self.bus.publish("challenges_synced", {"challenges": self.db.list_challenges(), "sync": self.status()})
        except PermissionError as e:
            with self._lock:
                self._connected = False
                self._last_error = str(e)
            self.bus.publish("sync_status", self.status(), store=False)
        finally:
            self._wf_lock.release()

    def _fetch_fast_tracks(self, token: str, existing: dict, force_detail: bool):
        items, seen, scores = [], set(), {}

        def add(it):
            if it["external_id"] not in seen:
                seen.add(it["external_id"])
                items.append(it)

        ti = self._api_get("/api/ct/web/bwm_race/race/team_info/", token=token).get("data") or {}
        team_info = {k: ti[k] for k in ("team_name", "team_id") if k in ti}

        ts = self._api_get("/api/ct/web/bwm_race/jeopardy/team_score/", {"race_track": 12}, token).get("data") or {}
        sc = ts.get("scores") or {}
        scores.update({"base_station": sc.get("base_station", 0), "udm": sc.get("udm", 0), "upf": sc.get("upf", 0)})

        bs = self._api_get("/api/ct/web/bwm_race/black/track_device_score/", {"race_track": 10}, token).get("data") or {}
        rm = bs.get("race_track_score_map") or {}
        scores.update({"bb_net": rm.get("10", 0), "bb_iov": rm.get("1", 0), "bb_uav": rm.get("7", 0), "bb_gen": rm.get("9", 0)})

        # 1. Pre6G Base Station (device_code=60)
        bs_list = (self._api_get("/api/ct/web/bwm_race/jeopardy/", {"direction": "", "race_track": 12, "device_code": 60}, token).get("data") or {}).get("list") or []
        bs_sub = {"equipment": "商用基站", "mimic": "攻防演示", "attachment": "离线附件"}
        for q in bs_list:
            rid = q["resource_id"]
            eid = f"wb:bs:{rid}"
            can_view = q.get("can_view_question", True) and q.get("is_visible", True)
            desc, att_name, dl_path = "", "", ""
            if can_view and (force_detail or not existing.get(eid, {}).get("description")):
                dd = self._api_get(f"/api/ct/web/bwm_race/jeopardy/{rid}/question/", token=token).get("data") or {}
                desc = (dd.get("desc") or "").strip()
                att_name = (dd.get("attachment") or {}).get("name") or ""
                dl_path = f"/api/ct/web/bwm_race/jeopardy/{rid}/download/" if att_name else ""
            solved = bool(q.get("is_solved"))
            add({
                "external_id": eid, "track": "wb", "category": "6G-基站",
                "sub_type": bs_sub.get(q.get("base_station_type", ""), ""), "name": q["name"],
                "score": q.get("score"), "platform_solved": solved,
                "platform_status": "已解出" if solved else ("可查看" if can_view else "待排队解锁"),
                "can_view": can_view, "solved_count": q.get("solved"),
                "target_info": "", "description": desc, "attachment_name": att_name,
                "download_path": dl_path, "submit_info": f"已解队伍 {q.get('solved', 0)}", "platform_meta": q,
            })

        # 2. Black-box list + IoV / Component / Drone live booking queues
        iov_q = self._api_get("/api/ct/web/bwm_race/black/iov/", token=token).get("data") or {}
        comp_q = self._api_get("/api/ct/web/bwm_race/black/component/", token=token).get("data") or {}
        drone_q = self._api_get("/api/ct/web/bwm_race/black/drone/", token=token).get("data") or {}
        my_team = team_info.get("team_name", "")
        now_ts = time.time()
        iov_slots = iov_q.get("_queue_slots") or []

        def parse_queue_entries(entries, total_slots=0):
            mine = [x for x in (entries or []) if x.get("is_highlight") or (my_team and x.get("team_name") == my_team)]
            sessions = []
            for x in mine:
                st = x.get("challenge_status")
                ss = parse_iso_ts(x.get("scheduled_start"))
                ce = parse_iso_ts(x.get("challenge_end"))
                if st == 2 or (st == 1 and ss and ce and ss <= now_ts < ce):
                    state = "active"
                elif st == 1:
                    state = "queued"
                elif st == 3:
                    state = "resetting"
                elif st == 4:
                    state = "finished"
                else:
                    continue
                sessions.append({"state": state, "scheduled_start": x.get("scheduled_start"), "challenge_end": x.get("challenge_end"), "slot_end": x.get("slot_end")})
            used_slots = {x.get("scheduled_start") for x in (entries or []) if x.get("scheduled_start")}
            free_future = [s for s in iov_slots if s.get("scheduled_start") not in used_slots and (parse_iso_ts(s.get("scheduled_start")) or 0) > now_ts] if total_slots else []
            can_apply = bool(free_future) if total_slots else None
            reason = "今日排队时段已满" if (total_slots and not free_future) else ""
            next_start = free_future[0].get("scheduled_start") if free_future else None
            return build_wf_booking(sessions, reason=reason, can_apply=can_apply, next_start=next_start)

        for rt, track_id, dc_map in (
            (10, "bb-net", {1: "共模Web", 2: "共模云服务"}),
            (1,  "bb-iov", {5: "安全加固车载网联设备"}),
            (7,  "bb-uav", {30: "拟态MCU无人机"}),
        ):
            for q in self._api_get("/api/ct/web/bwm_race/black/", {"race_track": rt}, token).get("data") or []:
                dc = q.get("device_code")
                if dc not in dc_map:
                    continue
                rid = q["resource_id"]
                eid = f"{track_id}:bb:{rid}"
                desc, ip_str, att_name, dl_path = "", "", "", ""
                if (dc == 30 or (dc == 1 and "L1" in q["name"])) and (force_detail or not existing.get(eid, {}).get("description")):
                    dd = self._api_get(f"/api/ct/web/bwm_race/black/{rid}/", token=token).get("data") or {}
                    desc = (dd.get("device_info") or dd.get("desc") or "").strip()
                    ip_str = fmt_ips(dd.get("ip") or dd.get("access_info"))
                    att_name = (dd.get("attachment") or {}).get("name") or ""
                    dl_path = f"/api/ct/web/bwm_race/black/{rid}/download/" if att_name else ""

                b_info = None
                if dc == 5:
                    b_info = parse_queue_entries(iov_q.get(rid), total_slots=len(iov_slots))
                elif dc == 30:
                    q_entries = comp_q.get(rid) or drone_q.get(rid) or []
                    if q_entries:
                        b_info = parse_queue_entries(q_entries)
                    elif q.get("challenge_status") in (1, 2, 3):
                        st_map = {1: ("queued", "已预约"), 2: ("active", "挑战中"), 3: ("resetting", "重置中")}
                        st_k, st_l = st_map[q["challenge_status"]]
                        b_info = {"state": st_k, "label": st_l}
                        if q.get("remain_time"):
                            b_info["challenge_end"] = now_ts + int(q["remain_time"])
                    else:
                        b_info = {"state": "can_apply", "label": "可申请"}
                elif dc == 1 and "L1" not in q["name"]:
                    wq = q.get("web_queue") or {}
                    if wq.get("state") in ("queued", "active"):
                        b_info = {
                            "state": wq["state"],
                            "label": "挑战中" if wq["state"] == "active" else "已预约",
                            "scheduled_start": parse_iso_ts(wq.get("scheduled_start")),
                            "challenge_end": parse_iso_ts(wq.get("challenge_end") or wq.get("expires_at")),
                            "queue_position": wq.get("queue_position"),
                        }
                        b_info = {k: v for k, v in b_info.items() if v is not None}
                    elif q.get("challenge_status") in (1, 2, 3):
                        st_map = {1: ("queued", "已预约"), 2: ("active", "挑战中"), 3: ("resetting", "重置中")}
                        st_k, st_l = st_map[q["challenge_status"]]
                        b_info = {"state": st_k, "label": st_l}

                sub_parts = []
                if q.get("submit_limit"):
                    sub_parts.append(f"提交 {q.get('submit_count', 0)}/{q['submit_limit']}")
                if q.get("queue_start"):
                    sub_parts.append(f"排队 {q['queue_start']} ({q.get('queue_count', 0)}队)")
                pstatus = "独立环境" if (dc == 1 and "L1" in q["name"]) else (b_info.get("label") if b_info else ("排队制" if q.get("queue_start") else "开放中"))
                add({
                    "external_id": eid, "track": track_id, "category": dc_map[dc],
                    "sub_type": q.get("device_type_name") or "", "name": q["name"],
                    "score": q.get("type_score") or None, "platform_solved": False,
                    "platform_status": pstatus,
                    "can_view": bool(q.get("show_info", True)), "solved_count": None,
                    "target_info": ip_str, "description": desc, "attachment_name": att_name,
                    "download_path": dl_path, "submit_info": " · ".join(sub_parts),
                    "booking": b_info, "platform_meta": q,
                })

        # 5. AI Multimodal White-box / Black-box
        wd = self._api_get("/api/ct/web/bwm_race/white/all_devices/", token=token).get("data") or {}
        for lst in wd.values():
            for q in lst or []:
                rid = q["resource_id"]
                att_name = (q.get("attachment") or {}).get("name") or ""
                sc, sl = q.get("submit_count", 0), q.get("submit_limit", 3)
                add({
                    "external_id": f"wbc:ai:{rid}", "track": "wbc", "category": "多模态图像对抗",
                    "sub_type": q.get("device_type") or "AI越狱", "name": q.get("cn_name") or q["name"],
                    "score": None, "platform_solved": sc > 0, "platform_status": f"已提交 {sc}/{sl}" if sc else f"可提交 ({sc}/{sl})",
                    "can_view": bool(q.get("is_visible", True)), "solved_count": None,
                    "target_info": "白盒截止 12/04 18:00",
                    "description": (q.get("cn_device_info") or q.get("device_info") or "").strip(),
                    "attachment_name": att_name,
                    "download_path": f"/api/ct/web/bwm_race/white/{rid}/download/" if att_name else "",
                    "submit_info": f"提交 {sc}/{sl}", "platform_meta": q,
                })

        return items, scores, team_info

    def _merge_device_slots(self, items: list) -> list:
        grouped, order = {}, []
        for it in items:
            if it["category"] == "商用实体无人机" and it["description"]:
                model = it["description"].splitlines()[0].strip()
                if model and model not in it["name"]:
                    it["name"] = f"{it['name']} · {model}"
            rule = next((r for r in self.SLOT_RULES if re.fullmatch(r[0], it["name"])), None)
            if not rule:
                order.append(("single", it))
                continue
            _, new_eid, new_name, base_sub = rule
            if new_eid not in grouped:
                g = {**it, "external_id": new_eid, "name": new_name, "_cnt": 1, "_sub": base_sub,
                     "_ips": [it["target_info"]] if it["target_info"] else [], "_old": [it["external_id"]]}
                grouped[new_eid] = g
                order.append(("group", new_eid))
            else:
                g = grouped[new_eid]
                g["_cnt"] += 1
                g["_old"].append(it["external_id"])
                if it["target_info"] and it["target_info"] not in g["_ips"]:
                    g["_ips"].append(it["target_info"])
                if len(it["description"]) > len(g["description"]):
                    g["description"] = it["description"]
                if not g["attachment_name"] and it["attachment_name"]:
                    g["attachment_name"], g["download_path"] = it["attachment_name"], it["download_path"]
                g["platform_solved"] = g["platform_solved"] or it["platform_solved"]
                g["can_view"] = g["can_view"] or it["can_view"]
                if g.get("booking") is not None or it.get("booking") is not None:
                    g["booking"] = merge_bookings(g.get("booking"), it.get("booking"))
                    if g["booking"].get("label") and not g["platform_solved"]:
                        g["platform_status"] = g["booking"]["label"]

        result = []
        for kind, val in order:
            if kind == "single":
                result.append(val)
            else:
                g = grouped[val]
                g["sub_type"] = f"{g.pop('_sub')} · {g.pop('_cnt')}套设备"
                g["target_info"] = ", ".join(g.pop("_ips"))
                g["replace_external_ids"] = g.pop("_old")
                result.append(g)
        return result

    def start_background_loop(self):
        def _loop():
            while True:
                time.sleep(SYNC_INTERVAL_SEC)
                if self.db.get_setting("contest_jwt"):
                    try:
                        self.sync_now(trigger="timer")
                    except Exception as e:
                        sys.stderr.write(f"[sync] {e}\n")
                elif self.agent_range.has_token() and not self.agent_range._closed:
                    try:
                        self.agent_range.sync_now(trigger="timer")
                    except Exception as e:
                        sys.stderr.write(f"[agent-sync] {e}\n")
        threading.Thread(target=_loop, daemon=True).start()


DB = AppDB(DB_PATH)
BUS = EventBus()
SYNCER = ContestSyncer(DB, BUS)


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def clean_filename(name: str) -> str:
    base = os.path.basename(urllib.parse.unquote(name or "").strip())
    base = re.sub(r"[\x00-\x1f\x7f/\\]+", "_", base)
    return base[:180] if base and base not in (".", "..") else "file.bin"


def broadcast_challenge_activity(actor: str, before: dict, after: dict):
    old_a, new_a = set(before["assignees"]), set(after["assignees"])
    added, removed = sorted(new_a - old_a), sorted(old_a - new_a)
    notes = []
    if added:
        notes.append(f"{', '.join(added)} 认领")
    if removed:
        notes.append(f"{', '.join(removed)} 退出")
    if before["team_status"] != after["team_status"]:
        notes.append(f"状态→{status_label_for(after['team_status'], after.get('mode', 'ctf'))}")
    if not notes:
        return
    who = "" if (added or removed) else f"{actor} · "
    text = f"{who}[{after['category']}] **{after['name']}**：{'，'.join(notes)}"
    msg = DB.create_message("general", "system", text, challenge_id=after["id"], is_system=True)
    if msg:
        BUS.publish("message", msg)


class AppHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write(f"[{time.strftime('%H:%M:%S')}] {self.client_address[0]} - {fmt % args}\n")

    def _auth(self):
        ip = self.client_address[0].removeprefix("::ffff:")
        member = IP_TO_MEMBER.get(ip)
        if not member:
            self._json({"error": f"仅限 QWNT Team04 EasyTier 内网成员访问 (来源: {ip})"}, HTTPStatus.FORBIDDEN)
            return None
        return {**member, "client_ip": ip}

    def _json(self, data, status=HTTPStatus.OK):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self, max_bytes=65536):
        length = int(self.headers.get("Content-Length", "0"))
        if length < 0 or length > max_bytes:
            raise ValueError("payload too large")
        return json.loads(self.rfile.read(length).decode("utf-8")) if length else {}

    def do_GET(self):
        member = self._auth()
        if not member:
            return
        parsed = urllib.parse.urlsplit(self.path)
        path, qs = parsed.path, urllib.parse.parse_qs(parsed.query)

        if path.startswith("/static/"):
            fname = os.path.basename(path)
            fpath = os.path.join(STATIC_DIR, fname)
            if not re.fullmatch(r"[A-Za-z0-9_.-]+\.(?:woff2|woff|css|js|png|svg|ico)", fname) or not os.path.isfile(fpath):
                return self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)
            body = open(fpath, "rb").read()
            ctype = "font/woff2" if fname.endswith(".woff2") else (mimetypes.guess_type(fname)[0] or "application/octet-stream")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "public, max-age=604800")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if path in ("/", "/index.html"):
            body = open(os.path.join(STATIC_DIR, "index.html"), "rb").read()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/api/bootstrap":
            return self._json({
                "me": member, "members": TEAM_MEMBERS, "online": BUS.online_aliases(),
                "channels": DB.list_channels(), "challenges": DB.list_challenges(),
                "sync": SYNCER.status(), "guide": load_guide(), "max_upload_bytes": MAX_UPLOAD_BYTES,
            })

        if path == "/api/contest/guide":
            return self._json(load_guide())
        if path == "/api/challenges":
            return self._json({"challenges": DB.list_challenges(), "sync": SYNCER.status()})
        if path == "/api/contest/status":
            return self._json(SYNCER.status())
        if path == "/api/agent-range/status":
            return self._json(SYNCER.agent_range.status())
        if path == "/api/channels":
            return self._json({"channels": DB.list_channels()})

        if path == "/api/contest/kaptcha":
            kid, img_bytes, ctype = SYNCER.fetch_kaptcha()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", ctype)
            self.send_header("X-Kaptcha-Id", kid)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(img_bytes)))
            self.end_headers()
            self.wfile.write(img_bytes)
            return

        if m := re.fullmatch(r"/api/challenges/(\d+)/findings", path):
            ch_id = int(m.group(1))
            if not DB.get_challenge(ch_id):
                return self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)
            return self._json({"findings": DB.list_findings(ch_id)})

        if m := re.fullmatch(r"/api/challenges/(\d+)/attachment", path):
            info = DB.get_challenge_download_info(int(m.group(1)))
            if not info or not info["download_path"]:
                return self._json({"error": "无平台附件"}, HTTPStatus.NOT_FOUND)
            upstream = SYNCER.open_attachment_stream(info["download_path"])
            try:
                enc = urllib.parse.quote(clean_filename(info["attachment_name"]))
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Disposition", f"attachment; filename*=UTF-8''{enc}")
                if clen := upstream.headers.get("Content-Length"):
                    self.send_header("Content-Length", clen)
                else:
                    self.send_header("Connection", "close")
                self.end_headers()
                while chunk := upstream.read(65536):
                    self.wfile.write(chunk)
            finally:
                upstream.close()
            return

        if path == "/api/messages":
            cid = qs.get("channel", ["general"])[0]
            before = int(qs.get("before", ["0"])[0])
            limit = int(qs.get("limit", ["80"])[0])
            ch_id = int(qs.get("challenge_id", ["0"])[0])
            resp = {"channel_id": cid, "challenge_id": ch_id, "messages": DB.list_messages(cid, before, limit, ch_id)}
            if before == 0 and ch_id == 0:
                resp["pinned"] = DB.list_pinned(cid)
            return self._json(resp)

        if path == "/api/search":
            return self._json({"results": DB.search_messages(qs.get("q", [""])[0], qs.get("channel", [""])[0])})

        if path == "/api/events":
            return self._handle_sse(member, qs)

        if path.startswith("/files/"):
            att_id = path[7:].strip("/")
            att = DB.get_attachment(att_id) if re.fullmatch(r"[a-f0-9]{32}", att_id) else None
            fpath = os.path.join(UPLOAD_DIR, att["stored_name"]) if att else ""
            if not att or not os.path.isfile(fpath):
                return self._json({"error": "file not found"}, HTTPStatus.NOT_FOUND)
            mime = att["mime_type"] or "application/octet-stream"
            inline = qs.get("download", ["0"])[0] != "1" and att["is_image"] and mime in INLINE_IMAGE_MIMES
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", mime if inline else "application/octet-stream")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Disposition", f"{'inline' if inline else 'attachment'}; filename*=UTF-8''{urllib.parse.quote(att['orig_name'])}")
            self.send_header("Cache-Control", "private, max-age=86400")
            self.send_header("Content-Length", str(os.path.getsize(fpath)))
            self.end_headers()
            with open(fpath, "rb") as f:
                while chunk := f.read(65536):
                    self.wfile.write(chunk)
            return

        self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)

    def _handle_sse(self, member, qs):
        last_id = int(self.headers.get("Last-Event-ID") or qs.get("last_id", ["0"])[0])
        self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache, no-transform")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()

        cid, q, replay = BUS.subscribe(member["alias"], last_id)
        try:
            init = json.dumps({"online": BUS.online_aliases(), "alias": member["alias"]}, ensure_ascii=False)
            self.wfile.write(f"retry: 2000\nevent: presence\ndata: {init}\n\n".encode())
            for seq, etype, pjson in replay:
                self.wfile.write(f"id: {seq}\nevent: {etype}\ndata: {pjson}\n\n".encode())
            self.wfile.flush()
            while True:
                try:
                    seq, etype, pjson = q.get(timeout=SSE_HEARTBEAT_SEC)
                    self.wfile.write(f"id: {seq}\nevent: {etype}\ndata: {pjson}\n\n".encode())
                except queue.Empty:
                    self.wfile.write(b": ping\n\n")
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
            pass
        finally:
            BUS.unsubscribe(cid)

    def do_POST(self):
        member = self._auth()
        if not member:
            return
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path

        if path == "/api/contest/login":
            d = self._read_json(4096)
            ok, res = SYNCER.login_with_kaptcha(d.get("kaptcha_id", ""), d.get("username", ""), d.get("password", ""), d.get("verify_code", ""))
            if not ok:
                return self._json({"error": str(res)}, HTTPStatus.BAD_REQUEST)
            return self._json({"ok": True, "summary": res, "sync": SYNCER.status(), "challenges": DB.list_challenges()})

        if path == "/api/contest/token":
            ok, res = SYNCER.set_token_and_sync(self._read_json(8192).get("token", ""))
            if not ok:
                return self._json({"error": str(res)}, HTTPStatus.BAD_REQUEST)
            return self._json({"ok": True, "summary": res, "sync": SYNCER.status(), "challenges": DB.list_challenges()})

        if path == "/api/contest/sync":
            ok, res = SYNCER.sync_now(trigger=member["alias"])
            if not ok:
                return self._json({"error": str(res)}, HTTPStatus.BAD_REQUEST)
            return self._json({"ok": True, "summary": res, "sync": SYNCER.status(), "challenges": DB.list_challenges()})

        if path == "/api/agent-range/token":
            ok, res = SYNCER.agent_range.set_token_and_sync(self._read_json(4096).get("token", ""))
            if not ok:
                return self._json({"error": str(res)}, HTTPStatus.BAD_REQUEST)
            return self._json({"ok": True, "summary": res, "sync": SYNCER.status(), "challenges": DB.list_challenges()})

        if path == "/api/agent-range/sync":
            ok, res = SYNCER.agent_range.sync_now(trigger=member["alias"])
            if not ok:
                return self._json({"error": str(res)}, HTTPStatus.BAD_REQUEST)
            return self._json({"ok": True, "summary": res, "sync": SYNCER.status(), "challenges": DB.list_challenges()})

        if m := re.fullmatch(r"/api/agent-range/challenges/(\d+)/start", path):
            ok, res = SYNCER.agent_range.start_challenge(int(m.group(1)), member["alias"])
            if not ok:
                return self._json({"error": str(res)}, HTTPStatus.BAD_REQUEST)
            return self._json({"ok": True, "challenge": res, "sync": SYNCER.status()})

        if m := re.fullmatch(r"/api/agent-range/challenges/(\d+)/stop", path):
            ok, res = SYNCER.agent_range.stop_challenge(int(m.group(1)), member["alias"])
            if not ok:
                return self._json({"error": str(res)}, HTTPStatus.BAD_REQUEST)
            return self._json({"ok": True, "challenge": res, "sync": SYNCER.status()})

        if m := re.fullmatch(r"/api/agent-range/challenges/(\d+)/refresh", path):
            ok, res = SYNCER.agent_range.refresh_challenge(int(m.group(1)), member["alias"])
            if not ok:
                return self._json({"error": str(res)}, HTTPStatus.BAD_REQUEST)
            return self._json({"ok": True, "challenge": res, "sync": SYNCER.status()})

        if m := re.fullmatch(r"/api/agent-range/challenges/(\d+)/submit", path):
            d = self._read_json(4096)
            ok, res = SYNCER.agent_range.submit_flag(int(m.group(1)), d.get("flag", ""), member["alias"])
            if not ok:
                return self._json({"error": str(res)}, HTTPStatus.BAD_REQUEST)
            return self._json({"ok": True, **res, "sync": SYNCER.status()})

        if path == "/api/challenges":
            d = self._read_json(16384)
            name = d.get("name", "").strip()
            if not name:
                return self._json({"error": "请输入题目名称"}, HTTPStatus.BAD_REQUEST)
            ch = DB.create_challenge(
                name=name[:120], category=d.get("category", "其他").strip()[:40], sub_type=d.get("sub_type", "").strip()[:40],
                score=float(d["score"]) if d.get("score") not in (None, "") else None,
                target_info=d.get("target_info", "").strip()[:240], note=d.get("note", "").strip()[:2000],
                actor=member["alias"], track=d.get("track", "wb"), assignees=d.get("assignees", []),
                mode=d.get("mode", ""),
            )
            BUS.publish("challenge_updated", ch)
            return self._json({"ok": True, "challenge": ch}, HTTPStatus.CREATED)

        if m := re.fullmatch(r"/api/challenges/(\d+)/findings", path):
            ch_id = int(m.group(1))
            d = self._read_json(8192)
            title = d.get("title", "").strip()
            if not title:
                return self._json({"error": "请输入漏洞标题或位置"}, HTTPStatus.BAD_REQUEST)
            f, ch = DB.create_finding(
                ch_id=ch_id, title=title[:180], severity=d.get("severity", "medium"),
                status=d.get("status", "lead"), owner=d.get("owner", member["alias"]),
                detail=d.get("detail", "").strip()[:2000],
                score=float(d["score"]) if d.get("score") not in (None, "") else None,
                actor=member["alias"],
            )
            if not ch:
                return self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)
            BUS.publish("challenge_updated", ch)
            BUS.publish("finding_updated", {"challenge_id": ch_id, "finding": f})
            sev_lbl = FINDING_SEVERITIES.get(f["severity"], f["severity"])
            own_s = f"（@{f['owner']}）" if f["owner"] else ""
            msg = DB.create_message(
                "general", "system",
                f"{member['alias']} 在 **{ch['name']}** 登记漏洞：[{sev_lbl}] {f['title']}{own_s}",
                challenge_id=ch_id, is_system=True,
            )
            if msg:
                BUS.publish("message", msg)
            return self._json({"ok": True, "finding": f, "challenge": ch}, HTTPStatus.CREATED)

        if m := re.fullmatch(r"/api/findings/(\d+)", path):
            d = self._read_json(8192)
            before, after, ch = DB.update_finding(int(m.group(1)), d, member["alias"])
            if not after:
                return self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)
            BUS.publish("challenge_updated", ch)
            BUS.publish("finding_updated", {"challenge_id": after["challenge_id"], "finding": after})
            if before["status"] != after["status"]:
                sev_lbl = FINDING_SEVERITIES.get(after["severity"], after["severity"])
                st_lbl = FINDING_STATUSES.get(after["status"], after["status"])
                msg = DB.create_message(
                    "general", "system",
                    f"{member['alias']} 更新 **{ch['name']}** [{sev_lbl}] {after['title']} → {st_lbl}",
                    challenge_id=after["challenge_id"], is_system=True,
                )
                if msg:
                    BUS.publish("message", msg)
            return self._json({"ok": True, "finding": after, "challenge": ch})

        if m := re.fullmatch(r"/api/challenges/(\d+)/claim", path):
            d = self._read_json(2048)
            target = d.get("alias", member["alias"])
            if target not in VALID_ALIASES:
                return self._json({"error": "无效成员"}, HTTPStatus.BAD_REQUEST)
            before, after = DB.toggle_claim(int(m.group(1)), target, bool(d.get("claim", True)), member["alias"])
            if not after:
                return self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)
            BUS.publish("challenge_updated", after)
            broadcast_challenge_activity(member["alias"], before, after)
            return self._json({"ok": True, "challenge": after})

        if m := re.fullmatch(r"/api/challenges/(\d+)", path):
            before, after = DB.update_challenge(int(m.group(1)), self._read_json(16384), member["alias"])
            if not after:
                return self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)
            BUS.publish("challenge_updated", after)
            broadcast_challenge_activity(member["alias"], before, after)
            return self._json({"ok": True, "challenge": after})

        if path == "/api/messages":
            d = self._read_json(MAX_CONTENT_LEN + 8192)
            content = d.get("content", "")
            att_ids = [x for x in d.get("attachment_ids", []) if re.fullmatch(r"[a-f0-9]{32}", x)]
            if not content.strip() and not att_ids:
                return self._json({"error": "消息不能为空"}, HTTPStatus.BAD_REQUEST)
            ch_id = int(d["challenge_id"]) if d.get("challenge_id") else None
            msg = DB.create_message(
                d.get("channel_id", "general"), member["alias"], content.rstrip("\r\n"),
                reply_to=int(d["reply_to"]) if d.get("reply_to") else None,
                attachment_ids=att_ids, challenge_id=ch_id,
            )
            if not msg:
                return self._json({"error": "channel not found"}, HTTPStatus.NOT_FOUND)
            BUS.publish("message", msg)
            if ch_id and (ch := DB.get_challenge(ch_id)):
                BUS.publish("challenge_updated", ch)
            return self._json({"ok": True, "message": msg}, HTTPStatus.CREATED)

        if path == "/api/upload":
            qs = urllib.parse.parse_qs(parsed.query)
            cid = qs.get("channel", ["general"])[0]
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > MAX_UPLOAD_BYTES:
                return self._json({"error": "文件为空或超过 50MB 上限"}, HTTPStatus.BAD_REQUEST)
            orig = clean_filename(self.headers.get("X-Filename") or qs.get("filename", ["upload.bin"])[0])
            ext = re.sub(r"[^a-zA-Z0-9.]", "", os.path.splitext(orig)[1])[:16]
            req_mime = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
            mime = req_mime if (req_mime and req_mime != "application/octet-stream") else (mimetypes.guess_type(orig)[0] or "application/octet-stream")
            att_id = uuid.uuid4().hex
            stored = f"{att_id}{ext}"
            fpath = os.path.join(UPLOAD_DIR, stored)
            remaining = length
            with open(fpath, "wb") as f:
                while remaining > 0:
                    chunk = self.rfile.read(min(65536, remaining))
                    if not chunk:
                        break
                    f.write(chunk)
                    remaining -= len(chunk)
            att = DB.create_attachment(att_id, cid, member["alias"], orig, stored, mime, length - remaining, mime in INLINE_IMAGE_MIMES)
            return self._json({"ok": True, "attachment": att}, HTTPStatus.CREATED)

        if path == "/api/channels":
            d = self._read_json(4096)
            name = d.get("name", "").strip()
            if not name:
                return self._json({"error": "请输入频道名"}, HTTPStatus.BAD_REQUEST)
            ch = DB.create_channel(name[:32], d.get("topic", "").strip()[:120], member["alias"])
            BUS.publish("channel_created", ch)
            return self._json({"ok": True, "channel": ch}, HTTPStatus.CREATED)

        if m := re.fullmatch(r"/api/channels/([a-zA-Z0-9_-]+)/topic", path):
            ch = DB.update_channel_topic(m.group(1), self._read_json(2048).get("topic", "").strip()[:120])
            if not ch:
                return self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)
            BUS.publish("channel_updated", ch)
            return self._json({"ok": True, "channel": ch})

        if m := re.fullmatch(r"/api/messages/(\d+)/pin", path):
            msg = DB.toggle_pin(int(m.group(1)), bool(self._read_json(1024).get("pinned", True)))
            if not msg:
                return self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)
            BUS.publish("message_updated", msg)
            return self._json({"ok": True, "message": msg})

        if path == "/api/typing":
            BUS.publish("typing", {"channel_id": self._read_json(1024).get("channel_id", "general"), "sender": member["alias"]}, store=False)
            return self._json({"ok": True})

        self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)

    def do_DELETE(self):
        member = self._auth()
        if not member:
            return
        path = urllib.parse.urlsplit(self.path).path
        if m := re.fullmatch(r"/api/messages/(\d+)", path):
            res, st = DB.delete_message(int(m.group(1)), member["alias"], member["role"] == "admin")
            if st != "ok":
                return self._json({"error": st}, HTTPStatus.FORBIDDEN if st == "forbidden" else HTTPStatus.NOT_FOUND)
            BUS.publish("message_deleted", res)
            return self._json({"ok": True, **res})
        if m := re.fullmatch(r"/api/challenges/(\d+)", path):
            res = DB.delete_challenge(int(m.group(1)))
            if not res:
                return self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)
            BUS.publish("challenge_deleted", res)
            return self._json({"ok": True, **res})
        if m := re.fullmatch(r"/api/findings/(\d+)", path):
            deleted, ch = DB.delete_finding(int(m.group(1)))
            if not deleted:
                return self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)
            if ch:
                BUS.publish("challenge_updated", ch)
            BUS.publish("finding_deleted", {"id": deleted["id"], "challenge_id": deleted["challenge_id"]})
            return self._json({"ok": True, "id": deleted["id"], "challenge_id": deleted["challenge_id"], "challenge": ch})
        self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)


def main():
    SYNCER.start_background_loop()
    server = ReusableThreadingHTTPServer((HOST, PORT), AppHandler)
    print(f"QWNT Team04 listening on http://{HOST}:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()

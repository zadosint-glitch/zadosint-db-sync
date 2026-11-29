import os
import json
import html
import time
import base64
import sqlite3
import secrets
import hashlib
from pathlib import Path
from typing import Optional, List, Dict, Any
from urllib import request as urlrequest
from urllib.error import HTTPError, URLError

from fastapi import FastAPI, Request, Form, File, UploadFile, HTTPException, Query
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.middleware.cors import CORSMiddleware
from dotenv import load_dotenv

from db_engine import (
    init_db,
    import_json_file_to_sqlite,
    query_sqlite,
    get_db_stats,
    get_conn,
    _extract_rows,
    INSERT_SQL,
)

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "uploads"
STATE_FILE = BASE_DIR / "system_state.json"

UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
init_db()

OWNER_USER = os.getenv("ADMIN_USER", "admin")
OWNER_PASS = os.getenv("ADMIN_PASS", "admin123")
SESSION_SECRET = os.getenv("SESSION_SECRET", secrets.token_hex(24))
SESSION_TTL = 3600  # 1 hour

# Multi-Shard DB Auto-Rotation Config
MAX_DB_SIZE_MB = float(os.getenv("MAX_DB_SIZE_MB", "45"))
MAX_DB_SIZE_BYTES = max(1, int(MAX_DB_SIZE_MB * 1024 * 1024))

# Direct GitHub DB & JSON Sync Config (ONLY .db, .json, .jsonl allowed)
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "").strip()
GITHUB_REPO = os.getenv("GITHUB_REPO", "").strip()  # e.g. "username/repo-name"
GITHUB_BRANCH = os.getenv("GITHUB_BRANCH", "main").strip() or "main"
GITHUB_DB_PATH = os.getenv("GITHUB_DB_PATH", "data.db").strip() or "data.db"
GITHUB_JSON_DIR = os.getenv("GITHUB_JSON_DIR", "datasets").strip().strip("/")
GITHUB_PULL_ON_START = os.getenv("GITHUB_PULL_ON_START", "1").strip().lower() in ("1", "true", "yes")

ALLOWED_GITHUB_EXTS = {".db", ".json", ".jsonl"}

DEVELOPER_TAG = "@zadosint"
PAID_API_NOTICE = "Paid API also available - Contact Telegram @zadosint"

app = FastAPI(title="Num Lookup API & Admin Panel", docs_url=None, redoc_url=None)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

SESSIONS: Dict[str, Dict[str, Any]] = {}
_STATE_CACHE: Optional[Dict[str, Any]] = None
_STATE_MTIME: float = 0.0

SHARD_CREATE_SQL = """
    CREATE TABLE IF NOT EXISTS records (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT DEFAULT '',
        father_name TEXT DEFAULT '',
        mobile TEXT DEFAULT '',
        alt_mobile TEXT DEFAULT '',
        address TEXT DEFAULT '',
        city TEXT DEFAULT '',
        state TEXT DEFAULT '',
        pincode TEXT DEFAULT '',
        operator TEXT DEFAULT '',
        id_number TEXT DEFAULT '',
        part TEXT DEFAULT '',
        source TEXT DEFAULT '',
        uploaded_by TEXT DEFAULT 'admin',
        dob TEXT DEFAULT '',
        email TEXT DEFAULT '',
        gender TEXT DEFAULT '',
        nationality TEXT DEFAULT '',
        alt_address TEXT DEFAULT '',
        alt_city TEXT DEFAULT '',
        alt_state TEXT DEFAULT '',
        alt_pincode TEXT DEFAULT '',
        connection_type TEXT DEFAULT '',
        payment_mode TEXT DEFAULT '',
        imsi TEXT DEFAULT '',
        circle TEXT DEFAULT '',
        caf_serial TEXT DEFAULT '',
        poi_type TEXT DEFAULT '',
        poa_number TEXT DEFAULT '',
        extra_json TEXT DEFAULT ''
    )
"""


def default_state() -> Dict[str, Any]:
    return {
        "admins": {},
        "keys": {},
        "last_notice": "",
    }


def load_state() -> Dict[str, Any]:
    global _STATE_CACHE, _STATE_MTIME
    if not STATE_FILE.exists():
        st = default_state()
        save_state(st)
        return st
    try:
        mtime = STATE_FILE.stat().st_mtime
        if _STATE_CACHE is not None and mtime == _STATE_MTIME:
            return _STATE_CACHE
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            st = json.load(f)
        for k, v in default_state().items():
            st.setdefault(k, v)
        _STATE_CACHE = st
        _STATE_MTIME = mtime
        return st
    except Exception:
        return default_state()


def save_state(st: Dict[str, Any]) -> None:
    global _STATE_CACHE, _STATE_MTIME
    tmp = STATE_FILE.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f, separators=(",", ":"), ensure_ascii=False)
    tmp.replace(STATE_FILE)
    _STATE_CACHE = st
    try:
        _STATE_MTIME = STATE_FILE.stat().st_mtime
    except Exception:
        _STATE_MTIME = time.time()


def set_notice(msg: str) -> None:
    st = load_state()
    st["last_notice"] = msg
    save_state(st)


def pop_notice() -> str:
    st = load_state()
    msg = st.get("last_notice", "")
    if msg:
        st["last_notice"] = ""
        save_state(st)
    return msg


def hash_password(pw: str) -> str:
    return hashlib.sha256(f"{SESSION_SECRET}:{pw}".encode("utf-8")).hexdigest()


def get_session(request: Request, st: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    token = request.cookies.get("ta_session")
    if not token:
        return None
    sess = SESSIONS.get(token)
    if not sess:
        return None
    if time.time() > sess["exp"]:
        SESSIONS.pop(token, None)
        return None

    state_ref = st if st is not None else load_state()
    uname = sess.get("username")
    role = sess.get("role")
    if role == "admin":
        adm = state_ref.get("admins", {}).get(uname)
        if not adm or not adm.get("active", True) or adm.get("banned") or adm.get("stopped") or adm.get("frozen"):
            SESSIONS.pop(token, None)
            return None
    return sess


def verify_credentials(username: str, password: str, st: Dict[str, Any]) -> Optional[Dict[str, str]]:
    u = username.strip()
    if u == OWNER_USER and password == OWNER_PASS:
        return {"username": u, "role": "owner"}
    adm = st.get("admins", {}).get(u)
    if adm and adm.get("active", True) and not adm.get("banned") and not adm.get("stopped") and not adm.get("frozen"):
        if adm.get("password_hash") == hash_password(password):
            return {"username": u, "role": "admin"}
    return None


def sync_admin_keys_state(st: Dict[str, Any], admin_username: str, action: str) -> int:
    changed = 0
    for _, kinfo in st.get("keys", {}).items():
        if str(kinfo.get("created_by") or "").strip() != admin_username:
            continue
        if action == "ban":
            kinfo["admin_banned"] = True
            kinfo["banned"] = True
            changed += 1
        elif action == "freeze":
            kinfo["admin_frozen"] = True
            kinfo["frozen"] = True
            changed += 1
        elif action == "stop":
            kinfo["admin_stopped"] = True
            kinfo["stopped"] = True
            changed += 1
        elif action == "enable":
            kinfo["admin_disabled"] = False
            kinfo["admin_banned"] = False
            kinfo["admin_frozen"] = False
            kinfo["admin_stopped"] = False
            kinfo["stopped"] = False
            kinfo["banned"] = False
            kinfo["frozen"] = False
            changed += 1
        elif action == "remove":
            kinfo["admin_removed"] = True
            kinfo["banned"] = True
            changed += 1
    return changed


def revoke_sessions_for_user(username: str) -> None:
    stale = [tok for tok, s in SESSIONS.items() if s.get("username") == username]
    for tok in stale:
        SESSIONS.pop(tok, None)


def can_manage_key(sess: Dict[str, Any], key_info: Dict[str, Any]) -> bool:
    if sess.get("role") == "owner":
        return True
    creator = str(key_info.get("created_by") or "").strip()
    return creator == sess.get("username")


def compute_expiry_timestamp(exp_value: float, exp_unit: str) -> Optional[float]:
    unit = (exp_unit or "hours").strip().lower()
    if unit == "never" or exp_value <= 0:
        return None
    multipliers = {
        "minutes": 60.0,
        "hours": 3600.0,
        "days": 86400.0,
        "months": 30.0 * 86400.0,
        "years": 365.0 * 86400.0,
    }
    sec = float(exp_value) * multipliers.get(unit, 3600.0)
    return time.time() + sec


def extend_expiry_timestamp(current_exp: Optional[float], add_value: float, add_unit: str) -> Optional[float]:
    unit = (add_unit or "hours").strip().lower()
    if unit == "never":
        return None
    if add_value <= 0:
        return current_exp
    multipliers = {
        "minutes": 60.0,
        "hours": 3600.0,
        "days": 86400.0,
        "months": 30.0 * 86400.0,
        "years": 365.0 * 86400.0,
    }
    sec = float(add_value) * multipliers.get(unit, 3600.0)
    base_ts = max(time.time(), float(current_exp)) if current_exp else time.time()
    return base_ts + sec


def validate_and_consume_key(api_key: str, st: Dict[str, Any]) -> Dict[str, Any]:
    key_obj = st.get("keys", {}).get(api_key)
    if not key_obj:
        raise HTTPException(status_code=401, detail="Invalid API key")

    creator = str(key_obj.get("created_by") or "").strip()
    if creator and creator != OWNER_USER:
        adm = st.get("admins", {}).get(creator)
        if (
            not adm
            or key_obj.get("admin_removed")
            or adm.get("banned")
            or key_obj.get("admin_banned")
        ):
            raise HTTPException(status_code=403, detail="API key revoked because admin was banned/removed")
        if not adm.get("active", True) or key_obj.get("admin_disabled"):
            raise HTTPException(status_code=403, detail="API key disabled by admin status")
        if adm.get("stopped") or key_obj.get("admin_stopped") or key_obj.get("stopped"):
            raise HTTPException(status_code=503, detail="API key is stopped")
        if adm.get("frozen") or key_obj.get("admin_frozen") or key_obj.get("frozen"):
            raise HTTPException(status_code=423, detail="API key is frozen")
    else:
        if key_obj.get("stopped"):
            raise HTTPException(status_code=503, detail="API key is stopped by admin")
        if key_obj.get("banned"):
            raise HTTPException(status_code=403, detail="API key is banned")
        if key_obj.get("frozen"):
            raise HTTPException(status_code=423, detail="API key is frozen")

    exp = key_obj.get("exp")
    if exp is not None and time.time() > float(exp):
        raise HTTPException(status_code=403, detail="API key has expired")
    limit = int(key_obj.get("limit", 0))
    used = int(key_obj.get("used", 0))
    if limit > 0 and used >= limit:
        raise HTTPException(status_code=429, detail="Request limit reached for this API key")

    key_obj["used"] = used + 1
    save_state(st)
    return key_obj


def _open_shard_conn(db_file: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_file), check_same_thread=False, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA temp_store=MEMORY;")
    with conn:
        conn.execute(SHARD_CREATE_SQL)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_shard_mobile ON records(mobile)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_shard_alt_mobile ON records(alt_mobile)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_shard_name ON records(name COLLATE NOCASE)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_shard_city ON records(city COLLATE NOCASE)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_shard_pincode ON records(pincode)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_shard_id_number ON records(id_number)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_shard_source ON records(source)")
    return conn


def get_all_sqlite_db_paths() -> List[Path]:
    """Discovers all SQLite DB files (primary + rotated shards) in priority order."""
    found: List[Path] = []
    seen = set()

    def _add(p: Optional[Path]) -> None:
        if not p:
            return
        try:
            rp = p.resolve()
        except Exception:
            rp = p
        if str(rp) in seen:
            return
        if rp.exists() and rp.is_file() and rp.suffix.lower() == ".db":
            seen.add(str(rp))
            found.append(rp)

    for env_name in ("DB_PATH", "DATABASE_PATH", "SQLITE_PATH", "DB_FILE"):
        env_val = os.getenv(env_name)
        if env_val:
            _add(Path(env_val))

    _add(BASE_DIR / "data.db")
    _add(BASE_DIR / "records.db")
    _add(BASE_DIR / "database.db")

    part_files = sorted(
        BASE_DIR.glob("data_part*.db"),
        key=lambda x: (len(x.stem), x.stem),
    )
    for pf in part_files:
        _add(pf)

    for extra_db in sorted(BASE_DIR.glob("*.db")):
        _add(extra_db)

    return found


def get_writable_shard_path() -> Path:
    """Returns a writable SQLite shard path; rotates to data_part2.db, data_part3.db... when max size is reached."""
    candidates: List[Path] = [BASE_DIR / "data.db"]
    part_files = sorted(
        BASE_DIR.glob("data_part*.db"),
        key=lambda x: (len(x.stem), x.stem),
    )
    candidates.extend(part_files)

    max_part_num = 1
    for p in candidates:
        if p.stem.startswith("data_part"):
            suffix_num = p.stem.replace("data_part", "", 1)
            if suffix_num.isdigit():
                max_part_num = max(max_part_num, int(suffix_num))

        if not p.exists():
            conn = _open_shard_conn(p)
            conn.close()
            return p

        try:
            sz = p.stat().st_size
        except OSError:
            sz = 0

        if sz < MAX_DB_SIZE_BYTES:
            conn = _open_shard_conn(p)
            conn.close()
            return p

    next_part = BASE_DIR / f"data_part{max_part_num + 1}.db"
    conn = _open_shard_conn(next_part)
    conn.close()
    return next_part


def checkpoint_all_sqlite_dbs() -> List[Path]:
    """Flushes WAL frames across all SQLite DBs so every shard is self-contained."""
    paths = get_all_sqlite_db_paths()
    try:
        conn = get_conn()
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        conn.close()
    except Exception:
        pass

    for db_file in paths:
        try:
            c = sqlite3.connect(str(db_file), timeout=20.0)
            c.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            c.close()
        except Exception:
            pass
    return get_all_sqlite_db_paths()


def is_github_sync_allowed(file_path: Path) -> bool:
    """Allows ONLY .db, .json, and .jsonl files to be synced with GitHub."""
    return file_path.suffix.lower() in ALLOWED_GITHUB_EXTS


def push_file_to_github(local_file: Path, repo_path: str, commit_message: str) -> str:
    """Uploads or updates ONLY allowed (.db, .json, .jsonl) files in GITHUB_REPO via GitHub REST API."""
    if not is_github_sync_allowed(local_file):
        return f"Blocked non-data file from GitHub push: {local_file.name}"
    if not GITHUB_TOKEN or not GITHUB_REPO:
        return "GitHub sync skipped (GITHUB_TOKEN or GITHUB_REPO not set)"

    api_url = f"https://api.github.com/repos/{GITHUB_REPO}/contents/{repo_path.lstrip('/')}"
    headers = {
        "Authorization": f"Bearer {GITHUB_TOKEN}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "zadosint-db-sync",
        "Content-Type": "application/json",
    }

    sha: Optional[str] = None
    get_req = urlrequest.Request(f"{api_url}?ref={GITHUB_BRANCH}", headers=headers, method="GET")
    try:
        with urlrequest.urlopen(get_req, timeout=25) as resp:
            meta = json.loads(resp.read().decode("utf-8"))
            sha = meta.get("sha")
    except HTTPError as e:
        if e.code != 404:
            return f"GitHub check failed (HTTP {e.code})"
    except URLError as e:
        return f"GitHub network error: {e.reason}"

    content_b64 = base64.b64encode(local_file.read_bytes()).decode("ascii")
    payload: Dict[str, Any] = {
        "message": commit_message,
        "content": content_b64,
        "branch": GITHUB_BRANCH,
    }
    if sha:
        payload["sha"] = sha

    put_req = urlrequest.Request(
        api_url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="PUT",
    )
    try:
        with urlrequest.urlopen(put_req, timeout=60) as resp:
            if resp.status in (200, 201):
                return f"Pushed {repo_path} to GitHub ({GITHUB_REPO}@{GITHUB_BRANCH})"
            return f"GitHub push returned HTTP {resp.status}"
    except HTTPError as e:
        body = e.read().decode("utf-8", errors="ignore")[:180]
        return f"GitHub push failed (HTTP {e.code}): {body}"
    except URLError as e:
        return f"GitHub push network error: {e.reason}"


def pull_db_shards_from_github_if_missing() -> None:
    """Restores .db shards from GitHub if local DB files are absent (e.g., after reset/redeploy)."""
    if not GITHUB_PULL_ON_START or not GITHUB_TOKEN or not GITHUB_REPO:
        return
    if get_all_sqlite_db_paths():
        return

    gh_dir = str(Path(GITHUB_DB_PATH).parent)
    gh_base = Path(GITHUB_DB_PATH).name or "data.db"
    gh_stem = Path(gh_base).stem or "data"
    gh_ext = Path(gh_base).suffix or ".db"

    candidates = [(GITHUB_DB_PATH, BASE_DIR / "data.db")]
    for part_idx in range(2, 11):
        rel_name = f"{gh_stem}_part{part_idx}{gh_ext}"
        repo_p = rel_name if gh_dir in ("", ".") else f"{gh_dir}/{rel_name}"
        candidates.append((repo_p, BASE_DIR / f"data_part{part_idx}.db"))

    headers = {
        "Authorization": f"Bearer {GITHUB_TOKEN}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "zadosint-db-sync",
    }

    for repo_p, local_p in candidates:
        api_url = f"https://api.github.com/repos/{GITHUB_REPO}/contents/{repo_p.lstrip('/')}"
        req = urlrequest.Request(f"{api_url}?ref={GITHUB_BRANCH}", headers=headers, method="GET")
        try:
            with urlrequest.urlopen(req, timeout=25) as resp:
                info = json.loads(resp.read().decode("utf-8"))
                b64_content = info.get("content", "")
                if b64_content:
                    raw_bytes = base64.b64decode(b64_content)
                    if raw_bytes:
                        local_p.write_bytes(raw_bytes)
        except Exception:
            if local_p.name != "data.db":
                break


def sync_data_and_json_to_github(
    uploaded_json_files: Optional[List[Path]] = None,
    label: str = "DB & JSON sync",
) -> str:
    """Pushes ONLY SQLite .db shards and uploaded .json/.jsonl files to GitHub."""
    if not GITHUB_TOKEN or not GITHUB_REPO:
        return "GitHub sync skipped (set GITHUB_TOKEN & GITHUB_REPO to push .db and .json to GitHub)"

    statuses: List[str] = []

    db_paths = checkpoint_all_sqlite_dbs()
    gh_dir = str(Path(GITHUB_DB_PATH).parent)
    gh_base = Path(GITHUB_DB_PATH).name or "data.db"
    gh_stem = Path(gh_base).stem or "data"
    gh_ext = Path(gh_base).suffix or ".db"

    for idx, db_file in enumerate(db_paths):
        if not is_github_sync_allowed(db_file):
            continue
        if idx == 0 and db_file.name == "data.db":
            target_path = GITHUB_DB_PATH
        elif db_file.stem.startswith("data_part"):
            part_tag = db_file.stem.replace("data_", "", 1)
            rel_name = f"{gh_stem}_{part_tag}{gh_ext}"
            target_path = rel_name if gh_dir in ("", ".") else f"{gh_dir}/{rel_name}"
        else:
            target_path = db_file.name if gh_dir in ("", ".") else f"{gh_dir}/{db_file.name}"
        statuses.append(push_file_to_github(db_file, target_path, f"{label}: {target_path}"))

    for jf in uploaded_json_files or []:
        if jf.suffix.lower() in {".json", ".jsonl"} and is_github_sync_allowed(jf):
            json_repo_path = f"{GITHUB_JSON_DIR}/{jf.name}" if GITHUB_JSON_DIR else jf.name
            statuses.append(push_file_to_github(jf, json_repo_path, f"{label}: {json_repo_path}"))

    return " | ".join(statuses) if statuses else "No .db or .json files to sync"


pull_db_shards_from_github_if_missing()


def get_combined_db_stats() -> Dict[str, Any]:
    """Aggregates record counts across primary db_engine DB and all rotated shard DBs."""
    total_records = 0
    shard_count = 0
    try:
        st = get_db_stats()
        total_records += int(st.get("total_records", 0))
    except Exception:
        pass

    for db_file in get_all_sqlite_db_paths():
        shard_count += 1
        try:
            conn = sqlite3.connect(str(db_file), timeout=15.0)
            row = conn.execute("SELECT COUNT(*) FROM records").fetchone()
            conn.close()
            if row:
                cnt = int(row[0] or 0)
                if db_file.name == "data.db" and total_records >= cnt:
                    pass
                else:
                    total_records += cnt
        except Exception:
            pass

    return {"total_records": total_records, "shards": shard_count}


def list_sqlite_sources() -> List[Dict[str, Any]]:
    init_db()
    aggregated: Dict[tuple, Dict[str, Any]] = {}

    for db_file in get_all_sqlite_db_paths():
        try:
            conn = sqlite3.connect(str(db_file), timeout=20.0)
            rows = conn.execute(
                """
                SELECT source, COALESCE(NULLIF(uploaded_by, ''), 'admin') AS uploaded_by, COUNT(*) AS cnt
                FROM records
                WHERE source != ''
                GROUP BY source, uploaded_by
                ORDER BY source ASC
                """
            ).fetchall()
            conn.close()
            for r in rows:
                key = (str(r[0]), str(r[1]))
                if key not in aggregated:
                    aggregated[key] = {"source": r[0], "uploaded_by": r[1], "count": int(r[2] or 0)}
                else:
                    if int(r[2] or 0) != aggregated[key]["count"]:
                        aggregated[key]["count"] += int(r[2] or 0)
        except Exception:
            continue

    if not aggregated:
        try:
            conn = get_conn()
            rows = conn.execute(
                """
                SELECT source, COALESCE(NULLIF(uploaded_by, ''), 'admin') AS uploaded_by, COUNT(*) AS cnt
                FROM records
                WHERE source != ''
                GROUP BY source, uploaded_by
                ORDER BY source ASC
                """
            ).fetchall()
            conn.close()
            for r in rows:
                key = (str(r[0]), str(r[1]))
                aggregated[key] = {"source": r[0], "uploaded_by": r[1], "count": int(r[2] or 0)}
        except Exception:
            pass

    return sorted(aggregated.values(), key=lambda x: x["source"])


def delete_sqlite_source(source_name: str) -> None:
    init_db()
    try:
        conn = get_conn()
        with conn:
            conn.execute("DELETE FROM records WHERE source = ?", (source_name,))
        conn.close()
    except Exception:
        pass

    for db_file in get_all_sqlite_db_paths():
        try:
            conn = sqlite3.connect(str(db_file), timeout=20.0)
            with conn:
                conn.execute("DELETE FROM records WHERE source = ?", (source_name,))
            conn.close()
        except Exception:
            continue


def _collect_rows_from_file(dest_file: Path, uploaded_by: str) -> List[tuple]:
    """Extracts normalized tuples from JSON / JSONL / concatenated JSON objects safely."""
    user_tag = (uploaded_by or "admin").strip()
    rows: List[tuple] = []

    with open(dest_file, "r", encoding="utf-8", errors="ignore") as f:
        text = f.read()

    decoder = json.JSONDecoder()
    idx = 0
    length = len(text)

    while idx < length:
        while idx < length and text[idx] in " \t\r\n,[]":
            idx += 1
        if idx >= length:
            break
        try:
            obj, next_idx = decoder.raw_decode(text, idx)
        except json.JSONDecodeError:
            next_brace = text.find("{", idx + 1)
            next_bracket = text.find("[", idx + 1)
            candidates = [p for p in (next_brace, next_bracket) if p != -1]
            if not candidates:
                break
            idx = min(candidates)
            continue

        extracted = _extract_rows(obj, dest_file.name, dest_file.stem, user_tag)
        if extracted:
            rows.extend(extracted)
        idx = max(next_idx, idx + 1)

    return rows


def _insert_rows_with_auto_rotation(rows: List[tuple], batch_size: int = 10000) -> int:
    """Inserts rows into SQLite and automatically opens next shard DB when max size is reached."""
    if not rows:
        return 0

    inserted_total = 0
    shard_path = get_writable_shard_path()
    conn = _open_shard_conn(shard_path)

    try:
        for i in range(0, len(rows), batch_size):
            chunk = rows[i:i + batch_size]
            try:
                with conn:
                    conn.executemany(INSERT_SQL, chunk)
                inserted_total += len(chunk)
            except sqlite3.OperationalError:
                try:
                    conn.close()
                except Exception:
                    pass
                shard_path = get_writable_shard_path()
                conn = _open_shard_conn(shard_path)
                with conn:
                    conn.executemany(INSERT_SQL, chunk)
                inserted_total += len(chunk)

            try:
                if shard_path.stat().st_size >= MAX_DB_SIZE_BYTES and (i + batch_size) < len(rows):
                    conn.execute("PRAGMA wal_checkpoint(PASSIVE);")
                    conn.close()
                    shard_path = get_writable_shard_path()
                    conn = _open_shard_conn(shard_path)
            except Exception:
                pass
    finally:
        try:
            conn.close()
        except Exception:
            pass

    return inserted_total


def safe_import_to_sqlite(dest_file: Path, uploaded_by: str) -> Dict[str, Any]:
    """Safely converts & imports JSON / JSONL / concatenated JSON into SQLite with auto shard rotation."""
    try:
        rows = _collect_rows_from_file(dest_file, uploaded_by=uploaded_by)
        if rows:
            imported_cnt = _insert_rows_with_auto_rotation(rows)
            return {"ok": True, "imported": imported_cnt, "error": ""}
    except Exception:
        pass

    try:
        count = import_json_file_to_sqlite(dest_file, uploaded_by=uploaded_by)
        return {"ok": True, "imported": count, "error": ""}
    except Exception as e:
        return {"ok": False, "imported": 0, "error": str(e)}


def _row_to_clean_dict(row_obj: Any) -> Dict[str, Any]:
    d = dict(row_obj) if not isinstance(row_obj, dict) else dict(row_obj)
    d.pop("id", None)
    d.pop("part", None)
    d.pop("source", None)
    d.pop("uploaded_by", None)

    extra_raw = d.pop("extra_json", "")
    if extra_raw:
        try:
            extra_obj = json.loads(extra_raw) if isinstance(extra_raw, str) else extra_raw
            if isinstance(extra_obj, dict):
                for ek, ev in extra_obj.items():
                    if ek not in d and ev not in (None, ""):
                        d[ek] = ev
        except Exception:
            pass

    return {k: v for k, v in d.items() if v not in (None, "")}


def _query_shard_direct(
    db_file: Path,
    number: Optional[str] = None,
    name: Optional[str] = None,
    city: Optional[str] = None,
    pincode: Optional[str] = None,
    id_number: Optional[str] = None,
    part: Optional[str] = None,
    limit: int = 100,
) -> List[Dict[str, Any]]:
    clauses: List[str] = []
    params: List[Any] = []

    if number:
        digits = "".join(ch for ch in str(number) if ch.isdigit())
        if len(digits) == 12 and digits.startswith("91"):
            digits = digits[2:]
        target = digits or str(number).strip()
        clauses.append("(mobile LIKE ? OR alt_mobile LIKE ?)")
        params.extend([f"%{target}%", f"%{target}%"])

    if name:
        clauses.append("name LIKE ?")
        params.append(f"%{name.strip()}%")

    if city:
        clauses.append("(city LIKE ? OR alt_city LIKE ? OR address LIKE ?)")
        params.extend([f"%{city.strip()}%", f"%{city.strip()}%", f"%{city.strip()}%"])

    if pincode:
        clauses.append("(pincode = ? OR alt_pincode = ? OR address LIKE ?)")
        params.extend([pincode.strip(), pincode.strip(), f"%{pincode.strip()}%"])

    if id_number:
        clauses.append("(id_number LIKE ? OR poa_number LIKE ?)")
        params.extend([f"%{id_number.strip()}%", f"%{id_number.strip()}%"])

    if part:
        clauses.append("part LIKE ?")
        params.append(f"%{part.strip()}%")

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    sql = f"SELECT * FROM records {where_sql} LIMIT ?"
    params.append(limit)

    conn = sqlite3.connect(str(db_file), timeout=15.0)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(sql, params).fetchall()
        return [_row_to_clean_dict(r) for r in rows]
    finally:
        conn.close()


def query_all_sqlite_merged(
    number: Optional[str] = None,
    name: Optional[str] = None,
    city: Optional[str] = None,
    pincode: Optional[str] = None,
    id_number: Optional[str] = None,
    part: Optional[str] = None,
    limit: int = 100,
) -> List[Dict[str, Any]]:
    """Queries across all available SQLite DB shards without crashing if any shard has issues."""
    merged: List[Dict[str, Any]] = []
    seen_keys = set()

    def _add_records(recs: List[Dict[str, Any]]) -> None:
        for r in recs:
            clean = sanitize_record_output(r)
            sig = json.dumps(clean, sort_keys=True, ensure_ascii=False)
            if sig not in seen_keys:
                seen_keys.add(sig)
                merged.append(clean)
                if len(merged) >= limit:
                    break

    try:
        primary_rows = query_sqlite(
            mobile=number,
            name=name,
            city=city,
            pincode=pincode,
            id_number=id_number,
            part=part,
            limit=limit,
        )
        _add_records(primary_rows)
    except Exception:
        pass

    if len(merged) < limit:
        for db_file in get_all_sqlite_db_paths():
            if len(merged) >= limit:
                break
            try:
                shard_rows = _query_shard_direct(
                    db_file=db_file,
                    number=number,
                    name=name,
                    city=city,
                    pincode=pincode,
                    id_number=id_number,
                    part=part,
                    limit=limit - len(merged),
                )
                _add_records(shard_rows)
            except Exception:
                continue

    return merged[:limit]


def sanitize_record_output(row: Dict[str, Any]) -> Dict[str, Any]:
    """Ensure 'part', 'source', and 'uploaded_by' never appear in public JSON output."""
    cleaned = dict(row)
    cleaned.pop("part", None)
    cleaned.pop("source", None)
    cleaned.pop("uploaded_by", None)
    return cleaned


LOGIN_HTML = """<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>TREASURE ADMIN — Enterprise Sign In</title>
  <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.2/css/all.min.css" />
  <style>
    :root {
      --bg-outer: #0d0c0f;
      --card-bg: #141217;
      --card-border: #2f181c;
      --input-bg: #1c1920;
      --input-border: #6e2326;
      --text-main: #f5f5f7;
      --text-muted: #9b9598;
      --red-1: #e02424;
      --red-2: #9e1417;
      --glow: rgba(224, 36, 36, 0.28);
    }
    html[data-theme="light"] {
      --bg-outer: #f1f5f9;
      --card-bg: #ffffff;
      --card-border: #fecaca;
      --input-bg: #f8fafc;
      --input-border: #dc2626;
      --text-main: #0f172a;
      --text-muted: #64748b;
      --glow: rgba(220, 38, 38, 0.14);
    }
    * { box-sizing: border-box; margin: 0; padding: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; }
    body {
      min-height: 100dvh;
      background: radial-gradient(circle at 20% 20%, rgba(224,36,36,0.12), transparent 45%), var(--bg-outer);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 16px;
      color: var(--text-main);
    }
    .frame {
      position: relative;
      width: 100%;
      max-width: 420px;
      border-radius: 20px;
      overflow: hidden;
      background: radial-gradient(circle at 50% 14%, rgba(165, 22, 26, 0.34), var(--card-bg) 62%);
      border: 1px solid var(--card-border);
      box-shadow: 0 24px 60px rgba(0, 0, 0, 0.55);
      padding: 34px 24px 26px;
    }
    .theme-btn {
      position: absolute; top: 14px; right: 14px; width: 36px; height: 36px;
      border-radius: 50%; border: 1px solid rgba(150,150,150,0.2);
      background: rgba(150,150,150,0.08); color: var(--text-muted);
      display: grid; place-items: center; cursor: pointer;
    }
    .logo-wrap { display: flex; flex-direction: column; align-items: center; text-align: center; margin-bottom: 24px; }
    .logo-badge {
      width: 60px; height: 60px; border-radius: 16px;
      background: linear-gradient(145deg, var(--red-1), var(--red-2));
      box-shadow: 0 12px 28px var(--glow);
      display: grid; place-items: center; color: #fff; font-size: 24px; margin-bottom: 12px;
    }
    .title { font-size: 19px; font-weight: 800; letter-spacing: 0.9px; text-transform: uppercase; }
    .subtitle { font-size: 12px; color: var(--text-muted); margin-top: 4px; }
    .field { margin-bottom: 15px; }
    .label {
      display: flex; align-items: center; gap: 6px; font-size: 11px; font-weight: 700;
      letter-spacing: 0.9px; color: var(--text-muted); margin-bottom: 6px; text-transform: uppercase;
    }
    .input {
      width: 100%; height: 46px; border-radius: 11px; border: 1.5px solid var(--input-border);
      background: var(--input-bg); color: var(--text-main); padding: 0 14px; font-size: 14px; outline: none;
    }
    .input:focus { border-color: var(--red-1); box-shadow: 0 0 0 3px var(--glow); }
    .btn-signin {
      width: 100%; height: 46px; margin-top: 8px; border: none; border-radius: 11px;
      background: linear-gradient(90deg, var(--red-2), var(--red-1)); color: #fff;
      font-size: 13px; font-weight: 800; letter-spacing: 1px; text-transform: uppercase;
      cursor: pointer; display: flex; align-items: center; justify-content: center; gap: 8px;
      box-shadow: 0 10px 24px var(--glow);
    }
    .err {
      margin-top: 12px; padding: 10px 12px; border-radius: 10px;
      background: rgba(224, 36, 36, 0.14); border: 1px solid rgba(224, 36, 36, 0.4);
      color: #fca5a5; font-size: 12px; text-align: center;
    }
    .footer-note {
      margin-top: 22px; text-align: center; font-size: 11px; color: var(--text-muted); line-height: 1.7;
    }
    .footer-note a { color: #e02424; text-decoration: none; font-weight: 700; }
  </style>
</head>
<body>
  <div class="frame">
    <button class="theme-btn" type="button" onclick="toggleTheme()" title="Switch Theme">
      <i class="fa-solid fa-circle-half-stroke"></i>
    </button>
    <div class="logo-wrap">
      <div class="logo-badge"><i class="fa-solid fa-shield-halved"></i></div>
      <div class="title">TREASURE ADMIN</div>
      <div class="subtitle"><i class="fa-solid fa-lock"></i> Enterprise API &amp; SQLite Console</div>
    </div>
    <form method="post" action="/login">
      <div class="field">
        <label class="label" for="username"><i class="fa-solid fa-user"></i> USERNAME</label>
        <input class="input" id="username" name="username" type="text" placeholder="admin" required />
      </div>
      <div class="field">
        <label class="label" for="password"><i class="fa-solid fa-key"></i> PASSWORD</label>
        <input class="input" id="password" name="password" type="password" placeholder="........" required />
      </div>
      <button class="btn-signin" type="submit">
        <i class="fa-solid fa-right-to-bracket"></i>
        <span>SIGN IN</span>
      </button>
      __ERR_BLOCK__
    </form>
    <div class="footer-note">
      <div><i class="fa-solid fa-clock"></i> Protected Session &middot; Auto-expiry 1h</div>
      <div><i class="fa-brands fa-telegram"></i> Developer: <a href="https://t.me/zadosint" target="_blank">@zadosint</a> &middot; Paid API Available</div>
    </div>
  </div>
  <script>
    function toggleTheme() {
      const html = document.documentElement;
      const next = html.getAttribute("data-theme") === "dark" ? "light" : "dark";
      html.setAttribute("data-theme", next);
      localStorage.setItem("ta_theme", next);
    }
    const saved = localStorage.getItem("ta_theme");
    if (saved) document.documentElement.setAttribute("data-theme", saved);
  </script>
</body>
</html>
"""


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>TREASURE ADMIN — Pro Control Console</title>
  <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.2/css/all.min.css" />
  <style>
    :root {
      --bg: #0c0b0e;
      --panel: #151318;
      --panel-2: #1d1a21;
      --border: #2c242b;
      --accent: #e02424;
      --accent-soft: rgba(224, 36, 36, 0.14);
      --text: #f4f4f6;
      --muted: #9ca3af;
      --code-bg: #100e13;
    }
    html[data-theme="light"] {
      --bg: #f1f5f9;
      --panel: #ffffff;
      --panel-2: #f8fafc;
      --border: #e2e8f0;
      --accent: #dc2626;
      --accent-soft: rgba(220, 38, 38, 0.09);
      --text: #0f172a;
      --muted: #64748b;
      --code-bg: #f1f5f9;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; }
    body { background: var(--bg); color: var(--text); padding: 12px; }
    .wrap { max-width: 1200px; margin: 0 auto; }
    .topbar {
      display: flex; flex-wrap: wrap; gap: 10px; align-items: center; justify-content: space-between;
      background: var(--panel); border: 1px solid var(--border); border-radius: 16px; padding: 14px 16px; margin-bottom: 12px;
      box-shadow: 0 8px 24px rgba(0,0,0,0.18);
    }
    .notice {
      background: var(--accent-soft); border: 1px solid rgba(224, 36, 36, 0.45);
      color: var(--text); padding: 11px 14px; border-radius: 12px; font-size: 12px; margin-bottom: 12px;
      display: flex; align-items: center; gap: 8px; line-height: 1.5;
    }
    .brand { display: flex; align-items: center; gap: 12px; min-width: 0; }
    .brand-ico {
      width: 44px; height: 44px; flex-shrink: 0; border-radius: 12px;
      background: linear-gradient(135deg, #e02424, #991b1b);
      display: grid; place-items: center; color: #fff; font-size: 18px;
      box-shadow: 0 6px 18px rgba(224,36,36,0.3);
    }
    .dev-pill {
      display: inline-flex; align-items: center; gap: 6px; padding: 6px 12px; border-radius: 999px;
      background: var(--accent-soft); border: 1px solid rgba(224, 36, 36, 0.35);
      color: var(--accent); font-size: 11px; font-weight: 800; text-decoration: none;
    }
    .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin-bottom: 14px; }
    .stat {
      background: var(--panel); border: 1px solid var(--border); border-radius: 14px; padding: 14px;
      display: flex; align-items: center; justify-content: space-between;
    }
    .stat .k { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.7px; }
    .stat .v { font-size: 22px; font-weight: 800; margin-top: 4px; }
    .stat-ico {
      width: 38px; height: 38px; border-radius: 10px; background: var(--accent-soft);
      color: var(--accent); display: grid; place-items: center; font-size: 15px;
    }
    .tabs-bar {
      display: flex; gap: 8px; overflow-x: auto; padding: 6px;
      background: var(--panel); border: 1px solid var(--border); border-radius: 14px; margin-bottom: 14px;
      scrollbar-width: none;
    }
    .tabs-bar::-webkit-scrollbar { display: none; }
    .tab-btn {
      flex: 1; min-width: 130px; height: 40px; padding: 0 14px; border-radius: 10px; border: 1px solid transparent;
      background: transparent; color: var(--muted); font-size: 12px; font-weight: 700;
      cursor: pointer; display: inline-flex; align-items: center; justify-content: center; gap: 7px; white-space: nowrap;
      transition: all 0.15s ease;
    }
    .tab-btn.active {
      background: var(--accent); color: #fff; box-shadow: 0 6px 16px rgba(224, 36, 36, 0.28);
    }
    .tab-pane { display: none; }
    .tab-pane.active { display: block; }
    .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(310px, 1fr)); gap: 14px; margin-bottom: 14px; }
    .grid-3-form { display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: 10px; }
    .card { background: var(--panel); border: 1px solid var(--border); border-radius: 14px; padding: 16px; margin-bottom: 14px; }
    .card h3 { font-size: 13px; text-transform: uppercase; letter-spacing: 0.7px; margin-bottom: 12px; display: flex; align-items: center; gap: 8px; color: var(--accent); }
    label { display: flex; align-items: center; gap: 6px; font-size: 11px; color: var(--muted); margin: 10px 0 5px; text-transform: uppercase; font-weight: 600; }
    input, select, textarea {
      width: 100%; border-radius: 10px; border: 1px solid var(--border);
      background: var(--panel-2); color: var(--text); padding: 0 12px; font-size: 13px;
    }
    input, select { height: 40px; }
    input[type="file"] { padding: 8px; height: auto; }
    textarea { padding: 12px; min-height: 190px; resize: vertical; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; background: var(--code-bg); }
    .btn {
      min-height: 36px; padding: 0 12px; border-radius: 9px; border: 1px solid var(--border);
      background: var(--panel-2); color: var(--text); font-size: 12px; font-weight: 700;
      cursor: pointer; display: inline-flex; align-items: center; justify-content: center; gap: 6px; text-decoration: none;
    }
    .btn-red { background: var(--accent); border-color: var(--accent); color: #fff; margin-top: 12px; width: 100%; height: 42px; }
    .btn-sm { min-height: 32px; padding: 0 9px; font-size: 11px; }
    .key-box {
      background: var(--panel-2); border: 1px solid var(--border); border-radius: 12px;
      padding: 13px; margin-bottom: 10px;
    }
    .key-top { display: flex; flex-direction: column; gap: 10px; }
    .key-meta { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
    .ext-row {
      margin-top: 9px; padding-top: 9px; border-top: 1px solid var(--border);
      display: flex; flex-wrap: wrap; gap: 8px; align-items: center;
    }
    .ext-row input, .ext-row select { height: 32px; font-size: 11px; width: auto; min-width: 85px; flex: 1; }
    .url-strip {
      margin-top: 9px; padding: 9px 11px; border-radius: 9px;
      background: var(--code-bg); border: 1px dashed rgba(224,36,36,0.35);
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px;
    }
    .url-text { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; color: var(--accent); word-break: break-all; flex: 1; min-width: 180px; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 8px; }
    th, td { border-bottom: 1px solid var(--border); padding: 10px 8px; text-align: left; vertical-align: middle; }
    th { color: var(--muted); font-size: 10px; text-transform: uppercase; }
    .badge { padding: 3px 8px; border-radius: 999px; font-size: 10px; font-weight: 800; display: inline-flex; align-items: center; gap: 4px; }
    .b-ok { background: rgba(34,197,94,0.16); color: #22c55e; }
    .b-warn { background: rgba(245,158,11,0.16); color: #f59e0b; }
    .b-bad { background: rgba(239,68,68,0.18); color: #ef4444; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; word-break: break-all; }
    .actions { display: flex; flex-wrap: wrap; gap: 6px; }
    .toast {
      position: fixed; bottom: 16px; right: 16px; left: 16px; max-width: 420px; margin: 0 auto;
      background: var(--panel-2); border: 1px solid var(--accent); color: var(--text);
      padding: 11px 14px; border-radius: 10px; font-size: 12px; display: none; z-index: 99; text-align: center;
      box-shadow: 0 10px 30px rgba(0,0,0,0.4);
    }
    .footer-bar {
      margin-top: 8px; text-align: center; font-size: 12px; color: var(--muted); padding: 13px;
      background: var(--panel); border: 1px solid var(--border); border-radius: 14px; line-height: 1.6;
    }
    .footer-bar a { color: var(--accent); text-decoration: none; font-weight: 700; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="topbar">
      <div class="brand">
        <div class="brand-ico"><i class="fa-solid fa-database"></i></div>
        <div>
          <div style="font-weight:800;letter-spacing:0.6px;font-size:15px;">TREASURE ADMIN CONSOLE</div>
          <div style="font-size:12px;color:var(--muted);"><i class="fa-solid fa-user-check"></i> <b>__USER__</b> (__ROLE__) &middot; <i class="fa-solid fa-bolt"></i> Auto-Shard SQLite + GitHub DB/JSON Sync</div>
        </div>
      </div>
      <div class="actions">
        <a class="dev-pill" href="https://t.me/zadosint" target="_blank"><i class="fa-brands fa-telegram"></i> @zadosint &middot; Paid API</a>
        <button class="btn" type="button" onclick="toggleTheme()" title="Switch Dark/Light"><i class="fa-solid fa-circle-half-stroke"></i></button>
        <button class="btn" onclick="copyText(window.location.origin + '/num?key=YOUR_KEY&number=8373902398', 'Endpoint URL copied')">
          <i class="fa-solid fa-link"></i> Copy /num
        </button>
        <a class="btn" href="/logout"><i class="fa-solid fa-right-from-bracket"></i> Logout</a>
      </div>
    </div>

    __NOTICE_BLOCK__

    <div class="stats">
      <div class="stat"><div><div class="k">Shared DB Records</div><div class="v">__TOTAL_RECS__</div></div><div class="stat-ico"><i class="fa-solid fa-table-list"></i></div></div>
      <div class="stat"><div><div class="k">Owner Sources</div><div class="v">__TOTAL_SOURCES__</div></div><div class="stat-ico"><i class="fa-solid fa-file-zipper"></i></div></div>
      <div class="stat"><div><div class="k">Your Keys</div><div class="v">__TOTAL_KEYS__</div></div><div class="stat-ico"><i class="fa-solid fa-key"></i></div></div>
      <div class="stat"><div><div class="k">Sub-Admins</div><div class="v">__TOTAL_ADMINS__</div></div><div class="stat-ico"><i class="fa-solid fa-users-gear"></i></div></div>
    </div>

    <div class="tabs-bar" role="tablist">
      <button class="tab-btn active" data-tab="tab-keys" onclick="switchTab('tab-keys', this)"><i class="fa-solid fa-key"></i> API Keys &amp; Create</button>
      <button class="tab-btn" data-tab="tab-tester" onclick="switchTab('tab-tester', this)"><i class="fa-solid fa-vial"></i> Live /num Tester</button>
      <button class="tab-btn" data-tab="tab-db" onclick="switchTab('tab-db', this)"><i class="fa-solid fa-database"></i> Database &amp; Import</button>
      <button class="tab-btn" data-tab="tab-admins" onclick="switchTab('tab-admins', this)"><i class="fa-solid fa-user-shield"></i> Admins &amp; Sync</button>
    </div>

    <div id="tab-keys" class="tab-pane active">
      <div class="card">
        <h3><i class="fa-solid fa-plus-circle"></i> Generate API Key (Queries Owner Shared DB)</h3>
        <form method="post" action="/admin/keys/create">
          <div class="grid-2" style="margin-bottom:0;">
            <div>
              <label><i class="fa-solid fa-tag"></i> Custom API Key (blank = auto)</label>
              <input name="custom_key" placeholder="e.g. Freetesting1day" />
            </div>
            <div>
              <label><i class="fa-solid fa-id-badge"></i> Label / Holder Name</label>
              <input name="label" placeholder="Client or Bot Name" required />
            </div>
          </div>
          <div class="grid-3-form">
            <div>
              <label><i class="fa-solid fa-gauge-high"></i> Limit (0=∞)</label>
              <input name="limit" type="number" min="0" value="500" required />
            </div>
            <div>
              <label><i class="fa-solid fa-hourglass-half"></i> Expiry (0=∞)</label>
              <input name="exp_value" type="number" step="any" min="0" value="1" required />
            </div>
            <div>
              <label><i class="fa-solid fa-clock"></i> Unit</label>
              <select name="exp_unit">
                <option value="hours" selected>Hours</option>
                <option value="minutes">Minutes</option>
                <option value="days">Days</option>
                <option value="months">Months</option>
                <option value="years">Years</option>
                <option value="never">Never</option>
              </select>
            </div>
          </div>
          <button class="btn btn-red" type="submit"><i class="fa-solid fa-bolt"></i> Generate Key &amp; Start-to-End URL</button>
        </form>
      </div>

      <div class="card">
        <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:10px;margin-bottom:10px;">
          <h3 style="margin-bottom:0;"><i class="fa-solid fa-shield"></i> __KEYS_SECTION_TITLE__</h3>
          <input id="keyFilter" type="text" placeholder="Filter by key or label..." oninput="filterKeys()" style="max-width:260px;height:36px;" />
        </div>
        <div class="actions" style="margin-bottom:12px;">
          <form method="post" action="/admin/keys/bulk" class="actions">
            <button class="btn btn-sm" name="bulk_action" value="stop_all"><i class="fa-solid fa-stop"></i> Stop All</button>
            <button class="btn btn-sm" name="bulk_action" value="start_all"><i class="fa-solid fa-play"></i> Start All</button>
            <button class="btn btn-sm" name="bulk_action" value="freeze_all"><i class="fa-solid fa-snowflake"></i> Freeze All</button>
            <button class="btn btn-sm" name="bulk_action" value="unfreeze_all"><i class="fa-solid fa-sun"></i> Unfreeze All</button>
            <button class="btn btn-sm" name="bulk_action" value="reset_all"><i class="fa-solid fa-rotate-left"></i> Reset Usage</button>
            <button class="btn btn-sm" name="bulk_action" value="extend_all_24h"><i class="fa-solid fa-clock-rotate-left"></i> +24h All</button>
          </form>
        </div>
        <div id="keysContainer">__KEYS_CARDS__</div>
      </div>
    </div>

    <div id="tab-tester" class="tab-pane">
      <div class="card">
        <h3><i class="fa-solid fa-vial"></i> Live /num Endpoint Tester (Deduplicated Clean JSON)</h3>
        <div class="grid-3-form">
          <div>
            <label><i class="fa-solid fa-key"></i> API Key</label>
            <input id="testKey" placeholder="Enter or click Test on any key" />
          </div>
          <div>
            <label><i class="fa-solid fa-phone"></i> Number / Alt Phone</label>
            <input id="testNumber" placeholder="8373902398 or 8207290862" />
          </div>
          <div>
            <label><i class="fa-solid fa-magnifying-glass"></i> Name / City / Pincode / ID</label>
            <input id="testExtra" placeholder="India Mart, Delhi, 110002..." />
          </div>
          <div style="display:flex;align-items:flex-end;">
            <button class="btn btn-red" type="button" style="margin-top:0;height:40px;" onclick="runLiveTest()">
              <i class="fa-solid fa-play"></i> Run Lookup
            </button>
          </div>
        </div>
        <div style="display:flex;justify-content:space-between;align-items:center;margin-top:10px;">
          <label style="margin:0;"><i class="fa-solid fa-code"></i> JSON Response Output (Unique Records Only — No part/source)</label>
          <button class="btn btn-sm" type="button" onclick="copyText(document.getElementById('testOutput').value, 'JSON response copied')"><i class="fa-solid fa-copy"></i> Copy JSON</button>
        </div>
        <textarea id="testOutput" style="margin-top:6px;" readonly placeholder="Response will appear here..."></textarea>
      </div>
    </div>

    <div id="tab-db" class="tab-pane">
      __OWNER_UPLOAD_BLOCK__
      __OWNER_SOURCES_PANEL__
    </div>

    <div id="tab-admins" class="tab-pane">
      __OWNER_ADMIN_CREATE_BLOCK__
      __ADMINS_PANEL_BLOCK__
    </div>

    <div class="footer-bar">
      <i class="fa-brands fa-telegram"></i> Developer: <a href="https://t.me/zadosint" target="_blank">@zadosint</a> &middot; Paid API Also Available on Telegram <a href="https://t.me/zadosint" target="_blank">@zadosint</a>
    </div>
  </div>

  <div class="toast" id="toast"></div>
  <script>
    function toggleTheme() {
      const html = document.documentElement;
      const next = html.getAttribute("data-theme") === "dark" ? "light" : "dark";
      html.setAttribute("data-theme", next);
      localStorage.setItem("ta_theme", next);
    }
    const savedTheme = localStorage.getItem("ta_theme");
    if (savedTheme) document.documentElement.setAttribute("data-theme", savedTheme);

    function switchTab(tabId, btnEl) {
      document.querySelectorAll(".tab-pane").forEach(p => p.classList.remove("active"));
      document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
      const pane = document.getElementById(tabId);
      if (pane) pane.classList.add("active");
      if (btnEl) btnEl.classList.add("active");
      localStorage.setItem("ta_active_tab", tabId);
    }
    const savedTab = localStorage.getItem("ta_active_tab");
    if (savedTab && document.getElementById(savedTab)) {
      const matchingBtn = document.querySelector(`.tab-btn[data-tab="${savedTab}"]`);
      switchTab(savedTab, matchingBtn);
    }

    function copyText(text, msg) {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(() => showToast(msg || "Copied!")).catch(() => fallbackCopy(text, msg));
      } else {
        fallbackCopy(text, msg);
      }
    }
    function fallbackCopy(text, msg) {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
      showToast(msg || "Copied!");
    }
    function shareUrl(fullUrl) {
      if (navigator.share) {
        navigator.share({ title: "Num Lookup API Endpoint", url: fullUrl }).catch(() => {});
      } else {
        copyText(fullUrl, "Share unsupported — URL copied!");
      }
    }
    function useInTester(keyVal) {
      document.getElementById("testKey").value = keyVal;
      const testerBtn = document.querySelector('.tab-btn[data-tab="tab-tester"]');
      switchTab("tab-tester", testerBtn);
      showToast("Key loaded into /num Tester");
    }
    function filterKeys() {
      const q = (document.getElementById("keyFilter").value || "").toLowerCase();
      document.querySelectorAll("#keysContainer .key-box").forEach(el => {
        el.style.display = el.textContent.toLowerCase().includes(q) ? "" : "none";
      });
    }
    async function runLiveTest() {
      const k = encodeURIComponent(document.getElementById("testKey").value.trim());
      const n = encodeURIComponent(document.getElementById("testNumber").value.trim());
      const ex = document.getElementById("testExtra").value.trim();
      const out = document.getElementById("testOutput");
      if (!k) { out.value = "Please enter an API key first."; return; }
      let qs = `key=${k}`;
      if (n) qs += `&number=${n}`;
      if (ex) {
        if (/^\d{6}$/.test(ex)) qs += `&pincode=${encodeURIComponent(ex)}`;
        else if (/^\d{10,}$/.test(ex)) qs += `&id=${encodeURIComponent(ex)}`;
        else qs += `&name=${encodeURIComponent(ex)}&city=${encodeURIComponent(ex)}`;
      }
      out.value = "Requesting /num ...";
      try {
        const res = await fetch(`/num?${qs}`);
        const data = await res.json();
        out.value = JSON.stringify(data, null, 2);
      } catch (err) {
        out.value = "Error: " + err.message;
      }
    }
    function showToast(msg) {
      const t = document.getElementById("toast");
      t.textContent = msg;
      t.style.display = "block";
      setTimeout(() => { t.style.display = "none"; }, 2400);
    }
  </script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def login_page(request: Request, err: Optional[str] = None):
    st = load_state()
    if get_session(request, st):
        return RedirectResponse("/dashboard", status_code=302)
    err_html = f'<div class="err"><i class="fa-solid fa-triangle-exclamation"></i> {html.escape(err)}</div>' if err else ""
    return LOGIN_HTML.replace("__ERR_BLOCK__", err_html)


@app.post("/login")
def login_submit(username: str = Form(...), password: str = Form(...)):
    st = load_state()
    user_info = verify_credentials(username, password, st)
    if not user_info:
        return RedirectResponse("/?err=Invalid+username+password+or+account+locked", status_code=302)
    token = secrets.token_urlsafe(32)
    SESSIONS[token] = {
        "username": user_info["username"],
        "role": user_info["role"],
        "exp": time.time() + SESSION_TTL,
    }
    resp = RedirectResponse("/dashboard", status_code=302)
    resp.set_cookie("ta_session", token, max_age=SESSION_TTL, httponly=True, samesite="lax")
    return resp


@app.get("/logout")
def logout(request: Request):
    token = request.cookies.get("ta_session")
    if token:
        SESSIONS.pop(token, None)
    resp = RedirectResponse("/", status_code=302)
    resp.delete_cookie("ta_session")
    return resp


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request):
    st = load_state()
    sess = get_session(request, st)
    if not sess:
        return RedirectResponse("/", status_code=302)

    is_owner = sess["role"] == "owner"
    all_keys = st.get("keys", {})
    visible_keys = {
        k: info for k, info in all_keys.items() if can_manage_key(sess, info)
    }

    sources = list_sqlite_sources()
    admins_dict = st.get("admins", {})
    stats = get_combined_db_stats()
    notice_text = pop_notice()

    notice_html = (
        f'<div class="notice"><i class="fa-solid fa-circle-info"></i><span>{html.escape(notice_text)}</span></div>'
        if notice_text
        else ""
    )

    if is_owner:
        gh_status = (
            f"Connected to <code>{html.escape(GITHUB_REPO)}</code> (DB: <code>{html.escape(GITHUB_DB_PATH)}</code>, JSON dir: <code>{html.escape(GITHUB_JSON_DIR or '.')}</code> @ <code>{html.escape(GITHUB_BRANCH)}</code>)"
            if (GITHUB_TOKEN and GITHUB_REPO)
            else "Set <code>GITHUB_TOKEN</code> &amp; <code>GITHUB_REPO</code> in env/.env to push ONLY .db shards &amp; .json files to GitHub"
        )
        owner_upload_html = f"""
        <div class="card">
          <h3><i class="fa-solid fa-file-import"></i> Owner DB Upload → Auto-Shard SQLite + Direct GitHub (.db &amp; .json Only)</h3>
          <form method="post" action="/admin/db/upload" enctype="multipart/form-data">
            <label><i class="fa-solid fa-folder-open"></i> Select JSON / JSONL File(s)</label>
            <input name="files" type="file" accept=".json,.jsonl,application/json" multiple required />
            <div style="margin-top:8px;font-size:11px;color:var(--muted);line-height:1.6;">
              <i class="fa-solid fa-circle-check"></i> Auto-rotates at <b>{MAX_DB_SIZE_MB:g} MB</b> per DB shard (<code>data.db</code> → <code>data_part2.db</code>...), reads all shards automatically, &amp; pushes ONLY <code>.db</code> + <code>.json</code>/<code>.jsonl</code> to GitHub: {gh_status}.<br/>
              <i class="fa-solid fa-circle-check"></i> Supports Telecom CAF schema (<code>Telephone Number</code>, <code>Name of the Subsciber</code>, <code>Alternate Phone No</code>, <code>Service Provider</code>, <code>Circle</code>, <code>IMSI No</code>, etc.), concatenated/multi-line JSON objects, 2-record Key-Value JSON, and Standard JSON/JSONL.
            </div>
            <button class="btn btn-red" type="submit"><i class="fa-brands fa-github"></i> Convert to DB &amp; Push .db/.json to GitHub</button>
          </form>
        </div>
        """
        owner_admin_create_html = """
        <div class="card">
          <h3><i class="fa-solid fa-user-plus"></i> Create Isolated Sub-Admin (Owner Only)</h3>
          <form method="post" action="/admin/users/create">
            <div class="grid-2" style="margin-bottom:0;">
              <div><label><i class="fa-solid fa-user"></i> Username</label><input name="new_user" required /></div>
              <div><label><i class="fa-solid fa-lock"></i> Password</label><input name="new_pass" type="password" required /></div>
            </div>
            <button class="btn btn-red" type="submit"><i class="fa-solid fa-user-check"></i> Add Sub-Admin</button>
          </form>
        </div>
        """
    else:
        owner_upload_html = """
        <div class="card">
          <h3><i class="fa-solid fa-database"></i> Shared Owner SQLite Database</h3>
          <p style="font-size:12px;color:var(--muted);line-height:1.7;">
            <i class="fa-solid fa-circle-check"></i> Your API keys automatically query the <b>Owner's SQLite database</b> across all imported schemas and shards.<br/>
            <i class="fa-solid fa-lock"></i> Database file upload and deletion are restricted to the Owner.
          </p>
        </div>
        """
        owner_admin_create_html = ""

    base_url = str(request.base_url).rstrip("/")
    keys_cards = []
    now = time.time()

    for k, info in visible_keys.items():
        exp_ts = info.get("exp")
        is_exp = exp_ts is not None and now > float(exp_ts)
        exp_str = "Never" if exp_ts is None else ("Expired" if is_exp else time.strftime("%d %b %Y %H:%M", time.localtime(float(exp_ts))))

        locked_by_owner = bool(
            info.get("admin_removed")
            or info.get("admin_banned")
            or info.get("admin_frozen")
            or info.get("admin_stopped")
            or info.get("admin_disabled")
        )

        if info.get("admin_removed") or info.get("admin_banned") or info.get("banned"):
            badge = '<span class="badge b-bad"><i class="fa-solid fa-ban"></i> BANNED</span>'
        elif info.get("admin_stopped") or info.get("stopped"):
            badge = '<span class="badge b-warn"><i class="fa-solid fa-stop"></i> STOPPED</span>'
        elif info.get("admin_frozen") or info.get("frozen"):
            badge = '<span class="badge b-warn"><i class="fa-solid fa-snowflake"></i> FROZEN</span>'
        elif is_exp:
            badge = '<span class="badge b-bad"><i class="fa-solid fa-hourglass-end"></i> EXPIRED</span>'
        else:
            badge = '<span class="badge b-ok"><i class="fa-solid fa-circle-check"></i> ACTIVE</span>'

        creator_badge = ""
        if is_owner:
            creator_name = html.escape(str(info.get("created_by") or OWNER_USER))
            creator_badge = f" &middot; <span style='font-size:11px;color:var(--accent);'><i class='fa-solid fa-user-tie'></i> <b>{creator_name}</b></span>"

        lock_note = ""
        if locked_by_owner and not is_owner:
            lock_note = " &middot; <span style='font-size:11px;color:var(--accent);'><i class='fa-solid fa-lock'></i> Locked by Owner</span>"

        full_endpoint = f"{base_url}/num?key={k}&number=8373902398"
        stop_label = "Start" if info.get("stopped") else "Stop"
        stop_icon = "fa-play" if info.get("stopped") else "fa-stop"
        safe_k_html = html.escape(k)
        safe_k_js = k.replace("\\", "\\\\").replace("'", "\\'")
        safe_url_js = full_endpoint.replace("\\", "\\\\").replace("'", "\\'")

        keys_cards.append(
            f"<div class='key-box'>"
            f"<div class='key-top'>"
            f"<div class='key-meta'>"
            f"<span class='mono' style='font-size:13px;font-weight:800;'><i class='fa-solid fa-key'></i> {safe_k_html}</span>"
            f"<span style='color:var(--muted);font-size:12px;'><i class='fa-solid fa-tag'></i> {html.escape(str(info.get('label', '-')))}</span>"
            f"<span style='font-size:12px;'><i class='fa-solid fa-chart-simple'></i> <b>{info.get('used', 0)}/{info.get('limit', 0) or '∞'}</b></span>"
            f"<span style='font-size:12px;'><i class='fa-solid fa-clock'></i> <b>{exp_str}</b></span>"
            f"{creator_badge} {badge}{lock_note}"
            f"</div>"
            f"<form method='post' action='/admin/keys/action' class='actions'>"
            f"<input type='hidden' name='api_key' value='{safe_k_html}'/>"
            f"<button class='btn btn-sm' name='action' value='toggle_stop'><i class='fa-solid {stop_icon}'></i> {stop_label}</button>"
            f"<button class='btn btn-sm' name='action' value='toggle_freeze'><i class='fa-solid fa-snowflake'></i> Freeze</button>"
            f"<button class='btn btn-sm' name='action' value='toggle_ban'><i class='fa-solid fa-ban'></i> Ban</button>"
            f"<button class='btn btn-sm' name='action' value='extend_24h'><i class='fa-solid fa-clock-rotate-left'></i> +24h</button>"
            f"<button class='btn btn-sm' name='action' value='reset_usage'><i class='fa-solid fa-rotate-left'></i> Reset</button>"
            f"<button class='btn btn-sm' name='action' value='delete' onclick=\"return confirm('Delete/Remove key {safe_k_js}?')\"><i class='fa-solid fa-trash'></i> Delete</button>"
            f"</form>"
            f"</div>"
            f"<form method='post' action='/admin/keys/extend' class='ext-row'>"
            f"<input type='hidden' name='api_key' value='{safe_k_html}'/>"
            f"<span style='font-size:11px;color:var(--muted);'><i class='fa-solid fa-calendar-plus'></i> Custom Extend:</span>"
            f"<input name='add_value' type='number' step='any' min='0' value='1' required />"
            f"<select name='add_unit'>"
            f"<option value='minutes'>Minutes</option>"
            f"<option value='hours' selected>Hours</option>"
            f"<option value='days'>Days</option>"
            f"<option value='months'>Months</option>"
            f"<option value='years'>Years</option>"
            f"<option value='never'>Never</option>"
            f"</select>"
            f"<button class='btn btn-sm' type='submit'><i class='fa-solid fa-check'></i> Apply</button>"
            f"</form>"
            f"<div class='url-strip'>"
            f"<span class='url-text'><i class='fa-solid fa-globe'></i> {html.escape(full_endpoint)}</span>"
            f"<div class='actions'>"
            f"<button class='btn btn-sm' onclick=\"useInTester('{safe_k_js}')\"><i class='fa-solid fa-vial'></i> Test</button>"
            f"<button class='btn btn-sm' onclick=\"copyText('{safe_url_js}', 'Start-to-end API URL copied')\"><i class='fa-solid fa-copy'></i> Copy</button>"
            f"<button class='btn btn-sm' onclick=\"shareUrl('{safe_url_js}')\"><i class='fa-solid fa-share-nodes'></i> Share</button>"
            f"</div></div></div>"
        )

    if is_owner:
        sources_rows = [
            f"<tr><td class='mono'><i class='fa-solid fa-file-code'></i> {html.escape(src['source'])}</td>"
            f"<td><span class='badge b-ok'>{html.escape(src['uploaded_by'])}</span></td>"
            f"<td>{src['count']}</td><td>"
            f"<form method='post' action='/admin/db/delete' style='display:inline;'>"
            f"<input type='hidden' name='source' value='{html.escape(src['source'])}'/>"
            f"<button class='btn btn-sm' type='submit'><i class='fa-solid fa-trash'></i> Delete</button>"
            f"</form></td></tr>"
            for src in sources
        ]
        sources_panel = (
            "<div class='card'>"
            "<h3><i class='fa-solid fa-table'></i> Owner SQLite Indexed Sources</h3>"
            "<div style='overflow-x:auto;'><table><thead><tr><th>Source</th><th>By</th><th>Rows</th><th>Action</th></tr></thead>"
            f"<tbody>{''.join(sources_rows) or '<tr><td colspan=\"4\">No records imported yet</td></tr>'}</tbody></table></div>"
            "</div>"
        )
    else:
        sources_panel = ""

    if is_owner:
        admins_rows = []
        for uname, ainfo in admins_dict.items():
            if ainfo.get("banned"):
                st_badge = '<span class="badge b-bad"><i class="fa-solid fa-ban"></i> BANNED</span>'
            elif ainfo.get("stopped"):
                st_badge = '<span class="badge b-warn"><i class="fa-solid fa-stop"></i> STOPPED</span>'
            elif ainfo.get("frozen"):
                st_badge = '<span class="badge b-warn"><i class="fa-solid fa-snowflake"></i> FROZEN</span>'
            elif not ainfo.get("active", True):
                st_badge = '<span class="badge b-bad"><i class="fa-solid fa-power-off"></i> DISABLED</span>'
            else:
                st_badge = '<span class="badge b-ok"><i class="fa-solid fa-circle-check"></i> ACTIVE</span>'

            safe_u = html.escape(uname)
            admins_rows.append(
                f"<tr><td><i class='fa-solid fa-user-shield'></i> {safe_u}</td><td>{st_badge}</td><td>"
                f"<form method='post' action='/admin/users/status' class='actions'>"
                f"<input type='hidden' name='username' value='{safe_u}'/>"
                f"<button class='btn btn-sm' name='u_action' value='stop' title='Stop Admin &amp; APIs'><i class='fa-solid fa-stop'></i> Stop</button>"
                f"<button class='btn btn-sm' name='u_action' value='freeze' title='Freeze Admin &amp; APIs'><i class='fa-solid fa-snowflake'></i> Freeze</button>"
                f"<button class='btn btn-sm' name='u_action' value='ban' title='Ban Admin &amp; APIs'><i class='fa-solid fa-ban'></i> Ban</button>"
                f"<button class='btn btn-sm' name='u_action' value='enable' title='Restore Active Admin &amp; APIs'><i class='fa-solid fa-circle-check'></i> Active</button>"
                f"<button class='btn btn-sm' name='u_action' value='remove' title='Remove/Delete Admin &amp; APIs' onclick=\"return confirm('Remove admin {safe_u} and sync ban to all their APIs?')\"><i class='fa-solid fa-trash'></i> Remove</button>"
                f"</form></td></tr>"
            )
        admins_panel = (
            "<div class='card'>"
            "<h3><i class='fa-solid fa-user-shield'></i> Sub-Admins (Instant API Sync Control)</h3>"
            "<div style='overflow-x:auto;'><table><thead><tr><th>Username</th><th>Status</th><th>Synced Actions</th></tr></thead>"
            f"<tbody>{''.join(admins_rows) or '<tr><td colspan=\"3\">No sub-admins created yet</td></tr>'}</tbody></table></div>"
            "</div>"
        )
        keys_title = "All API Keys (Owner View)"
    else:
        admins_panel = (
            "<div class='card'>"
            "<h3><i class='fa-solid fa-shield-halved'></i> Sub-Admin Isolation &amp; Hierarchy</h3>"
            "<p style='font-size:12px;color:var(--muted);line-height:1.7;'>"
            "<i class='fa-solid fa-check'></i> You can generate and control your own API keys on the Owner's shared database.<br/>"
            "<i class='fa-solid fa-eye-slash'></i> Other admins cannot view or modify your API keys.<br/>"
            "<i class='fa-solid fa-lock'></i> Only the Owner can add/remove admins or manage database files."
            "</p></div>"
        )
        keys_title = "Your API Keys (Private Workspace)"

    return (
        DASHBOARD_HTML
        .replace("__USER__", html.escape(sess["username"]))
        .replace("__ROLE__", sess["role"].upper())
        .replace("__NOTICE_BLOCK__", notice_html)
        .replace("__TOTAL_RECS__", str(stats["total_records"]))
        .replace("__TOTAL_SOURCES__", str(len(sources)))
        .replace("__TOTAL_KEYS__", str(len(visible_keys)))
        .replace("__TOTAL_ADMINS__", str(len(admins_dict)) if is_owner else "Private")
        .replace("__KEYS_SECTION_TITLE__", keys_title)
        .replace("__KEYS_CARDS__", "".join(keys_cards) or "<div style='color:var(--muted);font-size:13px;'><i class='fa-solid fa-circle-info'></i> No API keys in your workspace yet.</div>")
        .replace("__OWNER_UPLOAD_BLOCK__", owner_upload_html)
        .replace("__OWNER_SOURCES_PANEL__", sources_panel)
        .replace("__OWNER_ADMIN_CREATE_BLOCK__", owner_admin_create_html)
        .replace("__ADMINS_PANEL_BLOCK__", admins_panel)
    )


@app.post("/admin/keys/create")
def create_key(
    request: Request,
    custom_key: str = Form(""),
    label: str = Form(...),
    limit: int = Form(0),
    exp_value: float = Form(0),
    exp_unit: str = Form("hours"),
):
    st = load_state()
    sess = get_session(request, st)
    if not sess:
        return RedirectResponse("/", status_code=302)

    key_str = custom_key.strip() or f"KEY-{secrets.token_hex(6).upper()}"
    if key_str in st.get("keys", {}):
        set_notice(f"Key '{key_str}' already exists. Choose a different custom key.")
        return RedirectResponse("/dashboard", status_code=302)

    exp_ts = compute_expiry_timestamp(exp_value, exp_unit)
    st["keys"][key_str] = {
        "label": label.strip(),
        "limit": max(0, int(limit)),
        "used": 0,
        "exp": exp_ts,
        "stopped": False,
        "frozen": False,
        "banned": False,
        "admin_stopped": False,
        "admin_frozen": False,
        "admin_banned": False,
        "admin_disabled": False,
        "admin_removed": False,
        "created_by": sess["username"],
    }
    st["last_notice"] = f"Key '{key_str}' created on Owner DB. Start-to-end URL is ready below your key."
    save_state(st)
    return RedirectResponse("/dashboard", status_code=302)


@app.post("/admin/keys/extend")
def extend_key_expiry(
    request: Request,
    api_key: str = Form(...),
    add_value: float = Form(1),
    add_unit: str = Form("hours"),
):
    st = load_state()
    sess = get_session(request, st)
    if not sess:
        return RedirectResponse("/", status_code=302)

    item = st.get("keys", {}).get(api_key)
    if not item or not can_manage_key(sess, item):
        set_notice("Permission denied for that API key.")
        return RedirectResponse("/dashboard", status_code=302)

    if sess["role"] != "owner" and (
        item.get("admin_removed") or item.get("admin_banned") or item.get("admin_frozen") or item.get("admin_stopped") or item.get("admin_disabled")
    ):
        set_notice("Key is locked by owner admin policy; sub-admin cannot modify it.")
        return RedirectResponse("/dashboard", status_code=302)

    item["exp"] = extend_expiry_timestamp(item.get("exp"), add_value, add_unit)
    st["last_notice"] = f"Updated expiry for key '{api_key}' (+{add_value} {add_unit})."
    save_state(st)
    return RedirectResponse("/dashboard", status_code=302)


@app.post("/admin/keys/action")
def key_action(request: Request, api_key: str = Form(...), action: str = Form(...)):
    st = load_state()
    sess = get_session(request, st)
    if not sess:
        return RedirectResponse("/", status_code=302)

    item = st.get("keys", {}).get(api_key)
    if not item or not can_manage_key(sess, item):
        set_notice("Permission denied for that API key.")
        return RedirectResponse("/dashboard", status_code=302)

    is_owner = sess["role"] == "owner"
    if not is_owner and (item.get("admin_removed") or item.get("admin_disabled")):
        set_notice("Key is locked because your admin account was restricted by owner.")
        return RedirectResponse("/dashboard", status_code=302)

    if action == "toggle_stop":
        if not is_owner and item.get("admin_stopped"):
            set_notice("Key is stopped by owner policy; sub-admin cannot start it.")
            return RedirectResponse("/dashboard", status_code=302)
        item["stopped"] = not item.get("stopped", False)
        if is_owner:
            item["admin_stopped"] = item["stopped"]
        st["last_notice"] = f"Key '{api_key}' {'stopped' if item['stopped'] else 'started'}."
    elif action == "toggle_freeze":
        if not is_owner and item.get("admin_frozen"):
            set_notice("Key is frozen by owner policy; sub-admin cannot unfreeze it.")
            return RedirectResponse("/dashboard", status_code=302)
        item["frozen"] = not item.get("frozen", False)
        if is_owner:
            item["admin_frozen"] = item["frozen"]
        st["last_notice"] = f"Key '{api_key}' {'frozen' if item['frozen'] else 'unfrozen'}."
    elif action == "toggle_ban":
        if not is_owner and item.get("admin_banned"):
            set_notice("Key is banned by owner policy; sub-admin cannot unban it.")
            return RedirectResponse("/dashboard", status_code=302)
        item["banned"] = not item.get("banned", False)
        if is_owner:
            item["admin_banned"] = item["banned"]
        st["last_notice"] = f"Key '{api_key}' {'banned' if item['banned'] else 'unbanned'}."
    elif action == "extend_24h":
        base_ts = max(time.time(), float(item["exp"])) if item.get("exp") else time.time()
        item["exp"] = base_ts + 86400.0
        st["last_notice"] = f"Key '{api_key}' extended by +24 hours."
    elif action == "reset_usage":
        item["used"] = 0
        st["last_notice"] = f"Key '{api_key}' usage reset to 0."
    elif action == "delete":
        st["keys"].pop(api_key, None)
        st["last_notice"] = f"Key '{api_key}' deleted."

    save_state(st)
    return RedirectResponse("/dashboard", status_code=302)


@app.post("/admin/keys/bulk")
def bulk_key_action(request: Request, bulk_action: str = Form(...)):
    st = load_state()
    sess = get_session(request, st)
    if not sess:
        return RedirectResponse("/", status_code=302)

    is_owner = sess["role"] == "owner"
    affected = 0
    for _, info in st.get("keys", {}).items():
        if not can_manage_key(sess, info):
            continue
        if bulk_action == "stop_all":
            info["stopped"] = True
            if is_owner:
                info["admin_stopped"] = True
            affected += 1
        elif bulk_action == "start_all":
            if is_owner or not info.get("admin_stopped"):
                info["stopped"] = False
                affected += 1
        elif bulk_action == "freeze_all":
            info["frozen"] = True
            if is_owner:
                info["admin_frozen"] = True
            affected += 1
        elif bulk_action == "unfreeze_all":
            if is_owner or not info.get("admin_frozen"):
                info["frozen"] = False
                affected += 1
        elif bulk_action == "reset_all":
            info["used"] = 0
            affected += 1
        elif bulk_action == "extend_all_24h":
            if is_owner or not (
                info.get("admin_removed") or info.get("admin_banned") or info.get("admin_frozen") or info.get("admin_stopped") or info.get("admin_disabled")
            ):
                base_ts = max(time.time(), float(info["exp"])) if info.get("exp") else time.time()
                info["exp"] = base_ts + 86400.0
                affected += 1

    st["last_notice"] = f"Bulk action '{bulk_action}' applied to {affected} key(s)."
    save_state(st)
    return RedirectResponse("/dashboard", status_code=302)


@app.post("/admin/db/upload")
async def upload_db(request: Request, files: List[UploadFile] = File(...)):
    st = load_state()
    sess = get_session(request, st)
    if not sess:
        return RedirectResponse("/", status_code=302)
    if sess["role"] != "owner":
        raise HTTPException(status_code=403, detail="Only owner can upload database files")

    imported_total = 0
    errors: List[str] = []
    uploaded_names: List[str] = []
    saved_json_files: List[Path] = []
    uploader = sess["username"]

    for uf in files or []:
        safe_name = Path(uf.filename or f"upload_{int(time.time())}.json").name
        uploaded_names.append(safe_name)
        dest = UPLOAD_DIR / safe_name
        try:
            with open(dest, "wb") as out_f:
                while True:
                    chunk = await uf.read(1024 * 1024)
                    if not chunk:
                        break
                    out_f.write(chunk)
            if dest.suffix.lower() in {".json", ".jsonl"}:
                saved_json_files.append(dest)
            res = safe_import_to_sqlite(dest, uploaded_by=uploader)
            if res["ok"]:
                imported_total += int(res["imported"])
                if res["error"]:
                    errors.append(f"{safe_name}: {res['error']}")
            else:
                errors.append(f"{safe_name}: {res['error']}")
        except Exception as exc:
            errors.append(f"{safe_name}: {exc}")

    try:
        gh_msg = sync_data_and_json_to_github(
            uploaded_json_files=saved_json_files,
            label=f"Sync {len(uploaded_names)} file(s) (+{imported_total} rows)",
        )
    except Exception as gh_exc:
        gh_msg = f"GitHub sync note: {gh_exc}"

    shard_names = ", ".join(p.name for p in get_all_sqlite_db_paths()) or "data.db"
    msg = f"Imported {imported_total} records across shards [{shard_names}]. {gh_msg}."
    if errors:
        msg += " Notes: " + " | ".join(errors)
    set_notice(msg)
    return RedirectResponse("/dashboard", status_code=302)


@app.post("/admin/db/delete")
def delete_db(request: Request, source: str = Form(...)):
    st = load_state()
    sess = get_session(request, st)
    if not sess:
        return RedirectResponse("/", status_code=302)
    if sess["role"] != "owner":
        raise HTTPException(status_code=403, detail="Only owner can delete database sources")

    delete_sqlite_source(source)
    try:
        gh_msg = sync_data_and_json_to_github(label=f"Delete source {source}")
    except Exception as gh_exc:
        gh_msg = f"GitHub sync note: {gh_exc}"
    set_notice(f"Deleted SQLite records for source '{source}'. {gh_msg}.")
    return RedirectResponse("/dashboard", status_code=302)


@app.post("/admin/users/create")
def create_subadmin(request: Request, new_user: str = Form(...), new_pass: str = Form(...)):
    st = load_state()
    sess = get_session(request, st)
    if not sess or sess["role"] != "owner":
        raise HTTPException(status_code=403, detail="Owner permission required")

    u = new_user.strip()
    if u and u != OWNER_USER:
        st["admins"][u] = {
            "password_hash": hash_password(new_pass),
            "active": True,
            "banned": False,
            "frozen": False,
            "stopped": False,
            "created_at": int(time.time()),
        }
        st["last_notice"] = f"Isolated sub-admin '{u}' created."
        save_state(st)
    return RedirectResponse("/dashboard", status_code=302)


@app.post("/admin/users/status")
def update_subadmin_status(
    request: Request,
    username: str = Form(...),
    u_action: str = Form(...),
):
    st = load_state()
    sess = get_session(request, st)
    if not sess or sess["role"] != "owner":
        raise HTTPException(status_code=403, detail="Owner permission required")

    adm = st.get("admins", {}).get(username)
    if not adm:
        set_notice(f"Sub-admin '{username}' not found.")
        return RedirectResponse("/dashboard", status_code=302)

    if u_action == "stop":
        adm["stopped"] = True
        synced = sync_admin_keys_state(st, username, "stop")
        st["last_notice"] = f"Sub-admin '{username}' stopped; {synced} API key(s) synced to STOPPED."
    elif u_action == "freeze":
        adm["frozen"] = True
        synced = sync_admin_keys_state(st, username, "freeze")
        st["last_notice"] = f"Sub-admin '{username}' frozen; {synced} API key(s) synced to FROZEN."
    elif u_action == "ban":
        adm["banned"] = True
        adm["active"] = False
        revoke_sessions_for_user(username)
        synced = sync_admin_keys_state(st, username, "ban")
        st["last_notice"] = f"Sub-admin '{username}' banned; {synced} API key(s) synced to BANNED."
    elif u_action == "enable":
        adm["active"] = True
        adm["banned"] = False
        adm["frozen"] = False
        adm["stopped"] = False
        synced = sync_admin_keys_state(st, username, "enable")
        st["last_notice"] = f"Sub-admin '{username}' restored to ACTIVE; {synced} API key(s) synced."
    elif u_action == "remove":
        adm["banned"] = True
        adm["active"] = False
        revoke_sessions_for_user(username)
        synced = sync_admin_keys_state(st, username, "remove")
        st.get("admins", {}).pop(username, None)
        st["last_notice"] = f"Sub-admin '{username}' removed; {synced} API key(s) synced to BANNED/LOCKED."

    save_state(st)
    return RedirectResponse("/dashboard", status_code=302)


@app.get("/num")
def num_lookup(
    key: str = Query(..., description="API key"),
    number: Optional[str] = Query(None, description="Target mobile or alternative number"),
    name: Optional[str] = Query(None),
    city: Optional[str] = Query(None),
    pincode: Optional[str] = Query(None),
    id: Optional[str] = Query(None, description="Target ID/Aadhaar number"),
    part: Optional[str] = Query(None),
):
    st = load_state()
    key_info = validate_and_consume_key(key.strip(), st)

    clean_rows = query_all_sqlite_merged(
        number=number,
        name=name,
        city=city,
        pincode=pincode,
        id_number=id,
        part=part,
        limit=100,
    )
    remaining = "unlimited" if key_info.get("limit", 0) == 0 else max(0, int(key_info["limit"]) - int(key_info["used"]))

    return JSONResponse({
        "status": "success",
        "developer": DEVELOPER_TAG,
        "paid_api": PAID_API_NOTICE,
        "number": number,
        "count": len(clean_rows),
        "remaining_requests": remaining,
        "data": clean_rows,
    })


if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("PORT", "5555"))
    uvicorn.run("app:app", host="0.0.0.0", port=port, reload=False)

import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

DB_PATH = Path(__file__).resolve().parent / "records.db"
_DB_READY = False


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA temp_store=MEMORY;")
    conn.execute("PRAGMA cache_size=-64000;")
    conn.execute("PRAGMA mmap_size=536870912;")
    return conn


def _ensure_columns(conn: sqlite3.Connection) -> None:
    existing = {row[1] for row in conn.execute("PRAGMA table_info(records)").fetchall()}
    extra_cols = {
        "father_name": "TEXT DEFAULT ''",
        "alt_mobile": "TEXT DEFAULT ''",
        "operator": "TEXT DEFAULT ''",
        "id_number": "TEXT DEFAULT ''",
        "uploaded_by": "TEXT DEFAULT 'admin'",
        "dob": "TEXT DEFAULT ''",
        "email": "TEXT DEFAULT ''",
        "gender": "TEXT DEFAULT ''",
        "nationality": "TEXT DEFAULT ''",
        "alt_address": "TEXT DEFAULT ''",
        "alt_city": "TEXT DEFAULT ''",
        "alt_state": "TEXT DEFAULT ''",
        "alt_pincode": "TEXT DEFAULT ''",
        "connection_type": "TEXT DEFAULT ''",
        "payment_mode": "TEXT DEFAULT ''",
        "imsi": "TEXT DEFAULT ''",
        "circle": "TEXT DEFAULT ''",
        "caf_serial": "TEXT DEFAULT ''",
        "poi_type": "TEXT DEFAULT ''",
        "poa_number": "TEXT DEFAULT ''",
        "extra_json": "TEXT DEFAULT ''",
    }
    for col, col_def in extra_cols.items():
        if col not in existing:
            conn.execute(f"ALTER TABLE records ADD COLUMN {col} {col_def}")


def init_db(force: bool = False) -> None:
    global _DB_READY
    if _DB_READY and not force:
        return
    conn = get_conn()
    with conn:
        conn.execute("""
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
        """)
        _ensure_columns(conn)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_mobile ON records(mobile)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_alt_mobile ON records(alt_mobile)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_name ON records(name COLLATE NOCASE)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_city ON records(city COLLATE NOCASE)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_pincode ON records(pincode)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_id_number ON records(id_number)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_part ON records(part)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_source ON records(source)")
    conn.close()
    _DB_READY = True


def _clean_phone(val: Any) -> str:
    s = str(val or "").strip()
    digits = re.sub(r"\D", "", s)
    if len(digits) == 12 and digits.startswith("91"):
        digits = digits[2:]
    return digits or s


def _extract_pincode(addr: str) -> str:
    m = re.search(r"\b(\d{6})\b", addr or "")
    return m.group(1) if m else ""


def _join_parts(*parts: Any) -> str:
    cleaned = []
    for p in parts:
        s = str(p or "").strip().strip(",")
        if s and s != ".":
            cleaned.append(s)
    return ", ".join(cleaned)


def _parse_key_value_pair_dict(
    d: Dict[Any, Any], source_name: str, part_label: str, uploaded_by: str
) -> List[tuple]:
    items = list(d.items())
    if len(items) < 2:
        return []

    first_key_digits = re.sub(r"\D", "", str(items[0][0]))
    if not (10 <= len(first_key_digits) <= 13):
        return []

    rec_a = [str(k or "").strip() for k, _ in items]
    rec_b = [str(v or "").strip() for _, v in items]

    def build_tuple(fields: List[str]) -> Optional[tuple]:
        mob = _clean_phone(fields[0] if len(fields) > 0 else "")
        if not mob:
            return None
        name = fields[1] if len(fields) > 1 else ""
        father = fields[2] if len(fields) > 2 else ""
        addr = fields[3] if len(fields) > 3 else ""
        alt_mob = _clean_phone(fields[4] if len(fields) > 4 else "")
        operator = fields[5] if len(fields) > 5 else ""
        id_num = fields[6] if len(fields) > 6 else ""
        pin = _extract_pincode(addr)
        return (
            name, father, mob, alt_mob, addr, "", "", pin, operator, id_num,
            part_label, source_name, uploaded_by,
            "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", ""
        )

    out: List[tuple] = []
    t1 = build_tuple(rec_a)
    t2 = build_tuple(rec_b)
    if t1:
        out.append(t1)
    if t2:
        out.append(t2)
    return out


def _extract_rows(
    payload: Any, source_name: str, part_label: str = "1", uploaded_by: str = "admin"
) -> List[tuple]:
    rows: List[tuple] = []
    standard_keys = {
        "name", "name of the subsciber", "name of the subscriber",
        "mobile no.", "mobile", "phone", "number", "telephone number",
        "alt_mobile", "alt_number", "alternative", "alternate phone no",
        "father_name", "father", "father's/husband's name",
        "address", "address1", "city", "state", "pincode", "postal",
        "operator", "circle", "service provider",
        "id", "id_number", "aadhaar", "poi number", "poa number", "pan/gir no",
        "imsi no", "connection type", "caf serial no",
    }

    def is_standard_record(d: dict) -> bool:
        keys = {str(k).strip().lower() for k in d.keys()}
        return bool(keys & standard_keys)

    def make_standard_tuple(item: dict, cur_part: str) -> tuple:
        ci = {str(k).strip().lower(): v for k, v in item.items()}

        def g(*names: str) -> str:
            for n in names:
                v = ci.get(n.lower())
                if v is not None and str(v).strip() != "":
                    return str(v).strip()
            return ""

        mobile_val = _clean_phone(
            g("telephone number", "mobile no.", "mobile", "phone", "number")
        )
        alt_val = _clean_phone(
            g("alternate phone no", "alt_mobile", "alt_number", "alternative", "alt", "local4_ref_phone_no")
        )

        primary_addr = g("address") or _join_parts(g("address1"), g("address2"), g("address3"))
        alt_addr = _join_parts(g("add1"), g("add2"), g("add3"))

        city_val = g("city")
        state_val = g("state")
        pin_val = g("postal", "pincode") or _extract_pincode(primary_addr)

        alt_city_val = g("city_1")
        alt_state_val = g("state_2")
        alt_pin_val = g("pincode") if g("postal") else _extract_pincode(alt_addr)

        name_val = g("name of the subsciber", "name of the subscriber", "name")
        father_val = g("father's/husband's name", "father_name", "father")
        dob_val = g("date of birth", "dob")
        email_val = g("e-mail id", "email")
        gender_val = g("gender")
        nat_val = g("nationality")

        operator_val = g("service provider", "operator")
        circle_val = g("circle")
        conn_type_val = g("connection type")
        pay_mode_val = g("form of payment")
        imsi_val = g("imsi no", "imsi")
        caf_val = g("caf serial no")

        poi_type_val = g("poi type", "address proof document type")
        poa_num_val = g("poa number")
        id_val = g("poi number", "pan/gir no", "id_number", "id", "aadhaar", "poa number")

        # Preserve any non-empty additional telecom/CAF attributes cleanly
        keep_extra = {}
        for orig_k, orig_v in item.items():
            s_val = str(orig_v or "").strip()
            if not s_val or s_val == ".":
                continue
            lk = str(orig_k).strip().lower()
            if lk in {
                "telephone number", "mobile no.", "mobile", "phone", "number",
                "alternate phone no", "alt_mobile", "alt_number", "alternative",
                "name of the subsciber", "name of the subscriber", "name",
                "father's/husband's name", "father_name", "father",
                "address", "address1", "address2", "address3",
                "add1", "add2", "add3", "city", "city_1", "state", "state_2",
                "postal", "pincode", "date of birth", "e-mail id", "gender",
                "nationality", "service provider", "operator", "circle",
                "connection type", "form of payment", "imsi no", "caf serial no",
                "poi type", "poi number", "poa number", "pan/gir no",
                "id_number", "id", "aadhaar", "_part"
            }:
                continue
            keep_extra[str(orig_k).strip()] = s_val

        extra_str = json.dumps(keep_extra, ensure_ascii=False) if keep_extra else ""

        return (
            name_val,
            father_val,
            mobile_val,
            alt_val,
            primary_addr,
            city_val,
            state_val,
            pin_val,
            operator_val,
            id_val,
            str(item.get("_part") or cur_part).strip(),
            source_name,
            uploaded_by,
            dob_val,
            email_val,
            gender_val,
            nat_val,
            alt_addr,
            alt_city_val,
            alt_state_val,
            alt_pin_val,
            conn_type_val,
            pay_mode_val,
            imsi_val,
            circle_val,
            caf_val,
            poi_type_val,
            poa_num_val,
            extra_str,
        )

    def walk(node: Any, cur_part: str) -> None:
        if isinstance(node, list):
            for item in node:
                if isinstance(item, dict):
                    if is_standard_record(item):
                        rows.append(make_standard_tuple(item, cur_part))
                    else:
                        kv_rows = _parse_key_value_pair_dict(item, source_name, cur_part, uploaded_by)
                        if kv_rows:
                            rows.extend(kv_rows)
                        else:
                            walk(item, cur_part)
                else:
                    walk(item, cur_part)
        elif isinstance(node, dict):
            if is_standard_record(node):
                rows.append(make_standard_tuple(node, cur_part))
                return
            kv_rows = _parse_key_value_pair_dict(node, source_name, cur_part, uploaded_by)
            if kv_rows:
                rows.extend(kv_rows)
                return
            for k, v in node.items():
                k_str = str(k)
                next_part = k_str if (k_str.isdigit() or "part" in k_str.lower() or "page" in k_str.lower()) else cur_part
                walk(v, next_part)

    walk(payload, part_label)
    return rows


INSERT_SQL = """
    INSERT INTO records (
        name, father_name, mobile, alt_mobile, address, city, state, pincode,
        operator, id_number, part, source, uploaded_by,
        dob, email, gender, nationality, alt_address, alt_city, alt_state, alt_pincode,
        connection_type, payment_mode, imsi, circle, caf_serial, poi_type, poa_number, extra_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""


def import_json_file_to_sqlite(
    file_path: Path, batch_size: int = 15000, uploaded_by: str = "admin"
) -> int:
    init_db()
    conn = get_conn()
    inserted = 0
    batch: List[tuple] = []
    user_tag = (uploaded_by or "admin").strip()

    with conn:
        if file_path.suffix.lower() == ".jsonl":
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    obj = json.loads(line)
                    for r in _extract_rows(obj, file_path.name, file_path.stem, user_tag):
                        batch.append(r)
                        if len(batch) >= batch_size:
                            conn.executemany(INSERT_SQL, batch)
                            inserted += len(batch)
                            batch.clear()
        else:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                data = json.load(f)
            for r in _extract_rows(data, file_path.name, file_path.stem, user_tag):
                batch.append(r)
                if len(batch) >= batch_size:
                    conn.executemany(INSERT_SQL, batch)
                    inserted += len(batch)
                    batch.clear()

        if batch:
            conn.executemany(INSERT_SQL, batch)
            inserted += len(batch)

    conn.close()
    return inserted


def query_sqlite(
    mobile: Optional[str] = None,
    name: Optional[str] = None,
    city: Optional[str] = None,
    pincode: Optional[str] = None,
    id_number: Optional[str] = None,
    part: Optional[str] = None,
    limit: int = 100,
) -> List[Dict[str, Any]]:
    init_db()
    clauses = ["1=1"]
    params: List[Any] = []

    if mobile:
        clean_num = _clean_phone(mobile)
        clauses.append("(mobile = ? OR alt_mobile = ?)")
        params.extend([clean_num, clean_num])
    if name:
        clauses.append("name LIKE ? COLLATE NOCASE")
        params.append(f"%{name.strip()}%")
    if city:
        clauses.append("(city LIKE ? COLLATE NOCASE OR alt_city LIKE ? COLLATE NOCASE OR address LIKE ? COLLATE NOCASE)")
        c_like = f"%{city.strip()}%"
        params.extend([c_like, c_like, c_like])
    if pincode:
        clauses.append("(pincode = ? OR alt_pincode = ?)")
        p_clean = pincode.strip()
        params.extend([p_clean, p_clean])
    if id_number:
        clauses.append("(id_number = ? OR poa_number = ?)")
        id_clean = id_number.strip()
        params.extend([id_clean, id_clean])
    if part:
        clauses.append("part = ? COLLATE NOCASE")
        params.append(part.strip())

    sql = f"""
        SELECT
            name,
            father_name,
            mobile AS "mobile no.",
            alt_mobile AS "alternative_number",
            address,
            city,
            state,
            pincode,
            alt_address,
            alt_city,
            alt_state,
            alt_pincode,
            dob,
            email,
            gender,
            nationality,
            operator,
            circle,
            connection_type,
            payment_mode,
            imsi,
            caf_serial,
            poi_type,
            poa_number,
            id_number AS "id",
            extra_json
        FROM records
        WHERE {" AND ".join(clauses)}
        LIMIT ?
    """
    params.append(limit * 2)

    conn = get_conn()
    cur = conn.execute(sql, params)
    raw_rows = [dict(row) for row in cur.fetchall()]
    conn.close()

    # Deduplicate identical records so the same record is never returned twice
    seen_signatures = set()
    unique_results: List[Dict[str, Any]] = []

    for r in raw_rows:
        extra_raw = r.pop("extra_json", "")
        if extra_raw:
            try:
                extra_dict = json.loads(extra_raw)
                if isinstance(extra_dict, dict):
                    for ek, ev in extra_dict.items():
                        if ek not in r and ev:
                            r[ek] = ev
            except Exception:
                pass

        # Strip empty fields so output stays crisp and non-repetitive
        compact = {k: v for k, v in r.items() if v is not None and str(v).strip() != ""}
        sig = (
            compact.get("mobile no.", ""),
            compact.get("alternative_number", ""),
            compact.get("name", "").lower(),
            compact.get("father_name", "").lower(),
            compact.get("address", "").lower(),
            compact.get("id", ""),
        )
        if sig in seen_signatures:
            continue
        seen_signatures.add(sig)
        unique_results.append(compact)
        if len(unique_results) >= limit:
            break

    return unique_results


def get_db_stats() -> Dict[str, int]:
    init_db()
    conn = get_conn()
    total_records = conn.execute("SELECT COUNT(*) FROM records").fetchone()[0]
    total_sources = conn.execute("SELECT COUNT(DISTINCT source) FROM records WHERE source != ''").fetchone()[0]
    conn.close()
    return {"total_records": int(total_records), "total_sources": int(total_sources)}

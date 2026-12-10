import asyncio
import json
import re
from datetime import datetime
from typing import Any, Dict, Optional
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from engine import SessionState
from features import MONEY_TYPES, is_strict_int

app = FastAPI()
sessions: Dict[str, SessionState] = {}

VALID_TYPES = {
    "ANALYST_VERDICT", "BENEFICIARY_ADD", "BILL_PAY", "CARD_TXN",
    "DEVICE_CHANGE", "LOGIN", "MFS_CASHOUT", "PASSWORD_RESET",
    "REMITTANCE_IN", "RULES_UPDATE", "SALARY_CREDIT", "SESSION_END",
    "SESSION_START", "SIM_SWAP", "TRANSFER",
}

TS_REGEX = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+06:00$")

REQUIRED_FIELDS = {
    "ANALYST_VERDICT": ["ref_seq", "verdict"],
    "BENEFICIARY_ADD": ["customer", "beneficiary"],
    "BILL_PAY": ["customer", "account_id", "amount", "biller_category"],
    "CARD_TXN": ["customer", "account_id", "amount", "card_id", "merchant", "entry_mode"],
    "DEVICE_CHANGE": ["customer", "old_device_id", "new_device_id"],
    "LOGIN": ["customer", "device_id", "geo", "success"],
    "MFS_CASHOUT": ["customer", "account_id", "amount", "agent_id", "geo"],
    "PASSWORD_RESET": ["customer", "device_id", "method"],
    "REMITTANCE_IN": ["customer", "account_id", "amount", "source_country"],
    "RULES_UPDATE": ["rules"],
    "SALARY_CREDIT": ["customer", "account_id", "amount", "source"],
    "SESSION_END": [],
    "SESSION_START": ["config"],
    "SIM_SWAP": ["customer"],
    "TRANSFER": ["customer", "account_id", "amount", "rail", "device_id", "geo", "counterparty"],
}

def is_valid_ts(val: Any) -> bool:
    if not isinstance(val, str) or not TS_REGEX.match(val):
        return False
    try:
        datetime.fromisoformat(val)
        return True
    except ValueError:
        return False

def validate_event(event: Any) -> Optional[str]:
    if not isinstance(event, dict):
        return "MALFORMED_JSON"

    # Envelope check
    for k in ["session_id", "seq", "type", "ts", "received_at"]:
        if k not in event or event[k] is None:
            return "MISSING_FIELD"

    if not isinstance(event["session_id"], str) or not event["session_id"]:
        return "INVALID_FIELD"
    if not is_strict_int(event["seq"]) or event["seq"] < 1:
        return "INVALID_FIELD"
    if not isinstance(event["type"], str) or event["type"] not in VALID_TYPES:
        return "UNKNOWN_TYPE"
    if not is_valid_ts(event["ts"]) or not is_valid_ts(event["received_at"]):
        return "INVALID_FIELD"

    etype = event["type"]
    for req in REQUIRED_FIELDS[etype]:
        if req not in event or event[req] is None:
            return "MISSING_FIELD"

    if "customer" in REQUIRED_FIELDS[etype]:
        cust = event["customer"]
        if not isinstance(cust, dict):
            return "INVALID_FIELD"
        for ck in ["id", "segment", "age_band", "account_age_days", "last_active_days", "avg_monthly_out", "home_geo"]:
            if ck not in cust or cust[ck] is None:
                return "MISSING_FIELD"
        if not is_strict_int(cust["avg_monthly_out"]) or cust["avg_monthly_out"] < 0:
            return "INVALID_FIELD"

    if etype == "SESSION_START":
        cfg = event["config"]
        if not isinstance(cfg, dict):
            return "INVALID_FIELD"
        for ck in ["night_start", "night_end", "hold_capacity_per_hour", "gap_timeout_ms", "accounts", "rules"]:
            if ck not in cfg or cfg[ck] is None:
                return "MISSING_FIELD"
        if not isinstance(cfg["accounts"], list) or not isinstance(cfg["rules"], dict):
            return "INVALID_FIELD"

    if etype == "RULES_UPDATE":
        if not isinstance(event["rules"], dict):
            return "INVALID_FIELD"

    if etype in MONEY_TYPES:
        if not is_strict_int(event["amount"]) or event["amount"] <= 0:
            return "INVALID_FIELD"
        if not isinstance(event["account_id"], str) or not event["account_id"]:
            return "INVALID_FIELD"

    if etype == "TRANSFER":
        if event["rail"] not in {"NPSB", "BEFTN", "RTGS", "INTERNAL"}:
            return "INVALID_FIELD"
        cp = event["counterparty"]
        if not isinstance(cp, dict) or "first_seen" not in cp:
            return "MISSING_FIELD"
        for ck in ["account_id", "bank", "name"]:
            if ck not in cp or cp[ck] is None:
                return "MISSING_FIELD"

    if etype == "BENEFICIARY_ADD":
        ben = event["beneficiary"]
        if not isinstance(ben, dict):
            return "INVALID_FIELD"
        for bk in ["account_id", "bank", "name"]:
            if bk not in ben or ben[bk] is None:
                return "MISSING_FIELD"

    if etype == "CARD_TXN":
        if event["entry_mode"] not in {"ONLINE", "POS"}:
            return "INVALID_FIELD"
        merch = event["merchant"]
        if not isinstance(merch, dict):
            return "INVALID_FIELD"
        for mk in ["id", "category", "country"]:
            if mk not in merch or merch[mk] is None:
                return "MISSING_FIELD"

    if etype == "LOGIN" and not isinstance(event["success"], bool):
        return "INVALID_FIELD"

    if etype == "ANALYST_VERDICT":
        if not is_strict_int(event["ref_seq"]) or event["ref_seq"] < 1:
            return "INVALID_FIELD"
        if event["verdict"] not in {"FRAUD", "LEGIT"}:
            return "INVALID_FIELD"

    return None

@app.get("/health")
async def health():
    return {"status": "ok"}

async def gap_timeout_worker(session: SessionState, missing_seq: int, timeout_ms: int):
    await asyncio.sleep(timeout_ms / 1000.0)
    async with session.cond:
        if session.next_seq == missing_seq and session.waiting_seqs:
            session.next_seq = min(session.waiting_seqs)
            session.cond.notify_all()
        session.gap_timers.pop(missing_seq, None)

@app.post("/decide")
async def decide(request: Request):
    try:
        raw_bytes = await request.body()
        event = json.loads(raw_bytes)
    except Exception:
        return JSONResponse(status_code=400, content={"error": "MALFORMED_JSON"})

    err = validate_event(event)
    if err:
        return JSONResponse(status_code=400, content={"error": err})

    sid = event["session_id"]
    seq = event["seq"]
    etype = event["type"]
    canonical = json.dumps(event, sort_keys=True, separators=(",", ":"))

    if etype == "SESSION_START":
        if sid not in sessions:
            sessions[sid] = SessionState(sid)
    elif sid not in sessions:
        return JSONResponse(status_code=400, content={"error": "UNKNOWN_SESSION"})

    session = sessions[sid]

    async with session.cond:
        # 1. Idempotency ও PAYLOAD_MISMATCH চেক
        if seq in session.processed:
            st, body, old_canonical = session.processed[seq]
            if canonical == old_canonical:
                return JSONResponse(status_code=st, content=body)
            return JSONResponse(status_code=409, content={"error": "PAYLOAD_MISMATCH"})

        # 2. STALE_SEQ চেক
        if seq < session.next_seq:
            return JSONResponse(status_code=409, content={"error": "STALE_SEQ"})

        # 3. Out-of-order হলে gap_timeout_ms পর্যন্ত অপেক্ষা
        if seq > session.next_seq:
            session.waiting_seqs.add(seq)
            gap_target = session.next_seq
            if gap_target not in session.gap_timers:
                timeout_ms = session.config.get("gap_timeout_ms", 1500)
                session.gap_timers[gap_target] = asyncio.create_task(
                    gap_timeout_worker(session, gap_target, timeout_ms)
                )
            while session.next_seq < seq:
                await session.cond.wait()
            session.waiting_seqs.discard(seq)

            if seq in session.processed:
                st, body, old_canonical = session.processed[seq]
                if canonical == old_canonical:
                    return JSONResponse(status_code=st, content=body)
                return JSONResponse(status_code=409, content={"error": "PAYLOAD_MISMATCH"})
            if seq < session.next_seq:
                return JSONResponse(status_code=409, content={"error": "STALE_SEQ"})

        # 4. Account ভ্যালিডেশন
        if etype in MONEY_TYPES:
            acc_id = event["account_id"]
            if acc_id not in session.accounts:
                return JSONResponse(status_code=400, content={"error": "UNKNOWN_ACCOUNT"})
            if session.accounts[acc_id]["customer_id"] != event["customer"]["id"]:
                return JSONResponse(status_code=400, content={"error": "INVALID_FIELD"})
            if etype == "TRANSFER" and event["rail"] == "INTERNAL":
                if event["counterparty"]["account_id"] not in session.accounts:
                    return JSONResponse(status_code=400, content={"error": "UNKNOWN_ACCOUNT"})

        # 5. ইভেন্ট প্রসেস ও স্টোর
        status_code, response_body = session.process_event(event)
        session.processed[seq] = (status_code, response_body, canonical)

        timer = session.gap_timers.pop(seq, None)
        if timer:
            timer.cancel()

        session.next_seq = seq + 1

        # সামনে এখনো অপেক্ষমাণ seq থাকলে এবং ঠিক পরের next_seq অনুপস্থিত থাকলে নতুন gap timer চালু করা
        if session.waiting_seqs and session.next_seq not in session.waiting_seqs:
            new_gap = session.next_seq
            if new_gap not in session.gap_timers:
                timeout_ms = session.config.get("gap_timeout_ms", 1500)
                session.gap_timers[new_gap] = asyncio.create_task(
                    gap_timeout_worker(session, new_gap, timeout_ms)
                )

        session.cond.notify_all()
        return JSONResponse(status_code=status_code, content=response_body)
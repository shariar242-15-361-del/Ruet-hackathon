import unicodedata
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Set

DHAKA_TZ = timezone(timedelta(hours=6))

MONEY_OUT_TYPES = {"TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY"}
MONEY_IN_TYPES = {"SALARY_CREDIT", "REMITTANCE_IN"}
MONEY_TYPES = MONEY_OUT_TYPES | MONEY_IN_TYPES

def parse_ts(ts_str: str) -> datetime:
    return datetime.fromisoformat(ts_str)

def is_strict_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)

def get_event_path(event: Dict[str, Any], path: str) -> Any:
    parts = path.split(".")[1:]
    cur: Any = event
    for p in parts:
        if isinstance(cur, dict) and p in cur:
            cur = cur[p]
        else:
            return None
    return cur

def extract_referenced_facts(when_node: Dict[str, Any], out: Set[str]) -> None:
    if "fact" in when_node:
        f = when_node["fact"]
        if not f.startswith("event."):
            out.add(f)
    elif "all" in when_node:
        for child in when_node["all"]:
            extract_referenced_facts(child, out)
    elif "any" in when_node:
        for child in when_node["any"]:
            extract_referenced_facts(child, out)
    elif "not" in when_node:
        extract_referenced_facts(when_node["not"], out)

def compute_single_fact(
    fact_name: str,
    event: Dict[str, Any],
    history: List[Dict[str, Any]],
    session: Any,
) -> Any:
    etype = event["type"]
    now_dt = parse_ts(event["ts"])
    now_sec = now_dt.timestamp()

    # --- 1. Built-in Facts ---
    if fact_name == "account.balance":
        if etype not in MONEY_OUT_TYPES:
            return None
        return session.accounts[event["account_id"]]["balance"]

    if fact_name == "txn.hour":
        if etype not in MONEY_OUT_TYPES:
            return None
        return now_dt.astimezone(DHAKA_TZ).hour

    if fact_name == "txn.geo_is_home":
        if etype not in MONEY_OUT_TYPES or "geo" not in event or event["geo"] is None:
            return None
        return event["geo"] == event["customer"]["home_geo"]

    if fact_name == "txn.amount_pct_of_monthly_avg":
        if etype not in MONEY_OUT_TYPES:
            return None
        avg_out = event["customer"]["avg_monthly_out"]
        return (event["amount"] * 100) // max(1, avg_out)

    if fact_name.startswith("counterparty."):
        if etype != "TRANSFER":
            return None
        cp = event["counterparty"]
        if fact_name == "counterparty.is_new":
            return cp["first_seen"] is None
        if fact_name == "counterparty.first_seen_days":
            if cp["first_seen"] is None:
                return None
            first_date = datetime.strptime(cp["first_seen"], "%Y-%m-%d").date()
            now_date = now_dt.astimezone(DHAKA_TZ).date()
            return (now_date - first_date).days
        if fact_name == "counterparty.confirmed_fraud":
            return cp["account_id"] in session.confirmed_fraud_payees
        if fact_name == "counterparty.mins_since_beneficiary_add":
            cust_id = event["customer"]["id"]
            cp_acc = cp["account_id"]
            latest_ts = None
            for h in history:
                if (
                    h["type"] == "BENEFICIARY_ADD"
                    and h.get("customer", {}).get("id") == cust_id
                    and h.get("beneficiary", {}).get("account_id") == cp_acc
                ):
                    latest_ts = parse_ts(h["ts"]).timestamp()
            if latest_ts is None:
                return None
            return int((now_sec - latest_ts) // 60)

    # --- 2. History Features (f.*) ---
    if not fact_name.startswith("f."):
        return None

    def in_window(h_ev: Dict[str, Any], mins: int) -> bool:
        t_h = parse_ts(h_ev["ts"]).timestamp()
        return (now_sec - mins * 60) <= t_h <= now_sec

    cust_id = event.get("customer", {}).get("id")
    acc_id = event.get("account_id")
    card_id = event.get("card_id")
    dev_id = event.get("device_id")
    cp_acc_id = event.get("counterparty", {}).get("account_id")

    # Minutes since helpers
    if fact_name == "f.mins_since_sim_swap":
        if not cust_id:
            return None
        vals = [parse_ts(h["ts"]).timestamp() for h in history if h["type"] == "SIM_SWAP" and h.get("customer", {}).get("id") == cust_id]
        return int((now_sec - vals[-1]) // 60) if vals else None

    if fact_name == "f.mins_since_device_change":
        if not cust_id:
            return None
        vals = [parse_ts(h["ts"]).timestamp() for h in history if h["type"] == "DEVICE_CHANGE" and h.get("customer", {}).get("id") == cust_id]
        return int((now_sec - vals[-1]) // 60) if vals else None

    if fact_name == "f.mins_since_reset":
        if not cust_id:
            return None
        vals = [parse_ts(h["ts"]).timestamp() for h in history if h["type"] == "PASSWORD_RESET" and h.get("customer", {}).get("id") == cust_id]
        return int((now_sec - vals[-1]) // 60) if vals else None

    if fact_name == "f.mins_since_fail":
        if not cust_id:
            return None
        vals = [parse_ts(h["ts"]).timestamp() for h in history if h["type"] == "LOGIN" and h.get("success") is False and h.get("customer", {}).get("id") == cust_id]
        return int((now_sec - vals[-1]) // 60) if vals else None

    if fact_name == "f.mins_since_login":
        if not cust_id:
            return None
        vals = [parse_ts(h["ts"]).timestamp() for h in history if h["type"] == "LOGIN" and h.get("success") is True and h.get("customer", {}).get("id") == cust_id]
        return int((now_sec - vals[-1]) // 60) if vals else None

    if fact_name == "f.mins_since_out":
        if not acc_id:
            return None
        vals = [parse_ts(h["ts"]).timestamp() for h in history if h["type"] in MONEY_OUT_TYPES and h.get("account_id") == acc_id]
        return int((now_sec - vals[-1]) // 60) if vals else None

    # Latest string values
    if fact_name == "f.last_memo":
        if not acc_id:
            return None
        vals = [h for h in history if h["type"] == "TRANSFER" and h.get("account_id") == acc_id]
        return vals[-1].get("memo") if vals else None

    if fact_name == "f.last_out_memo":
        if not acc_id:
            return None
        vals = [h for h in history if h["type"] in {"TRANSFER", "MFS_CASHOUT"} and h.get("account_id") == acc_id]
        return vals[-1].get("memo") if vals else None

    if fact_name == "f.last_reset_method":
        if not cust_id:
            return None
        vals = [h for h in history if h["type"] == "PASSWORD_RESET" and h.get("customer", {}).get("id") == cust_id]
        return vals[-1].get("method") if vals else None

    if fact_name == "f.new_device":
        if not cust_id:
            return None
        vals = [h for h in history if h["type"] == "DEVICE_CHANGE" and h.get("customer", {}).get("id") == cust_id]
        return vals[-1].get("new_device_id") if vals else None

    # Failed logins count
    if fact_name in {"f.failed_25m", "f.failed_logins_20m", "f.failed_logins_30m", "f.failed_logins_45m", "f.failed_logins_60m"}:
        if not cust_id:
            return None
        w = 25 if fact_name == "f.failed_25m" else int(fact_name.split("_")[-1][:-1])
        return sum(1 for h in history if h["type"] == "LOGIN" and h.get("success") is False and h.get("customer", {}).get("id") == cust_id and in_window(h, w))

    # Outgoing count
    if fact_name in {"f.out_cnt_60m", "f.out_count_10m", "f.out_count_15m", "f.out_count_20m", "f.out_count_25m", "f.out_count_30m"}:
        if not acc_id:
            return None
        w = 60 if fact_name == "f.out_cnt_60m" else int(fact_name.split("_")[-1][:-1])
        return sum(1 for h in history if h["type"] in MONEY_OUT_TYPES and h.get("account_id") == acc_id and in_window(h, w))

    # Outgoing sums
    if fact_name in {"f.out_sum_15m", "f.out_sum_30m", "f.out_sum_60m", "f.out_sum_90m"}:
        if not acc_id:
            return None
        w = int(fact_name.split("_")[-1][:-1])
        return sum(h["amount"] for h in history if h["type"] in MONEY_OUT_TYPES and h.get("account_id") == acc_id and is_strict_int(h.get("amount")) and in_window(h, w))

    if fact_name == "f.out_sum_30m_inc":
        if not acc_id:
            return None
        total = sum(h["amount"] for h in history if h["type"] in MONEY_OUT_TYPES and h.get("account_id") == acc_id and is_strict_int(h.get("amount")) and in_window(h, 30))
        if etype in MONEY_OUT_TYPES and is_strict_int(event.get("amount")):
            total += event["amount"]
        return total

    if fact_name == "f.out_new_sum_90m":
        if not acc_id:
            return None
        return sum(
            h["amount"] for h in history
            if h["type"] == "TRANSFER" and h.get("account_id") == acc_id
            and h.get("counterparty", {}).get("first_seen") is None
            and is_strict_int(h.get("amount")) and in_window(h, 90)
        )

    # Bill & MFS features
    if fact_name == "f.bills_20m":
        if not acc_id:
            return None
        return sum(1 for h in history if h["type"] == "BILL_PAY" and h.get("account_id") == acc_id and in_window(h, 20))

    if fact_name == "f.cash_count_60m":
        if not cust_id:
            return None
        return sum(1 for h in history if h["type"] == "MFS_CASHOUT" and h.get("customer", {}).get("id") == cust_id and in_window(h, 60))

    if fact_name == "f.cashouts_10m":
        if not acc_id:
            return None
        return sum(1 for h in history if h["type"] == "MFS_CASHOUT" and h.get("account_id") == acc_id and in_window(h, 10))

    if fact_name == "f.cash_max_45m":
        if not acc_id:
            return None
        vals = [h["amount"] for h in history if h["type"] == "MFS_CASHOUT" and h.get("account_id") == acc_id and is_strict_int(h.get("amount")) and in_window(h, 45)]
        return max(vals) if vals else None

    if fact_name == "f.agents_90m":
        if not acc_id:
            return None
        agents = {(type(h["agent_id"]), h["agent_id"]) for h in history if h["type"] == "MFS_CASHOUT" and h.get("account_id") == acc_id and h.get("agent_id") is not None and in_window(h, 90)}
        if etype == "MFS_CASHOUT" and event.get("agent_id") is not None:
            agents.add((type(event["agent_id"]), event["agent_id"]))
        return len(agents)

    # Card features
    if fact_name in {"f.card_30m", "f.card_cnt_5m", "f.card_count_10m", "f.card_txn_15m"}:
        if not card_id:
            return None
        w = int(fact_name.split("_")[-1][:-1])
        return sum(1 for h in history if h["type"] == "CARD_TXN" and h.get("card_id") == card_id and in_window(h, w))

    if fact_name == "f.small_card_10m":
        if not card_id:
            return None
        return sum(1 for h in history if h["type"] == "CARD_TXN" and h.get("card_id") == card_id and is_strict_int(h.get("amount")) and h["amount"] <= 100 and in_window(h, 10))

    if fact_name == "f.card_max_30m":
        if not card_id:
            return None
        vals = [h["amount"] for h in history if h["type"] == "CARD_TXN" and h.get("card_id") == card_id and is_strict_int(h.get("amount")) and in_window(h, 30)]
        return max(vals) if vals else None

    if fact_name == "f.card_max_120m":
        if not card_id:
            return None
        vals = [h["amount"] for h in history if h["type"] == "CARD_TXN" and h.get("card_id") == card_id and is_strict_int(h.get("amount")) and in_window(h, 120)]
        if etype == "CARD_TXN" and is_strict_int(event.get("amount")):
            vals.append(event["amount"])
        return max(vals) if vals else None

    # Device & Customer features
    if fact_name == "f.cust_amt_60m":
        if not cust_id:
            return None
        return sum(h["amount"] for h in history if h["type"] in {"TRANSFER", "LOGIN"} and h.get("customer", {}).get("id") == cust_id and is_strict_int(h.get("amount")) and in_window(h, 60))

    if fact_name == "f.dev_big_60m":
        if not dev_id:
            return None
        return sum(1 for h in history if h["type"] in {"TRANSFER", "MFS_CASHOUT"} and h.get("device_id") == dev_id and is_strict_int(h.get("amount")) and h["amount"] >= 10000 and in_window(h, 60))

    if fact_name == "f.dev_fail_30m":
        if not dev_id:
            return None
        return sum(1 for h in history if h["type"] == "LOGIN" and h.get("device_id") == dev_id and h.get("success") is False and in_window(h, 30))

    if fact_name == "f.dev_people_60m":
        if not dev_id:
            return None
        people = {(type(h["customer"]["id"]), h["customer"]["id"]) for h in history if h["type"] in {"LOGIN", "TRANSFER"} and h.get("device_id") == dev_id and "customer" in h and in_window(h, 60)}
        return len(people)

    if fact_name == "f.devices_60m":
        if not cust_id:
            return None
        devs = {(type(h["device_id"]), h["device_id"]) for h in history if h["type"] == "LOGIN" and h.get("customer", {}).get("id") == cust_id and h.get("device_id") is not None and in_window(h, 60)}
        return len(devs)

    # Transfer / Counterparty features
    if fact_name == "f.tr_max_60m":
        if not acc_id:
            return None
        vals = [h["amount"] for h in history if h["type"] == "TRANSFER" and h.get("account_id") == acc_id and is_strict_int(h.get("amount")) and in_window(h, 60)]
        return max(vals) if vals else None

    if fact_name == "f.payers_60m":
        if not cp_acc_id:
            return None
        senders = {(type(h["account_id"]), h["account_id"]) for h in history if h["type"] == "TRANSFER" and h.get("counterparty", {}).get("account_id") == cp_acc_id and h.get("account_id") is not None and in_window(h, 60)}
        return len(senders)

    if fact_name in {"f.cp_senders_30m", "f.senders_15m", "f.senders_to_cp_60m"}:
        if not cp_acc_id:
            return None
        w = 30 if fact_name == "f.cp_senders_30m" else (15 if fact_name == "f.senders_15m" else 60)
        senders = {(type(h["account_id"]), h["account_id"]) for h in history if h["type"] == "TRANSFER" and h.get("counterparty", {}).get("account_id") == cp_acc_id and h.get("account_id") is not None and in_window(h, w)}
        if etype == "TRANSFER" and event.get("account_id") is not None:
            senders.add((type(event["account_id"]), event["account_id"]))
        return len(senders)

    return None

def same_strict_type(a: Any, b: Any) -> bool:
    if is_strict_int(a) and is_strict_int(b):
        return True
    if isinstance(a, bool) and isinstance(b, bool):
        return True
    if isinstance(a, str) and isinstance(b, str):
        return True
    return False

def eval_condition(node: Dict[str, Any], event: Dict[str, Any], facts_cache: Dict[str, Any]) -> bool:
    if "all" in node:
        return all(eval_condition(c, event, facts_cache) for c in node["all"])
    if "any" in node:
        return any(eval_condition(c, event, facts_cache) for c in node["any"])
    if "not" in node:
        return not eval_condition(node["not"], event, facts_cache)

    fact_name = node["fact"]
    op = node["op"]
    target = node["value"]

    val = get_event_path(event, fact_name) if fact_name.startswith("event.") else facts_cache.get(fact_name)

    if op == "is_missing":
        return val is None

    # যেকোনো missing বা টাইপ মিসম্যাচে সবসময় False (neq এবং not_in সহ)
    if val is None:
        return False

    if op == "eq":
        return same_strict_type(val, target) and val == target
    if op == "neq":
        return same_strict_type(val, target) and val != target
    if op in {"gt", "gte", "lt", "lte"}:
        if not (is_strict_int(val) and is_strict_int(target)):
            return False
        if op == "gt":
            return val > target
        if op == "gte":
            return val >= target
        if op == "lt":
            return val < target
        if op == "lte":
            return val <= target
    if op == "in":
        if not isinstance(target, list):
            return False
        return any(same_strict_type(val, item) and val == item for item in target)
    if op == "not_in":
        if not isinstance(target, list) or not (is_strict_int(val) or isinstance(val, (bool, str))):
            return False
        return not any(same_strict_type(val, item) and val == item for item in target)
    if op == "contains_any":
        if not isinstance(val, str) or not isinstance(target, list):
            return False
        norm_val = unicodedata.normalize("NFC", val).lower()
        return any(unicodedata.normalize("NFC", sub).lower() in norm_val for sub in target if isinstance(sub, str))

    return False
import re
from typing import Any, Dict, List, Tuple

REASON_MAP = {
    "as an account takeover": "ACCOUNT_TAKEOVER",
    "as account takeover": "ACCOUNT_TAKEOVER",
    "as mule activity": "MULE_ACTIVITY",
    "as a social engineering scam": "SOCIAL_ENGINEERING_SCAM",
    "as social engineering scam": "SOCIAL_ENGINEERING_SCAM",
    "as card testing": "CARD_TESTING",
    "as a dormant reactivation": "DORMANT_REACTIVATION",
    "as dormant reactivation": "DORMANT_REACTIVATION",
    "with no fraud reason": "NONE",
}

EVENT_TYPE_MAP = {
    "incoming remittance": "REMITTANCE_IN",
    "remittance": "REMITTANCE_IN",
    "salary credit": "SALARY_CREDIT",
    "beneficiary add": "BENEFICIARY_ADD",
    "password reset": "PASSWORD_RESET",
    "device change": "DEVICE_CHANGE",
    "analyst verdict": "ANALYST_VERDICT",
    "mfs cash-out": "MFS_CASHOUT",
    "mfs cashout": "MFS_CASHOUT",
    "card payment": "CARD_TXN",
    "bill payment": "BILL_PAY",
    "sim swap": "SIM_SWAP",
    "transfer": "TRANSFER",
    "login": "LOGIN",
}

ENUM_TEXT_MAP = {
    "elderly customers": "ELDERLY",
    "elderly": "ELDERLY",
    "student": "STUDENT",
    "students": "STUDENT",
    "salaried": "SALARIED",
    "business": "BUSINESS",
    "expat family": "EXPAT_FAMILY",
    "general": "GENERAL",
    "aged 60 or more": "60+",
    "60 or more": "60+",
    "online": "ONLINE",
    "point of sale": "POS",
    "pos": "POS",
    "npsb": "NPSB",
    "beftn": "BEFTN",
    "rtgs": "RTGS",
    "internal": "INTERNAL",
    "fraud": "FRAUD",
    "legit": "LEGIT",
}

class RuleCompilationError(Exception):
    pass

def parse_literal(raw: str) -> Any:
    raw = raw.strip()
    if raw.startswith('"') and raw.endswith('"') and len(raw) >= 2:
        return raw[1:-1]
    low = raw.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low == "null":
        return None
    if low in ENUM_TEXT_MAP:
        return ENUM_TEXT_MAP[low]
    m_num = re.match(r'^the number (-?\d+)$', raw, re.I)
    if m_num:
        return int(m_num.group(1))
    m_str = re.match(r'^the string "(.*)"$', raw, re.I)
    if m_str:
        return m_str.group(1)
    m_int = re.match(r'^(-?\d+)(?:\s*(?:taka|minutes|minute|days|day|times|time))?$', raw, re.I)
    if m_int:
        return int(m_int.group(1))
    return raw

def parse_list_items(raw: str) -> List[Any]:
    tokens = re.findall(r'"[^"]*"|-?\d+|true|false|null|[A-Za-z0-9_+-]+', raw)
    cleaned = [t for t in tokens if t.lower() not in {"or", "and", "these", "the", "number", "string"}]
    return [parse_literal(t) for t in cleaned]

def extract_outcome_and_condition(text: str) -> Tuple[str, Dict[str, Any], bool]:
    t = text.strip().rstrip(".")

    # 1. Stop flag বের করা
    if re.search(r"don't check any further rules|do not check any further rules", t, re.I):
        stop = True
    elif re.search(r"keep checking the rest", t, re.I):
        stop = False
    else:
        raise RuleCompilationError("Missing stop flag")

    # 2. Freeze flag বের করা
    freeze = bool(re.search(r"\bfreeze the account\b", t, re.I))

    # 3. Decision বের করা
    m_dec = re.search(r"\b(approve|hold|decline)\s+it\b", t, re.I)
    if not m_dec:
        raise RuleCompilationError("Missing decision")
    decision = m_dec.group(1).upper()

    # 4. Reason বের করা
    reason = None
    for phrase, code in REASON_MAP.items():
        if re.search(re.escape(phrase), t, re.I):
            reason = code
            break
    if not reason:
        raise RuleCompilationError("Missing reason")

    # 5. Condition অংশ আলাদা করা ("then" ঐচ্ছিক)
    m_if_then = re.match(
        r"^If\s+(.+?),\s*(?:then\s+)?((?:freeze the account and\s+)?(?:approve|hold|decline)\s+it\b.+)$",
        t,
        re.I,
    )
    m_when = re.match(
        r"^(?:(?:freeze the account and\s+)?(?:approve|hold|decline)\s+it\b.+?)\bwhen\s+(.+?)(?:\.\s*(?:Once|If)\b.+)?$",
        t,
        re.I,
    )
    if m_if_then:
        cond_str = m_if_then.group(1).strip()
    elif m_when:
        cond_str = m_when.group(1).strip()
    else:
        raise RuleCompilationError("Cannot split condition and outcome")

    then_obj: Dict[str, Any] = {"decision": decision, "reason": reason}
    if decision == "DECLINE" and freeze:
        then_obj["freeze"] = True

    return cond_str, then_obj, stop

def split_top_level(expr: str, sep_pattern: str) -> List[str]:
    parts = []
    in_quotes = False
    paren_depth = 0
    current = []
    i = 0
    while i < len(expr):
        ch = expr[i]
        if ch == '"':
            in_quotes = not in_quotes
            current.append(ch)
            i += 1
            continue
        if not in_quotes:
            if ch == "(":
                paren_depth += 1
            elif ch == ")" and paren_depth > 0:
                paren_depth -= 1
            if paren_depth == 0:
                m = re.match(sep_pattern, expr[i:], re.I)
                if m:
                    parts.append("".join(current).strip())
                    current = []
                    i += len(m.group(0))
                    continue
        current.append(ch)
        i += 1
    if current:
        parts.append("".join(current).strip())
    return [p for p in parts if p]

def parse_comparison(expr: str, is_ago: bool = False) -> Tuple[str, Any]:
    e = expr.strip()
    if is_ago:
        e = re.sub(r"\bago\b", "", e, flags=re.I).strip()

    if re.match(r"^is missing or null$", e, re.I):
        return "is_missing", True

    m = re.match(r"^contains any of these, ignoring case:\s*(.+)$", e, re.I)
    if m:
        return "contains_any", parse_list_items(m.group(1))

    m = re.match(r"^is one of(?:\s+these:)?\s*(.+)$", e, re.I)
    if m:
        if "empty list" in m.group(1).lower():
            return "in", []
        return "in", parse_list_items(m.group(1))

    m = re.match(r"^is none of(?:\s+these:)?\s*(.+)$", e, re.I)
    if m:
        if "empty list" in m.group(1).lower():
            return "not_in", []
        return "not_in", parse_list_items(m.group(1))

    # সংখ্যা-ভিত্তিক তুলনায় শেষের "times" বা "time" বাদ দেওয়া
    e_num = re.sub(r"\s+times?$", "", e, flags=re.I).strip()

    m = re.match(r"^(?:is )?(.+?)\s+or more$", e_num, re.I)
    if m:
        return "gte", parse_literal(m.group(1))

    m = re.match(r"^(?:is )?at least\s+(.+)$", e_num, re.I)
    if m:
        return "gte", parse_literal(m.group(1))

    m = re.match(r"^(?:is )?(.+?)\s+or less$", e_num, re.I)
    if m:
        return "lte", parse_literal(m.group(1))

    m = re.match(r"^(?:is )?no more than\s+(.+)$", e_num, re.I)
    if m:
        return "lte", parse_literal(m.group(1))

    m = re.match(r"^(?:is )?more than\s+(.+)$", e_num, re.I)
    if m:
        return "gt", parse_literal(m.group(1))

    m = re.match(r"^(?:is )?less than\s+(.+)$", e_num, re.I)
    if m:
        return "lt", parse_literal(m.group(1))

    m = re.match(r"^(?:is not equal to|is something other than)\s+(.+)$", e, re.I)
    if m:
        return "neq", parse_literal(m.group(1))

    m = re.match(r"^(?:is equal to|equals|is)\s+(.+)$", e, re.I)
    if m:
        return "eq", parse_literal(m.group(1))

    raise RuleCompilationError(f"Unknown operator expression: {e}")

def parse_leaf(clause: str) -> Dict[str, Any]:
    c = clause.strip().rstrip(",.")
    c = re.sub(r"^(?:that\s+|on top of (?:both|all) of those\s+)", "", c, flags=re.I).strip()

    # --- Event Type Shorthands ---
    m_etype = re.match(r"^it(?:'s| is) (?:a |an )?([a-zA-Z -]+)$", c, re.I)
    if m_etype:
        name = m_etype.group(1).strip().lower()
        if name in EVENT_TYPE_MAP:
            return {"fact": "event.type", "op": "eq", "value": EVENT_TYPE_MAP[name]}

    m_rail = re.match(r"^(?:it is |it's )?sent (?:by|over|via) ([A-Z]+)$", c, re.I)
    if m_rail:
        return {"fact": "event.rail", "op": "eq", "value": m_rail.group(1).upper()}

    # --- Built-in Counterparty Facts ---
    if re.search(r"transfer to a payee (?:they have|this customer has) never paid before", c, re.I):
        return {"fact": "counterparty.is_new", "op": "eq", "value": True}

    if re.search(r"analysts have confirmed this payee as a fraudster", c, re.I):
        return {"fact": "counterparty.confirmed_fraud", "op": "eq", "value": True}

    m = re.search(r"first paid this payee\s+(.+)$", c, re.I)
    if m:
        op, val = parse_comparison(m.group(1), is_ago=True)
        return {"fact": "counterparty.first_seen_days", "op": op, "value": val}

    m = re.search(r"last added this payee as a beneficiary\s+(.+)$", c, re.I)
    if m:
        op, val = parse_comparison(m.group(1), is_ago=True)
        return {"fact": "counterparty.mins_since_beneficiary_add", "op": op, "value": val}

    # --- Minutes Since Features ---
    m = re.search(r"SIM (?:was swapped|swap was)\s+(.+)$", c, re.I)
    if m:
        op, val = parse_comparison(m.group(1), is_ago=True)
        return {"fact": "f.mins_since_sim_swap", "op": op, "value": val}

    m = re.search(r"(?:last )?device change was\s+(.+)$", c, re.I)
    if m:
        op, val = parse_comparison(m.group(1), is_ago=True)
        return {"fact": "f.mins_since_device_change", "op": op, "value": val}

    m = re.search(r"(?:last )?password reset was\s+(.+)$", c, re.I)
    if m:
        op, val = parse_comparison(m.group(1), is_ago=True)
        return {"fact": "f.mins_since_reset", "op": op, "value": val}

    m = re.search(r"(?:last )?failed login was\s+(.+)$", c, re.I)
    if m:
        op, val = parse_comparison(m.group(1), is_ago=True)
        return {"fact": "f.mins_since_fail", "op": op, "value": val}

    m = re.search(r"(?:last )?successful login was\s+(.+)$", c, re.I)
    if m:
        op, val = parse_comparison(m.group(1), is_ago=True)
        return {"fact": "f.mins_since_login", "op": op, "value": val}

    m = re.search(r"(?:last )?outgoing payment.*was\s+(.+)$", c, re.I)
    if m:
        op, val = parse_comparison(m.group(1), is_ago=True)
        return {"fact": "f.mins_since_out", "op": op, "value": val}

    # --- Time-Window Count / Sum / Max / Distinct Features ---
    m = re.search(r"failed to log in\s+(.+?)\s+in the (\d+) minutes before this (?:one|event)", c, re.I)
    if m:
        op, val = parse_comparison(m.group(1))
        n = int(m.group(2))
        return {"fact": "f.failed_25m" if n == 25 else f"f.failed_logins_{n}m", "op": op, "value": val}

    m = re.search(r"(?:earlier )?failed logins of the same customer.*in the (\d+) minutes before this (?:one|event)\s+(.+)$", c, re.I)
    if m:
        n = int(m.group(1))
        op, val = parse_comparison(m.group(2))
        return {"fact": "f.failed_25m" if n == 25 else f"f.failed_logins_{n}m", "op": op, "value": val}

    m = re.search(r"(?:sent|made)\s+(.+?)\s+outgoing payments? (?:\([^)]*\)\s*)?in the (\d+) minutes before this (?:one|event)", c, re.I)
    if m:
        op, val = parse_comparison(m.group(1))
        n = int(m.group(2))
        return {"fact": "f.out_cnt_60m" if n == 60 else f"f.out_count_{n}m", "op": op, "value": val}

    m = re.search(r"number of (?:earlier )?outgoing payments? (?:\([^)]*\)\s*)?(?:of|from) the same account in the (\d+) minutes before this (?:one|event)\s+(.+)$", c, re.I)
    if m:
        n = int(m.group(1))
        op, val = parse_comparison(m.group(2))
        return {"fact": "f.out_cnt_60m" if n == 60 else f"f.out_count_{n}m", "op": op, "value": val}

    m = re.search(r"sum of.*transfers.*(?:new payees|never paid before|first_seen is missing or null).*in the 90 minutes before this (?:one|event)\s+(.+)$", c, re.I)
    if m:
        op, val = parse_comparison(m.group(1))
        return {"fact": "f.out_new_sum_90m", "op": op, "value": val}

    m = re.search(r"sum of (?:earlier )?outgoing payments?.*in the (\d+) minutes before this (?:one|event)(?:,\s*(?:including|also counting) this (?:one|event))?\s+(.+)$", c, re.I)
    if m:
        n = int(m.group(1))
        op, val = parse_comparison(m.group(2))
        if ("including" in c.lower() or "also counts" in c.lower() or "also counting" in c.lower()) and n == 30:
            return {"fact": "f.out_sum_30m_inc", "op": op, "value": val}
        return {"fact": f"f.out_sum_{n}m", "op": op, "value": val}

    m = re.search(r"sum of.*(?:transfers or logins|same customer).*in the 60 minutes before this (?:one|event)\s+(.+)$", c, re.I)
    if m:
        op, val = parse_comparison(m.group(1))
        return {"fact": "f.cust_amt_60m", "op": op, "value": val}

    m = re.search(r"(?:earlier )?card payments.*(?:at most 100|100 or less).*in the 10 minutes before this (?:one|event)\s+(.+)$", c, re.I)
    if m:
        op, val = parse_comparison(m.group(1))
        return {"fact": "f.small_card_10m", "op": op, "value": val}

    m = re.search(r"(?:earlier )?card payments.*in the (\d+) minutes before this (?:one|event)\s+(.+)$", c, re.I)
    if m:
        n = int(m.group(1))
        op, val = parse_comparison(m.group(2))
        mapping = {5: "f.card_cnt_5m", 10: "f.card_count_10m", 15: "f.card_txn_15m", 30: "f.card_30m"}
        return {"fact": mapping.get(n, f"f.card_count_{n}m"), "op": op, "value": val}

    m = re.search(r"largest.*card payment.*in the (\d+) minutes before this (?:one|event)\s+(.+)$", c, re.I)
    if m:
        n = int(m.group(1))
        op, val = parse_comparison(m.group(2))
        return {"fact": f"f.card_max_{n}m", "op": op, "value": val}

    m = re.search(r"(?:earlier )?bill payments.*in the 20 minutes before this (?:one|event)\s+(.+)$", c, re.I)
    if m:
        op, val = parse_comparison(m.group(1))
        return {"fact": "f.bills_20m", "op": op, "value": val}

    m = re.search(r"different.*agents.*MFS cash-outs.*in the 90 minutes before this (?:one|event)\s+(.+)$", c, re.I)
    if m:
        op, val = parse_comparison(m.group(1))
        return {"fact": "f.agents_90m", "op": op, "value": val}

    m = re.search(r"largest.*MFS cash-out.*in the 45 minutes before this (?:one|event)\s+(.+)$", c, re.I)
    if m:
        op, val = parse_comparison(m.group(1))
        return {"fact": "f.cash_max_45m", "op": op, "value": val}

    m = re.search(r"(?:earlier )?MFS cash-outs of the same customer.*in the 60 minutes before this (?:one|event)\s+(.+)$", c, re.I)
    if m:
        op, val = parse_comparison(m.group(1))
        return {"fact": "f.cash_count_60m", "op": op, "value": val}

    m = re.search(r"(?:earlier )?MFS cash-outs.*in the 10 minutes before this (?:one|event)\s+(.+)$", c, re.I)
    if m:
        op, val = parse_comparison(m.group(1))
        return {"fact": "f.cashouts_10m", "op": op, "value": val}

    m = re.search(r"different.*(?:accounts|senders).*same payee.*in the (\d+) minutes before this (?:one|event)\s+(.+)$", c, re.I)
    if m:
        n = int(m.group(1))
        op, val = parse_comparison(m.group(2))
        if n == 60 and any(w in c.lower() for w in ["does not count", "not counting", "excluding"]):
            return {"fact": "f.payers_60m", "op": op, "value": val}
        mapping = {15: "f.senders_15m", 30: "f.cp_senders_30m", 60: "f.senders_to_cp_60m"}
        return {"fact": mapping.get(n, f"f.senders_to_cp_{n}m"), "op": op, "value": val}

    m = re.search(r"different.*devices.*same customer.*in the 60 minutes before this (?:one|event)\s+(.+)$", c, re.I)
    if m:
        op, val = parse_comparison(m.group(1))
        return {"fact": "f.devices_60m", "op": op, "value": val}

    m = re.search(r"different.*customers.*same device.*in the 60 minutes before this (?:one|event)\s+(.+)$", c, re.I)
    if m:
        op, val = parse_comparison(m.group(1))
        return {"fact": "f.dev_people_60m", "op": op, "value": val}

    m = re.search(r"(?:earlier )?failed logins of the same device.*in the 30 minutes before this (?:one|event)\s+(.+)$", c, re.I)
    if m:
        op, val = parse_comparison(m.group(1))
        return {"fact": "f.dev_fail_30m", "op": op, "value": val}

    m = re.search(r"(?:at least 10000|10000 or more).*same device.*in the 60 minutes before this (?:one|event)\s+(.+)$", c, re.I)
    if m:
        op, val = parse_comparison(m.group(1))
        return {"fact": "f.dev_big_60m", "op": op, "value": val}

    m = re.search(r"largest.*transfer.*in the 60 minutes before this (?:one|event)\s+(.+)$", c, re.I)
    if m:
        op, val = parse_comparison(m.group(1))
        return {"fact": "f.tr_max_60m", "op": op, "value": val}

    fact_key, remainder = identify_fact_and_remainder(c)
    op, val = parse_comparison(remainder)
    return {"fact": fact_key, "op": op, "value": val}

def identify_fact_and_remainder(clause: str) -> Tuple[str, str]:
    patterns = [
        (r"^(?:the )?event type\s+(.+)$", "event.type"),
        (r"^(?:the )?amount\s+(.+)$", "event.amount"),
        (r"^(?:the )?account(?: id)?\s+(.+)$", "event.account_id"),
        (r"^(?:the )?customer(?:'s)? segment\s+(.+)$", "event.customer.segment"),
        (r"^(?:the )?customer(?:'s)? age band\s+(.+)$", "event.customer.age_band"),
        (r"^(?:the )?account age in days\s+(.+)$", "event.customer.account_age_days"),
        (r"^(?:the )?days since (?:the customer was )?last active(?: before tonight)?\s+(.+)$", "event.customer.last_active_days"),
        (r"^(?:the )?(?:customer's )?average monthly outgoing amount\s+(.+)$", "event.customer.avg_monthly_out"),
        (r"^(?:the )?(?:customer's )?(?:home|usual) (?:city or district|geo|location)\s+(.+)$", "event.customer.home_geo"),
        (r"^(?:the )?(?:event )?(?:city or district|geo|location)\s+(.+)$", "event.geo"),
        (r"^(?:the )?device(?: used| id)?\s+(.+)$", "event.device_id"),
        (r"^(?:the )?transfer rail\s+(.+)$", "event.rail"),
        (r"^(?:the )?memo of the latest earlier transfer or MFS cash-out\s+(.+)$", "f.last_out_memo"),
        (r"^(?:the )?memo of the latest earlier transfer\s+(.+)$", "f.last_memo"),
        (r"^(?:the )?memo\s+(.+)$", "event.memo"),
        (r"^(?:the )?payee(?:'s)? account(?: id)?\s+(.+)$", "event.counterparty.account_id"),
        (r"^(?:the )?payee(?:'s)? bank\s+(.+)$", "event.counterparty.bank"),
        (r"^(?:the )?payee(?:'s)? name\s+(.+)$", "event.counterparty.name"),
        (r"^(?:the )?MFS agent(?: id)?\s+(.+)$", "event.agent_id"),
        (r"^(?:the )?card(?: used| id)?\s+(.+)$", "event.card_id"),
        (r"^(?:the )?merchant(?:'s)? category\s+(.+)$", "event.merchant.category"),
        (r"^(?:the )?merchant(?:'s)? country\s+(.+)$", "event.merchant.country"),
        (r"^(?:the )?merchant(?: id)?\s+(.+)$", "event.merchant.id"),
        (r"^(?:the )?entry mode\s+(.+)$", "event.entry_mode"),
        (r"^(?:the )?biller category\s+(.+)$", "event.biller_category"),
        (r"^(?:the )?(?:salary )?source country\s+(.+)$", "event.source_country"),
        (r"^(?:the )?(?:salary )?source\s+(.+)$", "event.source"),
        (r"^whether (?:the )?login (?:worked|succeeded)\s+(.+)$", "event.success"),
        (r"^(?:the )?old device(?: id)?\s+(.+)$", "event.old_device_id"),
        (r"^(?:the )?new device of the latest earlier device change\s+(.+)$", "f.new_device"),
        (r"^(?:the )?new device(?: id)?\s+(.+)$", "event.new_device_id"),
        (r"^(?:the )?method of the latest earlier password reset\s+(.+)$", "f.last_reset_method"),
        (r"^(?:the )?(?:password )?reset method\s+(.+)$", "event.method"),
        (r"^(?:the )?(?:saved payee's|beneficiary) bank\s+(.+)$", "event.beneficiary.bank"),
        (r"^(?:the )?(?:saved payee's|beneficiary) name\s+(.+)$", "event.beneficiary.name"),
        (r"^(?:the )?verdict\s+(.+)$", "event.verdict"),
        (r"^(?:the )?available balance\s+(.+)$", "account.balance"),
        (r"^(?:the )?hour (?:a clock )?in Dhaka(?: showed)?\s+(.+)$", "txn.hour"),
        (r"^whether (?:the )?(?:location|geo) is (?:the customer's )?home\s+(.+)$", "txn.geo_is_home"),
        (r"^(?:the )?amount as a percentage of (?:the customer's )?monthly average\s+(.+)$", "txn.amount_pct_of_monthly_avg"),
        (r"^whether (?:the )?payee is new\s+(.+)$", "counterparty.is_new"),
        (r"^(?:the )?days since (?:the )?payee was first seen\s+(.+)$", "counterparty.first_seen_days"),
        (r"^whether (?:the )?payee is confirmed fraud\s+(.+)$", "counterparty.confirmed_fraud"),
        (r"^(?:the )?minutes since (?:the )?payee was added as a beneficiary\s+(.+)$", "counterparty.mins_since_beneficiary_add"),
    ]
    for pat, fact in patterns:
        m = re.match(pat, clause, re.I)
        if m:
            return fact, m.group(1)

    m_unknown = re.match(r"^(?:the )?([a-zA-Z0-9_ -]+?)\s+(is .+|equals .+|contains .+|more than .+|less than .+|at least .+|no more than .+)$", clause, re.I)
    if m_unknown:
        return f"unknown.{m_unknown.group(1).strip().replace(' ', '_')}", m_unknown.group(2)

    raise RuleCompilationError(f"Cannot map clause to keyword: {clause}")

def parse_condition(cond_str: str) -> Dict[str, Any]:
    s = cond_str.strip().rstrip(",.")

    m_not = re.match(r"^it is not the case that\s+(.+)$", s, re.I)
    if m_not:
        return {"not": parse_condition(m_not.group(1))}

    m_list_all = re.match(r"^(?:all of these|two things come together|three things come together|four things come together|five things come together):\s*(.+)$", s, re.I)
    if m_list_all:
        parts = split_top_level(m_list_all.group(1), r",\s*(?:and\s+)?|\s+and\s+")
        return {"all": [parse_condition(p) for p in parts]}

    m_list_any = re.match(r"^any one of these:\s*(.+)$", s, re.I)
    if m_list_any:
        parts = split_top_level(m_list_any.group(1), r",\s*(?:or\s+)?|\s+or\s+(?!(?:more|less|null)\b)")
        return {"any": [parse_condition(p) for p in parts]}

    and_parts = split_top_level(s, r",\s+and\s+(?:on top of (?:both|all) of those\s+)?|\s+and\s+(?=either\b|it is\b|the\b|this\b|their\b|if\b|whether\b)")
    if len(and_parts) > 1:
        return {"all": [parse_condition(p) for p in and_parts]}

    m_either = re.match(r"^either\s+(.+)$", s, re.I)
    if m_either:
        or_parts = split_top_level(m_either.group(1), r"\s+or\s+(?!(?:more|less|null)\b)")
        if len(or_parts) > 1:
            return {"any": [parse_condition(p) for p in or_parts]}

    or_parts = split_top_level(s, r"\s+or\s+(?!(?:more|less|null)\b)")
    if len(or_parts) > 1:
        return {"any": [parse_condition(p) for p in or_parts]}

    return parse_leaf(s)

def compile_ruleset(ruleset_json: Dict[str, Any]) -> Dict[str, Any]:
    compiled_rules = []
    for r in ruleset_json.get("rules", []):
        cond_str, then_obj, stop = extract_outcome_and_condition(r["text"])
        when_ast = parse_condition(cond_str)
        compiled_rules.append({
            "id": r["id"],
            "priority": r["priority"],
            "enabled": r["enabled"],
            "when": when_ast,
            "then": then_obj,
            "stop": stop,
        })
    compiled_rules.sort(key=lambda x: (x["priority"], x["id"]))
    return {
        "version": ruleset_json["version"],
        "default": ruleset_json["default"],
        "rules": compiled_rules,
    }
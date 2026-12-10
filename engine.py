import asyncio
from typing import Any, Dict, List, Optional, Set, Tuple
from features import (
    DHAKA_TZ,
    MONEY_IN_TYPES,
    MONEY_OUT_TYPES,
    MONEY_TYPES,
    compute_single_fact,
    eval_condition,
    extract_referenced_facts,
    parse_ts,
)
from parser import RuleCompilationError, compile_ruleset

class SessionState:
    def __init__(self, session_id: str):
        self.session_id = session_id
        self.next_seq = 1
        self.cond = asyncio.Condition()
        self.waiting_seqs: Set[int] = set()
        self.gap_timers: Dict[int, asyncio.Task] = {}

        # Idempotency স্টোরেজ: seq -> (http_status, response_dict, canonical_payload_str)
        self.processed: Dict[int, Tuple[int, Dict[str, Any], str]] = {}

        # Bank State
        self.config: Dict[str, Any] = {}
        self.accounts: Dict[str, Dict[str, Any]] = {}  # account_id -> {customer_id, balance, frozen}
        self.ruleset: Dict[str, Any] = {"version": "empty", "default": {"decision": "APPROVE", "reason": "NONE"}, "rules": []}
        self.history: List[Dict[str, Any]] = []
        self.holds_by_hour: Dict[str, int] = {}  # "YYYY-MM-DD-HH" -> count
        self.open_holds: Dict[int, Dict[str, Any]] = {}  # seq -> {account_id, amount, is_internal, cp_account_id}
        self.confirmed_fraud_payees: Set[str] = set()

    def process_event(self, event: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        etype = event["type"]

        # 1. SESSION_START
        if etype == "SESSION_START":
            cfg = event["config"]
            self.config = cfg
            for acc in cfg["accounts"]:
                self.accounts[acc["account_id"]] = {
                    "customer_id": acc["customer_id"],
                    "balance": acc["balance"],
                    "frozen": False,
                }
            try:
                self.ruleset = compile_ruleset(cfg["rules"])
            except Exception:
                self.ruleset = {
                    "version": cfg["rules"]["version"],
                    "default": cfg["rules"]["default"],
                    "rules": [],
                }
                self.history.append(event)
                return 422, {"error": "COMPILATION_FAILED"}

            self.history.append(event)
            return 200, {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}

        # 2. RULES_UPDATE
        if etype == "RULES_UPDATE":
            try:
                self.ruleset = compile_ruleset(event["rules"])
            except Exception:
                self.history.append(event)
                return 422, {"error": "COMPILATION_FAILED"}

            self.history.append(event)
            return 200, {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}

        # 3. ANALYST_VERDICT
        if etype == "ANALYST_VERDICT":
            ref_seq = event["ref_seq"]
            verdict = event["verdict"]

            # যদি ref_seq কোনো TRANSFER হয় এবং verdict FRAUD হয় -> payee fraudster
            for h in self.history:
                if h["seq"] == ref_seq and h["type"] == "TRANSFER" and verdict == "FRAUD":
                    self.confirmed_fraud_payees.add(h["counterparty"]["account_id"])
                    break

            if ref_seq in self.open_holds:
                hold_info = self.open_holds.pop(ref_seq)
                if verdict == "FRAUD":
                    # রিজার্ভ করা টাকা ফেরত দাও
                    self.accounts[hold_info["account_id"]]["balance"] += hold_info["amount"]
                elif verdict == "LEGIT":
                    # টাকা স্থায়ীভাবে কাটা হলো; INTERNAL হলে প্রাপককে ক্রেডিট দাও
                    if hold_info["is_internal"] and hold_info["cp_account_id"] in self.accounts:
                        self.accounts[hold_info["cp_account_id"]]["balance"] += hold_info["amount"]

            self.history.append(event)
            return 200, {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}

        # 4. Non-Money Events
        if etype not in MONEY_TYPES:
            self.history.append(event)
            return 200, {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}

        # --- 5. Money Events: 7-Step Decision Pipeline ---
        acc_id = event["account_id"]
        amount = event["amount"]
        acc = self.accounts[acc_id]

        # Step 1: Money coming in
        if etype in MONEY_IN_TYPES:
            acc["balance"] += amount
            self.history.append(event)
            return 200, {
                "decision": "APPROVE",
                "reason_codes": ["NONE"],
                "matched_rules": [],
                "actions": [],
                "balance_after": acc["balance"],
                "explanation": f"Approved incoming {etype} of {amount} Taka.",
            }

        # Step 2: Frozen account
        if acc["frozen"]:
            self.history.append(event)
            return 200, {
                "decision": "DECLINE",
                "reason_codes": ["ACCOUNT_FROZEN"],
                "matched_rules": [],
                "actions": [],
                "balance_after": acc["balance"],
                "explanation": "Declined because source account is frozen.",
            }

        # Step 3: Insufficient funds
        if acc["balance"] < amount:
            self.history.append(event)
            return 200, {
                "decision": "DECLINE",
                "reason_codes": ["INSUFFICIENT_FUNDS"],
                "matched_rules": [],
                "actions": [],
                "balance_after": acc["balance"],
                "explanation": "Declined due to insufficient available balance.",
            }

        # Step 4: Rule engine
        enabled_rules = [r for r in self.ruleset["rules"] if r["enabled"]]
        referenced_facts: Set[str] = set()
        for r in enabled_rules:
            extract_referenced_facts(r["when"], referenced_facts)

        facts_output: Dict[str, Any] = {}
        for f_name in sorted(referenced_facts):
            if not f_name.startswith("unknown."):
                facts_output[f_name] = compute_single_fact(f_name, event, self.history, self)

        matched_rules: List[str] = []
        matched_reasons: List[str] = []
        should_freeze = False
        decision = self.ruleset["default"]["decision"]
        default_reason = self.ruleset["default"]["reason"]

        for r in enabled_rules:
            if eval_condition(r["when"], event, facts_output):
                matched_rules.append(r["id"])
                decision = r["then"]["decision"]
                r_reason = r["then"]["reason"]
                if r_reason != "NONE" and r_reason not in matched_reasons:
                    matched_reasons.append(r_reason)
                if decision == "DECLINE" and r["then"].get("freeze"):
                    should_freeze = True
                if r["stop"]:
                    break

        if not matched_rules:
            reason_codes = [default_reason]
        else:
            reason_codes = matched_reasons if matched_reasons else ["NONE"]

        # Step 5: Hold capacity
        dhaka_dt = parse_ts(event["ts"]).astimezone(DHAKA_TZ)
        hour_key = dhaka_dt.strftime("%Y-%m-%d-%H")
        cap = self.config.get("hold_capacity_per_hour", 0)

        if decision == "HOLD":
            used = self.holds_by_hour.get(hour_key, 0)
            if used >= cap:
                decision = "APPROVE"
                reason_codes = ["HOLD_CAPACITY_EXCEEDED"]
            else:
                self.holds_by_hour[hour_key] = used + 1

        # Step 6: Freeze
        actions: List[Dict[str, str]] = []
        if decision == "DECLINE" and should_freeze:
            acc["frozen"] = True
            actions.append({"type": "FREEZE", "account_id": acc_id})

        # Step 7: Apply and store
        is_internal = etype == "TRANSFER" and event.get("rail") == "INTERNAL"
        cp_acc_id = event.get("counterparty", {}).get("account_id")

        if decision == "APPROVE":
            acc["balance"] -= amount
            if is_internal and cp_acc_id in self.accounts:
                self.accounts[cp_acc_id]["balance"] += amount
        elif decision == "HOLD":
            acc["balance"] -= amount
            self.open_holds[event["seq"]] = {
                "account_id": acc_id,
                "amount": amount,
                "is_internal": is_internal,
                "cp_account_id": cp_acc_id,
            }

        self.history.append(event)
        facts_summary = ", ".join(f"{k}={facts_output[k]}" for k in facts_output)
        explanation = f"{decision} by {', '.join(matched_rules) if matched_rules else 'DEFAULT'} ({', '.join(reason_codes)}); facts: {facts_summary}."

        return 200, {
            "decision": decision,
            "reason_codes": reason_codes,
            "matched_rules": matched_rules,
            "actions": actions,
            "balance_after": acc["balance"],
            "facts": facts_output,
            "explanation": explanation,
        }
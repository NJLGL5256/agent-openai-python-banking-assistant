"""Operator-only back-office CLI. No public server, guessed endpoints, or token issuer."""
import argparse
import json
import os
from pathlib import Path

from .core import Adapter, BankHTTPS, Blocked, Contract, Store, digest, load_json


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("ready", "readback", "prepare", "submit", "status"))
    parser.add_argument("--account-id")
    parser.add_argument("--request-id")
    parser.add_argument("--payload-file", type=Path)
    parser.add_argument("--approval-file", type=Path)
    parser.add_argument("--fee-reserve")
    parser.add_argument("--additional-reserve")
    args = parser.parse_args()
    try:
        names = ("BANK_CONTRACT_FILE", "BANK_CONTRACT_SHA256", "BANK_POLICY_FILE", "BANK_POLICY_SHA256", "BANK_JOURNAL_DIRECTORY")
        missing = [name for name in names if not os.environ.get(name)]
        if missing:
            raise Blocked("PRIVATE_CONFIGURATION_REQUIRED: " + ", ".join(missing))
        contract = Contract(Path(os.environ["BANK_CONTRACT_FILE"]), os.environ["BANK_CONTRACT_SHA256"])
        raw = Path(os.environ["BANK_POLICY_FILE"]).read_bytes()
        if digest(raw) != os.environ["BANK_POLICY_SHA256"].lower():
            raise Blocked("POLICY_PIN_MISMATCH")
        policy = load_json(raw)
        if args.command == "ready":
            # Integrity/configuration only, never labels a bank entitlement VERIFIED.
            if policy["contract_sha256"] != contract.sha256:
                raise Blocked("POLICY_CONTRACT_MISMATCH")
            for name in ("readback", "submit", "status"):
                contract.operation(name)
            print(json.dumps({"state": "CONFIGURATION_PINS_CHECKED", "bank_entitlement_verified": False,
                              "bank_request_sent": False, "live_submissions_enabled": policy.get("live_submissions_enabled") is True}))
            return 0
        adapter = Adapter(contract, policy, BankHTTPS(contract), Store(Path(os.environ["BANK_JOURNAL_DIRECTORY"])))
        if args.command == "readback":
            if not args.account_id:
                raise Blocked("ACCOUNT_ID_REQUIRED")
            result = adapter.readback(args.account_id)
        elif args.command == "status":
            if not args.request_id:
                raise Blocked("REQUEST_ID_REQUIRED")
            result = adapter.reconcile(args.request_id)
        else:
            if not args.payload_file or not args.request_id or args.fee_reserve is None or args.additional_reserve is None:
                raise Blocked("EXACT_PAYLOAD_REFERENCE_AND_RESERVES_REQUIRED")
            body = load_json(args.payload_file.read_bytes())
            if args.command == "prepare":
                result = adapter.prepare(body, args.request_id, args.fee_reserve, args.additional_reserve)
            else:
                if not args.approval_file:
                    raise Blocked("SIGNED_EXACT_TRANSACTION_APPROVAL_REQUIRED")
                result = adapter.submit(body, args.request_id, args.fee_reserve, args.additional_reserve,
                                        load_json(args.approval_file.read_bytes()))
        print(json.dumps(result, sort_keys=True, allow_nan=False))
        return 0
    except (Blocked, OSError, KeyError, TypeError, ValueError) as exc:
        # Only deliberate Blocked codes are printable, never credentials/native exception bodies.
        code = str(exc) if isinstance(exc, Blocked) else "CONFIGURATION_OR_SCHEMA_INCOMPLETE"
        print(json.dumps({"state": "BLOCKED", "reason": code, "bank_entitlement_revoked": False}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

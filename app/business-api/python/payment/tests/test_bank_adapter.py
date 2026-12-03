"""Synthetic contracts only. No bank calls, production credentials, or approval keys."""
import base64
import copy
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import MagicMock, patch
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from bank_adapter.core import Adapter, BankHTTPS, Blocked, Contract, NoRedirect, Reply, Store, amount, canonical, digest, load_json


class ScriptedBank:
    def __init__(self, accounts):
        self.accounts = accounts
        self.posts = 0
        self.submit_status = 202
        self.submit_body = {"id": "SYNTHETIC-BANK-ID", "reference": "request_0001", "state": "queued"}
        self.timeout = False
        self.read_status = 200

    def request(self, method, url, body, headers):
        if method == "POST":
            self.posts += 1
            if self.timeout:
                raise TimeoutError("Synthetic unknown outcome")
            return Reply(self.submit_status, canonical(self.submit_body))
        if "/status/" in url:
            return Reply(200, canonical({"id": "SYNTHETIC-BANK-ID", "reference": "request_0001", "state": "settled"}))
        return Reply(self.read_status, canonical(self.accounts[url.rsplit("/", 1)[-1]]))


class Fixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.now = datetime(2026, 12, 3, 8, tzinfo=timezone.utc)
        evidence = self.root / "synthetic-contract-evidence.txt"
        evidence.write_text("SYNTHETIC TEST FIXTURE, NOT A BANK-ISSUED CONTRACT")
        fields = {x: "/" + x for x in ("account_id", "holder_id", "party_id", "as_of", "acknowledgment_id",
                  "status", "restrictions", "permissions", "limits", "currency", "available_amount",
                  "available_wire_amount", "withdrawable_cash_amount")}
        request_fields = {x: "/" + x for x in ("request_id", "source_account_id", "destination_account_id", "amount", "currency", "rail")}
        statuses = {"queued": "PENDING", "accepted": "ACCEPTED", "settled": "SETTLED", "declined": "REJECTED"}
        self.config = {"environment": "production", "authentication": "oauth_mtls", "request_signing": "not_required",
            "response_authentication": "tls",
            "origin": "https://api.bank.example", "provider_contract_evidence": {"path": str(evidence), "sha256": digest(evidence.read_bytes())},
            "operations": {
                "readback": {"method": "GET", "path": "/synthetic/accounts/{reference}", "fields": fields},
                "submit": {"method": "POST", "path": "/synthetic/transfers", "request_fields": request_fields,
                           "response_fields": {"acknowledgment_id": "/id", "status": "/state", "request_id": "/reference"},
                           "idempotency_header": "X-Synthetic-Request-ID", "successful_http_statuses": [200, 202], "status_mapping": statuses},
                "status": {"method": "GET", "path": "/synthetic/status/{reference}",
                           "response_fields": {"acknowledgment_id": "/id", "status": "/state", "request_id": "/reference"}, "status_mapping": statuses}}}
        self.contract = self.make_contract()
        self.keys = {who: Ed25519PrivateKey.generate() for who in ("principal-test", "second-test")}
        self.policy = {"contract_sha256": self.contract.sha256, "entity_ref": "SYNTHETIC-ENTITY",
            "holder_id": "SYNTHETIC-HOLDER", "party_id": "SYNTHETIC-PARTY", "account_ids": ["1000", "2000"],
            "currency_decimal_places": {"USD": 2}, "rail_permissions": {"WIRE": "synthetic-wire-permission", "ACH": "synthetic-ach-permission"},
            "active_account_statuses": ["open"], "max_readback_age_seconds": 120, "max_approval_seconds": 300,
            "live_submissions_enabled": True, "required_approver_ids": list(self.keys),
            "approver_public_keys": {who: base64.b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode() for who, key in self.keys.items()}}
        account = {"holder_id": "SYNTHETIC-HOLDER", "party_id": "SYNTHETIC-PARTY", "as_of": self.now.isoformat(),
                   "acknowledgment_id": "SYNTHETIC-READBACK-ID", "status": "open", "restrictions": [],
                   "permissions": ["synthetic-wire-permission", "synthetic-ach-permission"],
                   "limits": {"synthetic-wire-permission": "1000.00", "synthetic-ach-permission": "1000.00"},
                   "currency": "USD", "available_amount": "1000.00", "available_wire_amount": "1000.00", "withdrawable_cash_amount": "1000.00"}
        self.accounts = {key: {**copy.deepcopy(account), "account_id": key} for key in ("1000", "2000")}
        self.bank = ScriptedBank(self.accounts)
        self.store = Store(self.root / "journal")
        self.addCleanup(self.store.db.close)
        self.adapter = Adapter(self.contract, self.policy, self.bank, self.store, clock=lambda: self.now)
        self.native = {"request_id": "request_0001", "source_account_id": "1000", "destination_account_id": "2000",
                       "amount": "100.00", "currency": "USD", "rail": "WIRE"}

    def make_contract(self):
        path = self.root / "contract.json"
        path.write_bytes(canonical(self.config))
        return Contract(path, digest(path.read_bytes()))

    def approval(self):
        intent = self.adapter.prepare(self.native, "request_0001", "5.00", "10.00")["intent"]
        envelope = {"intent_sha256": digest(canonical(intent)), "issued_at": (self.now-timedelta(seconds=1)).isoformat(),
                    "expires_at": (self.now+timedelta(seconds=60)).isoformat()}
        return {"envelope": envelope, "signatures": [{"approver_id": who, "signature": base64.b64encode(key.sign(canonical(envelope))).decode()} for who, key in self.keys.items()]}

    def submit(self, approval=None):
        return self.adapter.submit(self.native, "request_0001", "5.00", "10.00", approval or self.approval())

    def blocked_without_post(self, pattern, fn=None):
        with self.assertRaisesRegex(Blocked, pattern):
            (fn or self.submit)()
        self.assertEqual(self.bank.posts, 0)

    def test_prepare_never_contacts_bank(self):
        self.assertEqual(self.adapter.prepare(self.native, "request_0001", "5.00", "10.00")["state"], "PREPARED_NOT_SUBMITTED")
        self.assertEqual(self.bank.posts, 0)
        self.assertFalse(list((self.root / "journal").glob("*.body")))

    def test_submit_requires_native_ack_and_does_not_call_pending_settled(self):
        result = self.submit()
        self.assertEqual(result["state"], "PENDING")
        self.assertEqual(self.bank.posts, 1)
        self.assertEqual(len(list((self.root / "journal").glob("*.body"))), 4)

    def test_restart_does_not_resubmit(self):
        first = self.submit()
        restarted = Store(self.root / "journal")
        self.addCleanup(restarted.db.close)
        self.adapter.store = restarted
        self.assertEqual(self.submit(), first)
        self.assertEqual(self.bank.posts, 1)

    def test_concurrent_duplicate_requests_post_once(self):
        approved = self.approval()
        def run(_):
            store = Store(self.root / "journal")
            try:
                adapter = Adapter(self.contract, self.policy, self.bank, store, clock=lambda: self.now)
                return adapter.submit(self.native, "request_0001", "5.00", "10.00", approved)
            finally:
                store.db.close()
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(run, range(2)))
        self.assertEqual(self.bank.posts, 1)
        self.assertTrue(all(x["state"] in ("SENDING", "PENDING") for x in results))

    def test_unrelated_existing_database_is_not_modified(self):
        root = self.root / "other-db"; root.mkdir()
        db = sqlite3.connect(root / "requests.sqlite3")
        db.execute("CREATE TABLE historical_receipts (id TEXT)"); db.commit(); db.close()
        before = (root / "requests.sqlite3").read_bytes()
        with self.assertRaisesRegex(Blocked, "EXISTING_DATABASE_IS_NOT_THIS_ADAPTER_JOURNAL"):
            Store(root)
        self.assertEqual((root / "requests.sqlite3").read_bytes(), before)

    def test_unknown_timeout_does_not_retry_and_can_reconcile(self):
        self.bank.timeout = True
        self.assertEqual(self.submit()["state"], "UNKNOWN")
        self.assertEqual(self.submit()["state"], "UNKNOWN")
        self.assertEqual(self.bank.posts, 1)
        self.assertEqual(self.adapter.reconcile("request_0001")["state"], "SETTLED")
        self.assertEqual(self.bank.posts, 1)

    def test_reused_id_different_amount_rejected(self):
        self.submit()
        self.native["amount"] = "101.00"
        with self.assertRaisesRegex(Blocked, "REQUEST_ID_REUSED"):
            self.submit()
        self.assertEqual(self.bank.posts, 1)

    def test_tampered_payload_after_approval(self):
        approved = self.approval()
        self.native["amount"] = "101.00"
        self.blocked_without_post("APPROVAL_PAYLOAD_MISMATCH", lambda: self.submit(approved))

    def test_one_signature_rejected(self):
        approved = self.approval(); approved["signatures"].pop()
        self.blocked_without_post("DUAL_APPROVAL_MISSING", lambda: self.submit(approved))

    def test_same_signer_twice_rejected(self):
        approved = self.approval(); approved["signatures"][1] = approved["signatures"][0]
        self.blocked_without_post("DUPLICATE_OR_UNAUTHORIZED", lambda: self.submit(approved))

    def test_same_key_under_two_ids_rejected(self):
        keys = self.policy["approver_public_keys"]
        keys["second-test"] = keys["principal-test"]
        self.blocked_without_post("DISTINCT_APPROVER_KEYS")

    def test_wrong_signature_rejected(self):
        approved = self.approval(); approved["signatures"][0]["signature"] = base64.b64encode(b"x"*64).decode()
        self.blocked_without_post("APPROVAL_SIGNATURE_INVALID", lambda: self.submit(approved))

    def test_expired_approval_rejected(self):
        approved = self.approval(); self.now += timedelta(minutes=10)
        self.blocked_without_post("APPROVAL_NOT_CURRENT", lambda: self.submit(approved))

    def test_missing_live_activation_rejected(self):
        self.policy["live_submissions_enabled"] = False
        self.blocked_without_post("LIVE_SUBMISSIONS_NOT_ACTIVATED")

    def test_other_legal_owner_rejected(self):
        self.accounts["2000"]["holder_id"] = "OTHER-LEGAL-OWNER"
        self.blocked_without_post("BANK_HOLDER_OR_PARTY_MAPPING_MISMATCH")

    def test_other_bank_party_rejected(self):
        self.accounts["1000"]["party_id"] = "OTHER-PARTY"
        self.blocked_without_post("BANK_HOLDER_OR_PARTY_MAPPING_MISMATCH")

    def test_unlinked_account_rejected(self):
        self.native["destination_account_id"] = "9999"
        self.blocked_without_post("OWN_ENTITY_ACCOUNT_PAIR_REQUIRED")

    def test_noncurrent_readback_rejected(self):
        self.accounts["1000"]["as_of"] = (self.now-timedelta(hours=1)).isoformat()
        self.blocked_without_post("BANK_READBACK_NOT_CURRENT")

    def test_transport_failure_is_not_revocation(self):
        self.bank.read_status = 401
        self.blocked_without_post("BANK_READBACK_HTTP_ERROR")
        self.assertTrue(list((self.root / "journal").glob("*.body")))

    def test_missing_bank_ack_rejected(self):
        self.accounts["1000"]["acknowledgment_id"] = ""
        self.blocked_without_post("BANK_ACKNOWLEDGMENT_MISSING")

    def test_restrictions_rejected(self):
        self.accounts["1000"]["restrictions"] = ["SYNTHETIC-HOLD"]
        self.blocked_without_post("STATUS_OR_RESTRICTIONS")

    def test_closed_account_rejected(self):
        self.accounts["1000"]["status"] = "closed"
        self.blocked_without_post("STATUS_OR_RESTRICTIONS")

    def test_missing_wire_permission_rejected(self):
        self.accounts["1000"]["permissions"] = ["synthetic-ach-permission"]
        self.blocked_without_post("BANK_RAIL_PERMISSION_NOT_CONFIRMED")

    def test_insufficient_wire_cash_rejected_even_with_larger_display_balance(self):
        self.accounts["1000"]["available_wire_amount"] = "50.00"
        self.blocked_without_post("BANK_FUNDS_OR_LIMIT_INSUFFICIENT")

    def test_overdraft_or_credit_is_not_own_cash(self):
        self.accounts["1000"]["withdrawable_cash_amount"] = "50.00"
        self.blocked_without_post("BANK_FUNDS_OR_LIMIT_INSUFFICIENT")

    def test_reserves_and_fees_count_against_cash(self):
        self.accounts["1000"]["available_wire_amount"] = "110.00"
        self.blocked_without_post("BANK_FUNDS_OR_LIMIT_INSUFFICIENT")

    def test_wire_limit_rejected(self):
        self.accounts["1000"]["limits"]["synthetic-wire-permission"] = "50.00"
        self.blocked_without_post("BANK_FUNDS_OR_LIMIT_INSUFFICIENT")

    def test_fx_not_implicitly_permitted(self):
        self.accounts["2000"]["currency"] = "EUR"
        self.blocked_without_post("CURRENCY_CONVERSION_NOT_APPROVED")

    def test_float_money_not_permitted(self):
        self.native["amount"] = 100.0
        self.blocked_without_post("EXACT_NONNEGATIVE_DECIMAL")

    def test_precision_rejected(self):
        self.native["amount"] = "100.001"
        self.blocked_without_post("INVALID_CURRENCY_PRECISION")

    def test_zero_rejected(self):
        self.native["amount"] = "0.00"
        self.blocked_without_post("POSITIVE_AMOUNT_REQUIRED")

    def test_unknown_bank_status_not_promoted(self):
        self.bank.submit_body["state"] = "unmapped"
        self.assertEqual(self.submit()["state"], "UNKNOWN")

    def test_wrong_client_reference_is_unknown(self):
        self.bank.submit_body["reference"] = "OTHER-REQUEST"
        self.assertEqual(self.submit()["state"], "UNKNOWN")

    def test_http_error_is_unknown_not_success(self):
        self.bank.submit_status = 500
        self.assertEqual(self.submit()["state"], "UNKNOWN")

    def test_contract_pin_rejected(self):
        with self.assertRaisesRegex(Blocked, "CONTRACT_PIN_MISMATCH"):
            Contract(self.root / "contract.json", "0"*64)

    def test_source_contract_evidence_changed_rejected(self):
        self.contract.evidence_path.write_text("CHANGED SYNTHETIC EVIDENCE")
        self.blocked_without_post("PROVIDER_CONTRACT_EVIDENCE_PIN_MISMATCH")

    def test_auth_method_must_be_supported(self):
        self.config["request_signing"] = "required"
        with self.assertRaisesRegex(Blocked, "CONTRACT_UNSUPPORTED"):
            self.make_contract()

    def test_response_signature_requirements_not_ignored(self):
        self.config["response_authentication"] = "cms_required"
        with self.assertRaisesRegex(Blocked, "RESPONSE_SIGNATURE_CONTRACT_UNSUPPORTED"):
            self.make_contract()

    def test_second_unresolved_submission_for_same_source_is_blocked(self):
        self.submit()
        with self.assertRaisesRegex(Blocked, "SOURCE_ACCOUNT_HAS_UNRESOLVED_SUBMISSION"):
            self.store.claim("request_0002", "another-hash", "1000")
        self.assertEqual(self.bank.posts, 1)

    def test_crash_after_claim_does_not_allow_repeat(self):
        intent = self.adapter.prepare(self.native, "request_0001", "5.00", "10.00")["intent"]
        self.store.claim("request_0001", digest(canonical(intent)), "1000")
        result = self.submit()
        self.assertEqual(result["state"], "SENDING")
        self.assertEqual(self.bank.posts, 0)

    def test_nonproduction_host_rejected(self):
        self.config["origin"] = "https://uat.bank.example"
        with self.assertRaisesRegex(Blocked, "NONPRODUCTION_HOST"):
            self.make_contract()

    def test_cross_origin_transport_rejected_before_token_read(self):
        with self.assertRaisesRegex(Blocked, "ORIGIN_MISMATCH"):
            BankHTTPS(self.contract).request("GET", "https://unrelated.example/path", None, {})

    def token_configuration(self):
        path = self.root / "synthetic-token.json"
        token = {"access_token": "SYNTHETIC-TOKEN", "audience": "SYNTHETIC-AUDIENCE", "scope": "synthetic-read",
                 "expires_at": (datetime.now(timezone.utc)+timedelta(minutes=10)).isoformat()}
        path.write_bytes(canonical(token))
        self.contract.data["oauth"] = {"token_file": str(path), "audience": "SYNTHETIC-AUDIENCE", "required_scopes": ["synthetic-read"]}
        self.contract.data["mtls"] = {"mode": "pem", "certificate_file": "SYNTHETIC-CERT", "private_key_file": "SYNTHETIC-KEY"}
        return path, token

    def test_email_only_token_does_not_unlock_product(self):
        path, token = self.token_configuration(); token["scope"] = "email"; path.write_bytes(canonical(token))
        with self.assertRaisesRegex(Blocked, "TOKEN_PRODUCT_BINDING_NOT_CONFIRMED"):
            BankHTTPS(self.contract).request("GET", self.contract.origin+"/synthetic", None, {})

    def test_expired_token_does_not_send_request(self):
        path, token = self.token_configuration(); token["expires_at"] = "2020-01-01T00:00:00Z"; path.write_bytes(canonical(token))
        with self.assertRaisesRegex(Blocked, "TOKEN_PRODUCT_BINDING_NOT_CONFIRMED"):
            BankHTTPS(self.contract).request("GET", self.contract.origin+"/synthetic", None, {})

    def test_wrong_token_audience_does_not_send_request(self):
        path, token = self.token_configuration(); token["audience"] = "OTHER"; path.write_bytes(canonical(token))
        with self.assertRaisesRegex(Blocked, "TOKEN_PRODUCT_BINDING_NOT_CONFIRMED"):
            BankHTTPS(self.contract).request("GET", self.contract.origin+"/synthetic", None, {})

    def test_https_transport_uses_client_certificate_and_redirect_denial(self):
        self.token_configuration()
        response = io.BytesIO(b'{"synthetic":true}'); response.code = 200
        context, opener = MagicMock(), MagicMock()
        opener.open.return_value = response
        with patch("ssl.create_default_context", return_value=context), patch("urllib.request.build_opener", return_value=opener) as build:
            result = BankHTTPS(self.contract).request("GET", self.contract.origin+"/synthetic", None, {})
        self.assertEqual(result.status, 200)
        context.load_cert_chain.assert_called_once_with("SYNTHETIC-CERT", "SYNTHETIC-KEY")
        self.assertTrue(any(isinstance(x, NoRedirect) for x in build.call_args.args))
        self.assertEqual(opener.open.call_args.kwargs["timeout"], 30)

    def test_unsupported_transport_method_rejected_before_credentials(self):
        with self.assertRaisesRegex(Blocked, "METHOD_NOT_APPROVED"):
            BankHTTPS(self.contract).request("PUT", self.contract.origin+"/synthetic", b'{}', {})

    def test_redirect_handler_never_forwards_bank_credentials(self):
        self.assertIsNone(NoRedirect().redirect_request(None, None, 302, "redirect", {}, "https://other.example"))

    def test_duplicate_json_keys_rejected(self):
        with self.assertRaisesRegex(Blocked, "DUPLICATE_JSON_KEY"):
            load_json(b'{"amount":"1.00","amount":"2.00"}')

    def test_nonfinite_json_rejected(self):
        with self.assertRaisesRegex(Blocked, "NONFINITE_JSON_NUMBER"):
            load_json(b'{"amount":NaN}')

    def test_exact_decimal_arithmetic(self):
        self.assertEqual(amount("0.10", 2)+amount("0.20", 2), amount("0.30", 2))

    def test_ready_missing_configuration_makes_no_bank_request(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith("BANK_")}
        proc = subprocess.run([sys.executable, "-m", "bank_adapter", "ready"], capture_output=True, text=True, env=env)
        self.assertEqual(proc.returncode, 2)
        self.assertFalse(json.loads(proc.stdout)["bank_entitlement_revoked"])


if __name__ == "__main__":
    unittest.main()

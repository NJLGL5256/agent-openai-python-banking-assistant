"""Own-entity bank operations using a pinned, privately reviewed provider contract.

Configuration pins establish integrity, not bank issuance or legal authority. The
operator must authenticate the provider contract before pinning it. Runtime rights
come from fresh bank readbacks; approvals come from independently held signing keys.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import sqlite3
import ssl
import subprocess
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Callable


class Blocked(RuntimeError):
    """Required source, authorization, or outcome is unavailable."""


def canonical(value) -> bytes:
    # Internal canonical encoding, not a claim of RFC 8785 certification.
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("utf-8")


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_json(data: bytes):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise Blocked("DUPLICATE_JSON_KEY")
            result[key] = value
        return result

    def reject(_):
        raise Blocked("NONFINITE_JSON_NUMBER")

    try:
        return json.loads(data, object_pairs_hook=unique, parse_constant=reject)
    except (ValueError, UnicodeError) as exc:
        raise Blocked("INVALID_JSON") from exc


def instant(value: str) -> datetime:
    try:
        date = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if date.tzinfo is None:
            raise ValueError("timezone required")
        return date.astimezone(timezone.utc)
    except (ValueError, TypeError, AttributeError) as exc:
        raise Blocked("INVALID_TIMESTAMP") from exc


def amount(value: str, places: int) -> Decimal:
    if not isinstance(value, str) or not re.fullmatch(r"(?:0|[1-9][0-9]{0,17})(?:\.[0-9]{1,9})?", value):
        raise Blocked("AMOUNT_MUST_BE_EXACT_NONNEGATIVE_DECIMAL_STRING")
    try:
        result = Decimal(value)
        if not 0 <= places <= 9 or result != result.quantize(Decimal(1).scaleb(-places)):
            raise Blocked("INVALID_CURRENCY_PRECISION")
        return result
    except InvalidOperation as exc:
        raise Blocked("INVALID_AMOUNT") from exc


def pointer(value, path: str):
    if not isinstance(path, str) or not path.startswith("/"):
        raise Blocked("MISSING_PROVIDER_FIELD_MAPPING")
    try:
        for part in path[1:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            value = value[int(part)] if isinstance(value, list) else value[part]
        return value
    except (KeyError, IndexError, ValueError, TypeError) as exc:
        raise Blocked("PROVIDER_FIELD_MISSING") from exc


@dataclass(frozen=True)
class Reply:
    status: int
    body: bytes


class Contract:
    def __init__(self, path: Path, sha256: str):
        raw = path.read_bytes()
        if not re.fullmatch(r"[a-fA-F0-9]{64}", sha256) or digest(raw) != sha256.lower():
            raise Blocked("CONTRACT_PIN_MISMATCH")
        self.data = load_json(raw)
        self.sha256 = sha256.lower()
        if self.data.get("environment") != "production":
            raise Blocked("PRODUCTION_CONTRACT_REQUIRED")
        if self.data.get("authentication") != "oauth_mtls" or self.data.get("request_signing") != "not_required":
            raise Blocked("BANK_AUTHENTICATION_OR_REQUEST_SIGNING_CONTRACT_UNSUPPORTED")
        if self.data.get("response_authentication") != "tls":
            raise Blocked("BANK_RESPONSE_SIGNATURE_CONTRACT_UNSUPPORTED")
        evidence = self.data["provider_contract_evidence"]
        self.evidence_path = Path(evidence["path"])
        self.evidence_sha256 = evidence["sha256"].lower()
        self.verify_evidence()
        self.origin = self.data["origin"]
        parsed = urllib.parse.urlsplit(self.origin)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
                or parsed.query or parsed.fragment or parsed.path not in ("", "/")):
            raise Blocked("EXACT_HTTPS_ORIGIN_REQUIRED")
        if any(x in parsed.hostname.lower().split(".") for x in ("mock", "sandbox", "uat", "test", "localhost")):
            raise Blocked("NONPRODUCTION_HOST_REJECTED")
        self.origin = self.origin.rstrip("/")

    def verify_evidence(self):
        if (not self.evidence_path.is_absolute()
                or digest(self.evidence_path.read_bytes()) != self.evidence_sha256):
            raise Blocked("PROVIDER_CONTRACT_EVIDENCE_PIN_MISMATCH")

    def operation(self, name: str, reference: str = ""):
        self.verify_evidence()
        try:
            op = self.data["operations"][name]
            expected = "POST" if name == "submit" else "GET"
            if op["method"] != expected:
                raise Blocked("OPERATION_METHOD_NOT_APPROVED")
            path = op["path"].replace("{reference}", urllib.parse.quote(reference, safe=""))
            if not path.startswith("/") or path.startswith("//") or "{" in path or "}" in path:
                raise Blocked("OPERATION_PATH_INVALID")
            url = self.origin + path
            parsed = urllib.parse.urlsplit(url)
            if parsed.fragment or parsed.username or parsed.password:
                raise Blocked("OPERATION_URL_INVALID")
            return op, url
        except KeyError as exc:
            raise Blocked("BANK_APPROVED_OPERATION_NOT_BOUND") from exc


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class BankHTTPS:
    """No retries or redirects. Uses a protected existing token-broker file.

    Windows uses the existing CurrentUser certificate key without exporting it.
    PEM mode is for an independently provisioned Linux/Container certificate.
    """
    MAX_BYTES = 4 * 1024 * 1024

    def __init__(self, contract: Contract):
        self.contract = contract

    def request(self, method: str, url: str, body: bytes | None, headers: dict) -> Reply:
        if method not in ("GET", "POST") or (method == "GET" and body is not None):
            raise Blocked("BANK_TRANSPORT_METHOD_NOT_APPROVED")
        target = urllib.parse.urlsplit(url)
        origin = urllib.parse.urlsplit(self.contract.origin)
        if ((target.scheme, target.netloc) != (origin.scheme, origin.netloc)
                or target.username or target.password or target.fragment):
            raise Blocked("BANK_TRANSPORT_ORIGIN_MISMATCH")
        config = self.contract.data
        auth = config["oauth"]
        token_path = Path(auth["token_file"])
        if not token_path.is_absolute():
            raise Blocked("ABSOLUTE_TOKEN_BROKER_PATH_REQUIRED")
        token_raw = token_path.read_bytes()
        token = load_json(token_raw)
        now = datetime.now(timezone.utc)
        if (token.get("audience") != auth["audience"]
                or (instant(token["expires_at"]) - now).total_seconds() < 30
                or not set(auth["required_scopes"]).issubset(set(token.get("scope", "").split()))):
            raise Blocked("BANK_TOKEN_PRODUCT_BINDING_NOT_CONFIRMED")
        bearer = token["access_token"]
        if not isinstance(bearer, str) or not bearer or any(c.isspace() for c in bearer):
            raise Blocked("INVALID_BROKER_TOKEN")
        tls = config["mtls"]
        if tls["mode"] == "windows_store":
            if os.name != "nt":
                raise Blocked("WINDOWS_CERTIFICATE_STORE_REQUIRED")
            envelope = {"method": method, "url": url, "body": None if body is None else body.decode(),
                        "headers": headers, "token_file": str(token_path),
                        "token_file_sha256": digest(token_raw), "thumbprint": tls["thumbprint"]}
            try:
                proc = subprocess.run(["powershell.exe", "-NoProfile", "-File",
                                       str(Path(__file__).with_name("windows_transport.ps1"))],
                                      input=canonical(envelope), capture_output=True, timeout=50, check=False)
                if proc.returncode != 0:
                    raise Blocked("WINDOWS_BANK_TRANSPORT_FAILED")
                result = load_json(proc.stdout)
                raw = base64.b64decode(result["body_base64"], validate=True)
                if len(raw) > self.MAX_BYTES:
                    raise Blocked("BANK_RESPONSE_TOO_LARGE")
                return Reply(int(result["status"]), raw)
            except (OSError, subprocess.SubprocessError, ValueError, KeyError) as exc:
                raise Blocked("WINDOWS_BANK_TRANSPORT_FAILED") from exc
        if tls["mode"] != "pem":
            raise Blocked("MTLS_MODE_NOT_BOUND")
        context = ssl.create_default_context(cafile=tls.get("ca_file"))
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(tls["certificate_file"], tls["private_key_file"])
        request = urllib.request.Request(url, data=body, method=method,
                                        headers={**headers, "Authorization": "Bearer " + bearer})
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), NoRedirect())
        try:
            response = opener.open(request, timeout=30)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            raw = response.read(self.MAX_BYTES + 1)
            if len(raw) > self.MAX_BYTES:
                raise Blocked("BANK_RESPONSE_TOO_LARGE")
            return Reply(response.code, raw)


class Store:
    """Private append-only evidence files and durable duplicate-submit prevention.

    File modes are local access controls; this does not claim provider WORM retention.
    """
    def __init__(self, root: Path):
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.root = root
        db_path = root / "requests.sqlite3"
        created = not db_path.exists()
        if created:
            fd = os.open(db_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
        self.db = sqlite3.connect(db_path, timeout=15)
        if not created and self.db.execute("PRAGMA user_version").fetchone()[0] != 1:
            self.db.close()
            raise Blocked("EXISTING_DATABASE_IS_NOT_THIS_ADAPTER_JOURNAL")
        self.db.execute("CREATE TABLE IF NOT EXISTS requests (id TEXT PRIMARY KEY, hash TEXT NOT NULL, source_account TEXT NOT NULL, state TEXT NOT NULL, result TEXT)")
        self.db.execute("PRAGMA user_version=1")
        self.db.commit()

    def capture(self, operation: str, request_hash: str, reply: Reply) -> str:
        key = uuid.uuid4().hex
        metadata = {"operation": operation, "observed_utc": datetime.now(timezone.utc).isoformat(),
                    "request_sha256": request_hash, "http_status": reply.status,
                    "record_kind": "LOCAL_SIGNED_REQUEST" if operation == "submit_request" else "BANK_HTTP_OBSERVATION",
                    "body_sha256": digest(reply.body), "body_sha512": hashlib.sha512(reply.body).hexdigest(),
                    "storage_immutability": "NOT_CERTIFIED"}
        for name, raw in ((key + ".body", reply.body), (key + ".json", canonical(metadata))):
            path = self.root / name
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as file:
                file.write(raw)
                file.flush()
                os.fsync(file.fileno())
            path.chmod(0o400)
        return key

    def claim(self, request_id: str, request_hash: str, source_account: str):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            row = self.db.execute("SELECT hash,state,result FROM requests WHERE id=?", (request_id,)).fetchone()
            if row:
                if row[0] != request_hash:
                    raise Blocked("REQUEST_ID_REUSED_WITH_DIFFERENT_PAYLOAD")
                return load_json(row[2].encode()) if row[2] else {"state": row[1], "resubmitted": False}
            active = self.db.execute("SELECT id FROM requests WHERE source_account=? AND state NOT IN ('SETTLED','REJECTED') LIMIT 1", (source_account,)).fetchone()
            if active:
                raise Blocked("SOURCE_ACCOUNT_HAS_UNRESOLVED_SUBMISSION")
            self.db.execute("INSERT INTO requests VALUES (?, ?, ?, 'SENDING', NULL)", (request_id, request_hash, source_account))
            return None

    def result(self, request_id: str, value: dict):
        with self.db:
            self.db.execute("UPDATE requests SET state=?,result=? WHERE id=?",
                            (value["state"], canonical(value).decode(), request_id))


class Adapter:
    def __init__(self, contract: Contract, policy: dict, transport, store: Store,
                 clock: Callable[[], datetime] | None = None):
        self.contract, self.policy, self.transport, self.store = contract, policy, transport, store
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        if policy["contract_sha256"] != contract.sha256:
            raise Blocked("POLICY_CONTRACT_MISMATCH")

    def readback(self, account_id: str) -> dict:
        if account_id not in self.policy["account_ids"]:
            raise Blocked("ACCOUNT_NOT_MAPPED")
        op, url = self.contract.operation("readback", account_id)
        reply = self.transport.request("GET", url, None, {"Accept": "application/json"})
        ref = self.store.capture("readback", digest(url.encode()), reply)
        if reply.status != 200:
            raise Blocked("BANK_READBACK_HTTP_ERROR; EVIDENCE=" + ref)
        raw = load_json(reply.body)
        result = {name: pointer(raw, path) for name, path in op["fields"].items()}
        if (result["account_id"] != account_id or result["holder_id"] != self.policy["holder_id"]
                or result["party_id"] != self.policy["party_id"]):
            raise Blocked("BANK_HOLDER_OR_PARTY_MAPPING_MISMATCH; EVIDENCE=" + ref)
        age = (self.clock() - instant(result["as_of"])).total_seconds()
        if age < -30 or age > self.policy["max_readback_age_seconds"]:
            raise Blocked("BANK_READBACK_NOT_CURRENT; EVIDENCE=" + ref)
        if not isinstance(result["acknowledgment_id"], str) or not result["acknowledgment_id"]:
            raise Blocked("BANK_ACKNOWLEDGMENT_MISSING; EVIDENCE=" + ref)
        result["evidence_ref"] = ref
        return result

    def _verify_approval(self, intent: dict, approval: dict):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.exceptions import InvalidSignature

        envelope = approval["envelope"]
        if envelope["intent_sha256"] != digest(canonical(intent)):
            raise Blocked("APPROVAL_PAYLOAD_MISMATCH")
        now = self.clock()
        start, end = instant(envelope["issued_at"]), instant(envelope["expires_at"])
        if start > now or end <= now or (end - start).total_seconds() > self.policy["max_approval_seconds"]:
            raise Blocked("APPROVAL_NOT_CURRENT")
        required = set(self.policy["required_approver_ids"])
        if len(required) < 2:
            raise Blocked("DISTINCT_DUAL_APPROVERS_REQUIRED")
        try:
            distinct_keys = {base64.b64decode(self.policy["approver_public_keys"][who], validate=True) for who in required}
            if len(distinct_keys) != len(required):
                raise Blocked("DISTINCT_APPROVER_KEYS_REQUIRED")
        except (KeyError, ValueError) as exc:
            raise Blocked("APPROVER_KEY_CONFIGURATION_INVALID") from exc
        verified = set()
        for signature in approval["signatures"]:
            who = signature["approver_id"]
            if who in verified or who not in required:
                raise Blocked("DUPLICATE_OR_UNAUTHORIZED_APPROVER")
            try:
                key = Ed25519PublicKey.from_public_bytes(base64.b64decode(self.policy["approver_public_keys"][who], validate=True))
                key.verify(base64.b64decode(signature["signature"], validate=True), canonical(envelope))
            except (KeyError, ValueError, InvalidSignature) as exc:
                raise Blocked("APPROVAL_SIGNATURE_INVALID") from exc
            verified.add(who)
        if verified != required:
            raise Blocked("DUAL_APPROVAL_MISSING")

    def _intent(self, native: dict, request_id: str, fee_reserve: str, additional_reserve: str):
        if not re.fullmatch(r"[A-Za-z0-9_-]{8,80}", request_id):
            raise Blocked("REQUEST_ID_INVALID")
        op, _ = self.contract.operation("submit")
        fields = {name: pointer(native, path) for name, path in op["request_fields"].items()}
        if fields["request_id"] != request_id:
            raise Blocked("BANK_CLIENT_REFERENCE_MISMATCH")
        if (fields["source_account_id"] == fields["destination_account_id"]
                or any(fields[name] not in self.policy["account_ids"] for name in ("source_account_id", "destination_account_id"))):
            raise Blocked("OWN_ENTITY_ACCOUNT_PAIR_REQUIRED")
        currency = fields["currency"]
        places = self.policy["currency_decimal_places"][currency]
        if amount(fields["amount"], places) <= 0:
            raise Blocked("POSITIVE_AMOUNT_REQUIRED")
        amount(fee_reserve, places)
        amount(additional_reserve, places)
        if fields["rail"] not in ("WIRE", "ACH") or fields["rail"] not in self.policy["rail_permissions"]:
            raise Blocked("RAIL_NOT_APPROVED")
        return {**fields, "entity_ref": self.policy["entity_ref"], "party_id": self.policy["party_id"],
                "native_payload_sha256": digest(canonical(native)), "fee_reserve": fee_reserve,
                "additional_reserve": additional_reserve, "contract_sha256": self.contract.sha256}

    def prepare(self, native: dict, request_id: str, fee_reserve: str, additional_reserve: str) -> dict:
        # No bank request. This exact digest is signed by the independent approval plane.
        intent = self._intent(native, request_id, fee_reserve, additional_reserve)
        return {"state": "PREPARED_NOT_SUBMITTED", "intent": intent, "intent_sha256": digest(canonical(intent))}

    def submit(self, native: dict, request_id: str, fee_reserve: str,
               additional_reserve: str, approval: dict) -> dict:
        intent = self._intent(native, request_id, fee_reserve, additional_reserve)
        self._verify_approval(intent, approval)
        if self.policy.get("live_submissions_enabled") is not True:
            raise Blocked("LIVE_SUBMISSIONS_NOT_ACTIVATED")
        source = self.readback(intent["source_account_id"])
        destination = self.readback(intent["destination_account_id"])
        for account in (source, destination):
            if account["status"] not in self.policy["active_account_statuses"] or account["restrictions"] != []:
                raise Blocked("BANK_ACCOUNT_STATUS_OR_RESTRICTIONS_UNRESOLVED")
            if account["currency"] != intent["currency"]:
                raise Blocked("CURRENCY_CONVERSION_NOT_APPROVED")
        permission = self.policy["rail_permissions"][intent["rail"]]
        if not isinstance(source["permissions"], list) or permission not in source["permissions"]:
            raise Blocked("BANK_RAIL_PERMISSION_NOT_CONFIRMED")
        places = self.policy["currency_decimal_places"][intent["currency"]]
        transfer = amount(intent["amount"], places)
        limit = amount(source["limits"][permission], places)
        required = transfer + amount(fee_reserve, places) + amount(additional_reserve, places)
        balance_key = "available_wire_amount" if intent["rail"] == "WIRE" else "available_amount"
        if (required > amount(source[balance_key], places)
                or required > amount(source["withdrawable_cash_amount"], places) or transfer > limit):
            raise Blocked("BANK_FUNDS_OR_LIMIT_INSUFFICIENT")
        # Durable claim happens BEFORE any submission; a crash leaves SENDING, never a retry.
        previous = self.store.claim(request_id, digest(canonical(intent)), intent["source_account_id"])
        if previous is not None:
            return previous
        result = {"state": "UNKNOWN", "request_id": request_id, "resubmitted": False}
        try:
            self.store.capture("submit_request", digest(canonical(native)),
                               Reply(0, canonical({"intent": intent, "native_payload": native, "approval": approval})))
            op, url = self.contract.operation("submit")
            header = op["idempotency_header"]
            if not re.fullmatch(r"[A-Za-z0-9-]+", header) or header.lower() in ("authorization", "host", "content-type", "content-length"):
                raise Blocked("BANK_IDEMPOTENCY_CONTRACT_INVALID")
            reply = self.transport.request("POST", url, canonical(native),
                                           {"Content-Type": "application/json", "Accept": "application/json", header: request_id})
            ref = self.store.capture("submit", digest(canonical(native)), reply)
            result["evidence_ref"] = ref
            if reply.status not in op["successful_http_statuses"]:
                raise Blocked("SUBMISSION_HTTP_OUTCOME_REQUIRES_RECONCILIATION")
            raw = load_json(reply.body)
            if pointer(raw, op["response_fields"]["request_id"]) != request_id:
                raise Blocked("SUBMISSION_CLIENT_REFERENCE_MISMATCH")
            bank_id = pointer(raw, op["response_fields"]["acknowledgment_id"])
            bank_state = pointer(raw, op["response_fields"]["status"])
            if not isinstance(bank_id, str) or not bank_id:
                raise Blocked("SUBMISSION_ACKNOWLEDGMENT_MISSING")
            state = op["status_mapping"].get(bank_state, "UNKNOWN")
            if state not in ("ACCEPTED", "PENDING", "REJECTED", "SETTLED", "UNKNOWN"):
                raise Blocked("BANK_STATUS_MAPPING_INVALID")
            result.update(state=state, bank_acknowledgment_id=bank_id)
        except Exception:
            # No error details/headers/tokens in public results. No automatic POST retry.
            result["next_action"] = "RECONCILE_WITH_BANK_BY_CLIENT_REFERENCE; DO_NOT_RESUBMIT"
        self.store.result(request_id, result)
        return result

    def reconcile(self, request_id: str) -> dict:
        if not self.store.db.execute("SELECT id FROM requests WHERE id=?", (request_id,)).fetchone():
            raise Blocked("REQUEST_NOT_IN_THIS_JOURNAL")
        op, url = self.contract.operation("status", request_id)
        reply = self.transport.request("GET", url, None, {"Accept": "application/json"})
        ref = self.store.capture("status", digest(url.encode()), reply)
        if reply.status != 200:
            raise Blocked("BANK_STATUS_READBACK_FAILED; EVIDENCE=" + ref)
        raw = load_json(reply.body)
        if pointer(raw, op["response_fields"]["request_id"]) != request_id:
            raise Blocked("BANK_STATUS_CLIENT_REFERENCE_MISMATCH")
        bank_id = pointer(raw, op["response_fields"]["acknowledgment_id"])
        bank_state = pointer(raw, op["response_fields"]["status"])
        if not isinstance(bank_id, str) or not bank_id:
            raise Blocked("BANK_STATUS_ACKNOWLEDGMENT_MISSING")
        state = op["status_mapping"].get(bank_state, "UNKNOWN")
        if state not in ("ACCEPTED", "PENDING", "REJECTED", "SETTLED", "UNKNOWN"):
            raise Blocked("BANK_STATUS_MAPPING_INVALID")
        result = {"state": state, "request_id": request_id, "bank_acknowledgment_id": bank_id,
                  "evidence_ref": ref, "resubmitted": False}
        self.store.result(request_id, result)
        return result

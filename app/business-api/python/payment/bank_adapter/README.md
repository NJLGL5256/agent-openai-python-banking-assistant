# Private institutional bank adapter

This operator interface adds real HTTPS/mTLS transport, scoped account readback,
exact-amount transfer preparation, independently signed dual approval, durable
duplicate prevention, bank-response capture and read-only outcome reconciliation.
It ships **no bank URLs, account numbers, credentials, private keys, entitlement
grants, production policy or activated connection**. The bank's original product
contract and current account responses are required before live verification.

The CLI is for the protected back-office host/service identity. It is not a public
HTTP server and is not exposed through the sample's unauthenticated MCP endpoints.
An authenticated multi-user gateway requires a separate reviewed caller-identity
binding; adding an LLM tool name or passing a principal name is insufficient.

## Verification and local use

From `app/business-api/python/payment`, install `requirements-bank-adapter.txt` in
the existing approved Python environment. Run:

```powershell
python -m unittest discover -s tests -v
python -m bank_adapter ready
```

`ready` makes no bank requests. Without private configuration it exits 2 with the
exact missing settings. A successful configuration check does not verify bank
entitlements, certificate acceptance, funds, settlement or bank approval.

The existing sample payment MCP is now development-only (`PROFILE=dev`). It labels
responses `simulated` and propagates notification failures. Production startup of
that sample service is intentionally blocked; it is not a production bank gateway.
This is a deliberate behavior change. Do not deploy it into a running service
without evaluating that impact.

## Private configuration contract

Configure these five settings through the existing protected control plane, never
through chat, a public repository or an agent-generated file:

| Setting | Required value |
| --- | --- |
| `BANK_CONTRACT_FILE` | Absolute path to the privately reviewed provider mapping |
| `BANK_CONTRACT_SHA256` | Independently approved digest of that mapping |
| `BANK_POLICY_FILE` | Absolute path to the approved entity/account/approval policy |
| `BANK_POLICY_SHA256` | Independently approved policy digest |
| `BANK_JOURNAL_DIRECTORY` | Dedicated private local journal directory |

Pins establish byte integrity. They do not authenticate a bank issuer. The operator
must inspect and authenticate the bank's source contract, reconcile it to the
enrolled production profile, and approve its field mappings before pinning it.
The adapter does not transform an internal attestation into a bank-issued mandate.

The provider mapping requires:

- `environment`: `production`; `authentication`: `oauth_mtls`;
  `request_signing`: `not_required`; `response_authentication`: `tls`.
  This implementation rejects products requiring request signatures or CMS-signed
  responses. Those capabilities cannot be silently bypassed with TLS or a hash.
- `origin`: the exact bank-approved HTTPS origin. No credentials/fragments or
  configured mock/sandbox/UAT/test hosts. No redirects or HTTP request retries.
- `provider_contract_evidence`: absolute `path` and `sha256` for the original
  source-contract artifact. That artifact is read and never rewritten.
- `oauth`: absolute `token_file`, exact `audience`, and `required_scopes` from the
  provider contract. The protected existing broker must supply JSON fields
  `access_token`, `audience`, `scope` and timezone-aware `expires_at`. The adapter
  does not issue tokens, request guessed scopes, change clients or infer
  entitlements from OAuth success.
- `mtls`: either `mode=windows_store` with the exact CurrentUser/My `thumbprint`,
  or `mode=pem` with approved `certificate_file`, `private_key_file` and optional
  `ca_file`. Windows keeps the existing private key in the certificate store.
  Do not export a Windows private key to satisfy the PEM path. Certificate and
  token acceptance by the bank remain runtime verification requirements.
- `operations`: approved `readback`, `submit` and `status` mappings below. Paths
  are relative to the pinned origin. Only readback/status paths may substitute
  `{reference}`, encoded as a single URL value; callers cannot choose an origin.

### Readback mapping

`readback` requires `method=GET`, `path` and `fields`. Each field value is a JSON
Pointer into the bank's actual JSON response. All of these keys are required:

`account_id`, `holder_id`, `party_id`, `as_of`, `acknowledgment_id`, `status`,
`restrictions`, `permissions`, `limits`, `currency`, `available_amount`,
`available_wire_amount`, `withdrawable_cash_amount`.

Missing source fields are unresolved; do not map an unrelated field just to pass a
check. Amounts must be exact nonnegative decimal strings. `permissions` is a list
of actual bank permission values. `limits` maps those permission values to exact
bank-confirmed limits. `restrictions` must be an explicit empty array before a
submission. Holder, party and full native account references must match the
private policy. Readback timestamps must be current within policy bounds.

If an enrolled provider exposes balance and mandates through separate operations,
an approved provider-specific composition is required. This first implementation
does not fabricate a consolidated response or assume one API returns every field.

### Submission and status mappings

`submit` requires `method=POST`, fixed `path`, the actual bank-supported
`idempotency_header`, `successful_http_statuses`, `status_mapping`, and:

- `request_fields`: JSON Pointers for `request_id`, `source_account_id`,
  `destination_account_id`, `amount`, `currency` and `rail` in the original native
  request. Only `WIRE` and `ACH` are supported. The entire native payload is hashed
  into the approval, including any provider-specific fields.
- `response_fields`: JSON Pointers for `request_id`, `acknowledgment_id` and
  `status`. Bank client reference must match. HTTP success alone is not acceptance.

`status` requires `method=GET`, `path` using the original client reference,
`response_fields` with the same three keys, and a provider-approved `status_mapping`.
Mapped outcomes are `ACCEPTED`, `PENDING`, `REJECTED`, `SETTLED` or `UNKNOWN`.
Unmapped status, timeout, ambiguous HTTP result or missing acknowledgment stays
`UNKNOWN`. Do not map `accepted` or `queued` to `SETTLED`.

## Private policy and exact approvals

Required policy keys: `contract_sha256`, `entity_ref`, `holder_id`, `party_id`,
`account_ids`, `currency_decimal_places`, `rail_permissions`,
`active_account_statuses`, `max_readback_age_seconds`, `max_approval_seconds`,
`required_approver_ids` and `approver_public_keys`.

`live_submissions_enabled` must be exactly `true` to permit a submission and is
absent/false until separately activated. Implementation approval is not activation
or transaction approval. No live setting is supplied by this change.

Use exact full native account references from bank evidence, not suffix matching.
Both accounts must independently return the same approved legal holder. Individual,
LLC and trust ownership are not interchangeable. A transfer to escrow, a seller or
another counterparty is outside this own-entity implementation unless that account
is independently established as owned by the same approved legal holder.

Each approver has a distinct Ed25519 public key. Private approval keys stay in the
existing independent human approval system; this adapter contains no signing tool.
The `prepare` command returns an intent digest without sending a bank request.
The approval system signs an envelope containing `intent_sha256`, `issued_at` and
`expires_at`, using the internal canonical encoding in `core.canonical`. This is
ASCII sorted-key compact JSON, not a claim of RFC 8785 certification. Supply
`signatures` entries with `approver_id` and Base64 `signature`. Exactly the required
distinct approvers and keys must verify. The signed digest binds the entire native
request, entity/party, bank contract, rail, amount, currency, client reference,
source/destination accounts, fee reserve and additional reserve.

The bank's mandate still determines which parties may initiate/approve a payment.
Application dual approval is an additional internal control, not proof the bank
enforces multiple signatures. Trustee names must remain linked to their source
instruments and bank-accepted capacities outside this code.

## Funds, checks and execution lifecycle

`readback` returns normalized bank observations and a private evidence reference.
`prepare` requires `--payload-file`, `--request-id`, `--fee-reserve` and
`--additional-reserve`. `submit` additionally requires `--approval-file`.
`status` requires the existing `--request-id`. Payload, policy, contract, token and
approval files remain outside version control.

Before any POST the adapter obtains fresh source and destination readbacks. The
amount plus fee reserve and additional commitments must fit both bank-confirmed
available wire funds (for wires) and withdrawable cash, and the amount must fit
the bank's current rail limit. Currency conversion is not implicit. These checks
do not reserve funds at the bank or supersede the bank's final authorization.

Writing a check does not verify available funds or authorize a wire. Check status,
Positive Pay enrollment/acceptance and wire entitlements are separate facts. Only
include outstanding checks in the additional reserve to the extent they are not
already reflected in the bank's available amount; reconcile that treatment from
the account and issued-check registers. Do not create both a check and a wire for
the same obligation without resolving the duplicate-payment exposure.

Each request gets a durable SQLite `SENDING` claim before POST. A crash or timeout
cannot cause the same reference to POST again. A different payload cannot reuse
that reference. One unresolved submission per source account is permitted until
bank status resolves it. Read-only status reconciliation is separate from retry.
Bank request/response artifacts are new files with SHA-256/SHA-512 metadata; the
SQLite table is a current-state projection. Historical evidence is not rewritten.
Local read-only modes are not certified WORM retention. On Windows the operator
must verify the directory's NTFS ACL; Python file modes alone do not establish it.

## Verification boundary

Tests use synthetic bank contracts, temporary accounts and ephemeral approval keys.
They exercise validation, denial, exact amounts, bank outcomes, restart/idempotency
and the simulation boundary. They do not establish real bank entitlement, current
funds, production mTLS acceptance, CMS verification or regulatory compliance.
Windows transport syntax is separately checked; a real bank readback requires
the missing approved private product contract and provider response mappings.

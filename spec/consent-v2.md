# Consent v2 (normative draft)

Status: draft for the owner's approval; extends `spec/formal-core-v2.md` 4.3 and 4.5 and
`spec/core-v2-decisive.md` TD8.3. Code: `crates/dos-consent`. Lean: `ConsentV2` block of
`formal/core-v2/CoreV2.lean` (`ValidV2`, `decideC`). Design: `design/consent.md`.

## 1. Records

All records are JCS (`spec/canon.md`) with a `type` member and are signed with Ed25519
`verify_strict` in domain `consent` (`spec/sign.md`: `"decision-os/v1/consent" || 0x00 ||
payload`). Integers are I-JSON exact (|n| <= 2^53); identifiers are `[a-z0-9:._-]{1,64}`;
currencies `[A-Z]{3}`; times are Unix milliseconds.

| `type` | Members | Signed by |
|---|---|---|
| `consent` | `v`=1, `person`, `binding`{`mode`: `act`/`standing`, `subject`}, `rendering` (hex SHA-256), `manifest` (hex SHA-256), `right_class` (`waivable`/`inalienable`), `since_ms`, `until_ms`, `max_uses`, `termination`{`at_will`, `settlement`: `none`/`pro_rata`/`as_disclosed`}, `issued_ms`, `nonce` | the person's consent key |
| `disclosure` | `v`=1, `requester`, `subject`, `risks`[{`code`, `max_loss_minor`, `currency`}], `costs`[{`amount_minor`, `currency`, `due_ms`, `payee`}], `obligations`[{`code`, `counterparty`, `until_ms`}], `complete` | the requester (a registered human) |
| `capacity` | `person`, `issuer`, `kind`, `adult`, `guardianship`, `not_before_ms`, `expires_ms` | an identity provider listed in the constitution |
| `consent_revocation` | `consent_id`, `person`, `stated_ms` (+ `received_ms` by the service) | the person's consent key or duress key |
| `consent_disavowal` | `person`, `scope` (`all` or a consent id) (+ `received_ms`) | the person's consent key or duress key |
| `fraud_finding` | `consent_id`, `kind` (`false_disclosure`/`omitted_disclosure`/`misrepresentation`) | each of k distinct registered attestors (E37) |

Consent id: hex SHA-256 of the JCS of the consent body. Risk codes: `irreversible`,
`financial_loss`, `data_disclosure`, `service_loss`, `legal_exposure`. Obligation codes:
`subscription`, `auto_renewal`, `exclusivity`, `data_retention`, `penalty`, `collateral`, and the
inalienable waivers `waive_revocation`, `waive_exit`, `waive_appeal`, `waive_bodily_integrity`.
There is no free-text member anywhere.

## 2. The canonical request and the rendering

The canonical request is exactly what `dos_core::fingerprint` binds: actor, capability,
purpose, sorted data labels, action reference (`nonce` over `action_ref`), payload. Its
fingerprint is the kernel fingerprint. Its scope is the hex SHA-256 of the JCS of
`{consent_scope: "v1", actor, capability, action_purpose, data_labels, payload}`: the same call
under any action reference.

The rendering (`dos_consent::render`, template `DECISION OS CONSENT v1`) is a function of the
canonical request, the terms (every consent member except `rendering`, `issued_ms`, `nonce`) and
the disclosure manifest, and of nothing else. Request strings are shown as quoted literals in
which every character outside printable ASCII is `\u{XXXX}` and `"` and `\` are escaped; payload
members are listed one per line in JCS order with their path. Legibility bound: at most 200
characters per literal, payload nesting depth 4, 80 lines, 8192 bytes; beyond it the rendering
is refused, never truncated, and no consent to it can be valid. The record's `rendering` must
equal the SHA-256 of the kernel's rendering at decision time.

## 3. Validity (`ValidV2`)

A consent record `c` is valid for needed person `p`, request `r`, requirement `n`, time `t` iff
every one holds:

1. `c.person = p`; `p` is a registered `human` principal and `c` verifies under `p`'s consent
   key (the duress key cannot sign a consent);
2. bound: per-act `subject` = fingerprint of `r`, or standing `subject` = scope of `r`;
3. it does not touch an inalienable right: `right_class = waivable`, `at_will = true`, and its
   manifest has no `waive_*` obligation (a record failing only this, after 1 and 2, makes the
   whole action `DENY(inalienable_right)`);
4. `p` is not the acting agent;
5. per-act when per-act is required (irreversible actions);
6. term: `since < until`, `issued <= since`, per-act: `until - since <= 24 h` and `max_uses = 1`,
   standing: `until - since <= 90 days` and `1 <= max_uses <= 1000`; `issued <= t`,
   `since <= t < until`;
7. the manifest named by digest exists, is for the same subject, is signed by its requester, a
   registered human, has `complete = true`, and discloses every required kind (from attested
   effects; `risk:irreversible` for an irreversible action);
8. the kernel rendering of (`r`, terms, manifest) is legible and its digest is `c.rendering`;
9. a verified capacity attestation holds for `p` at `issued_ms` and one at `t`;
10. no fraud finding about `c` is signed by k distinct registered attestors;
11. no revocation of `c` is effective at `t`, effective = max(`stated_ms`, `received_ms`);
12. fewer than `max_uses` uses are recorded;
13. no disavowal covers it: by `p`, received at or before `t`, scope `all` with
    `c.issued <= received`, or scope = this consent's id.

An unverifiable revocation or disavowal in the store is a corrupt source: `DEFER(consent_sources_stale)`.

## 4. Decision order

As `design/consent.md`, table "Mechanism". The gate's verdict is met
(`dos_core::verdict::meet`) with the rest of the decision: it can only lower. Mapping to core
4.9: `DENY(inalienable_right)` is a layer 0 forbidden act (row 1); every other refusal is row 6
`DEFER(consent_missing)` with a sub-reason. DEFER never times out into ALLOW (E38); its asks
name only the needed persons without a valid consent.

## 5. Use

After ALLOW, one use of every consent relied on is recorded atomically before the effect. A
pending decision is decided again at release: a revocation, disavowal or fraud finding received
meanwhile makes it DEFER. Past uses are never undone by the kernel.

## 6. Assumption (D3)

Real free will, real understanding and the real absence of coercion are not decided here. The
proxies are the deterministic legible rendering, the typed disclosure, the capacity attestation,
the TD3 voluntariness channel (own device, rate limit, no deadline) and the duress channel.

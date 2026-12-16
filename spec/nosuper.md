# Spec: no superuser (workstream D)

Normative rules; mechanism and threat model in `design/nosuper.md`. MUST means a conforming
implementation refuses otherwise.

## N1. Quorum decisions (v2)

- A signer set has `2 <= k <= n <= 16`, distinct valid Ed25519 keys (not the conformance test
  key), a non-empty party label per key (at most 128 bytes, no control characters), and no
  party holding `k` or more keys.
- Set id: lowercase hex of the first 16 bytes of
  `SHA-256("decision-os/quorum/v1" || 0x00 || JCS({"k": k, "members": [{"key": hex, "party": p}, ...]}))`,
  members sorted by key bytes.
- A v2 decision is the JCS object with exactly the members `v` (= 2), `quorum` (set id),
  `verdict` (= `"ALLOW"`), `action_ref`, `action_binding`, `issued_at_ms`, `capability`,
  `token_id`, `token_expires_at_ms` (= `issued_at_ms + 30000`), `reason`. It has no `kid`.
- Each cosignature is an Ed25519 signature in domain `decision` over those JCS bytes.
- The PEP MUST: refuse a `kid` member (`malformed_decision`) and a non-empty single signature
  (`bad_signature`); look the set up by id in its trusted store only (`unknown_quorum`); refuse
  more than 16 cosignatures (`input_too_large`), a non-member (`not_a_quorum_member`), a repeated
  member (`duplicate_signer`), any invalid signature (`bad_signature`); require at least `k`
  (`quorum_not_met`). Rows 10 to 23 of `design/pep.md` then apply unchanged, with the set id as
  the epoch key.
- A cosigner MUST NOT sign unless the action is exactly the proposal's, the decision bytes are
  exactly the canonical v2 decision for that action under its own set id, `issued_at_ms` is
  within 5000 ms of its own clock, its own policy answers ALLOW and its own caps admit the call.

## N2. Sovereignty

An authority chain over resource `r` is valid only if `verify_chain_owned` accepts it, its
leaf covers `r`, `r` has a registered owner (else DEFER `owner_unknown`), and the chain's root
kid is that owner (else DENY `not_resource_owner`, or `privileged_override` when the root is an
infrastructure key).

## N3. Fact attestations

JCS object with exactly `type` (= `"fact-attestation/v1"`), `kind` (`is_owner`,
`consent_given`, `is_third_party`), `person`, `subject`, `value` (bool), `issued_at_ms`,
`expires_at_ms`, `issuer` (kid hex), signed in domain `consent` by `issuer`. Valid for
`issued_at_ms <= now < expires_at_ms`. `consent_given`: `issuer == person` and the key is the
person's. Other kinds: the issuer key is a registry key for that kind. An infrastructure key is
never a valid issuer. A decision input that is not a valid attestation gives DEFER
(`fact_model_asserted`, `fact_unattested`); its claimed value is never read.

## N4. Owner-installed policy

Records: JCS with exactly `type` (`policy-install/v1` or `policy-revoke/v1`), `owner` (kid hex
of the registry's owner), `policy_sha256` (hex of the exact text), `seq` (strictly increasing
per registry), `issued_at_ms`; signed by the owner in domain `consent`. Install requires the
digest to match the text and the text to parse; revoke requires it to name the installed policy.
There is no other operation.

## N5. Aggregate caps

A cap rule has a capability prefix, a scope (`All` or `Actor`; never a session), a measure
(calls, or a non-negative integer payload field; missing or malformed refuses), a limit and a
window. A call is admitted only if every matching rule's window sum plus its cost is at most
the limit. No input of the decision is a history, score, count or reputation.

## N6. Session isolation

Objects: `<server>:<value>` for each locator argument (`path`, `uri`, `url`, `file`,
`filename`, `key`, `name`, `channel`, `topic`, `repo`, `to`, `destination`, `source`, `queue`,
case-insensitive), else `<server>:`. A read (or an unclassified call) by session `s` of an object
last written by another session `w` is refused (`covert_channel`) unless an owner-signed
`channel-grant/v1` (`owner`, `from = w`, `to = s`, `object_prefix`, `expires_at_ms`, domain
`consent`) covers it; each such crossing is audited. A refused call records no write.

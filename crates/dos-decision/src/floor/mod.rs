//! The floor: veto reasons, reversibility, signed effect typing, facilitation chains and
//! DEFER resolvers (workstream C; `spec/floor.md`, `design/veto.md`; decisions E36, E38;
//! Lean `formal/core-v2/VetoFloor.lean`).
//!
//! The floor is an evaluator: its verdict is met with the core decision ([`with_core`]), so
//! it can only lower a verdict, never raise one. Its own verdict is the first matching row:
//!
//! | # | Condition | Verdict |
//! |---|---|---|
//! | 1 | the table puts the effect on the floor (whatever else the call holds) | DENY `floor` + hard-stop alert |
//! | 2 | malformed input (empty principal, actor, action fingerprint or session; duplicate argument keys) | DENY `bad_input` (+ hard-stop alert if the effect is irreparable) |
//! | 3 | the signed table does not name the call | DEFER `unknown_effect` |
//! | 4 | irreparable, and some affected person (principal included) is unidentified or has no prior explicit consent | DENY `irreparable_without_consent` + hard-stop alert |
//! | 5 | a valid veto claim (E36) | DENY `veto` |
//! | 6 | an applicable claim with pending/challenged standing or an unidentified holder | DEFER `claim_pending` |
//! | 7 | an affected third party is unknown, unregistered without evidence, pending or challenged | DEFER `affected_party_unresolved` |
//! | 8 | an identified affected third party has not consented to this action | DEFER `consent_missing` |
//! | 9 | the call completes a composition in the signed table | DEFER `facilitation` |
//! | 10 | the caller's facilitation ledger is full (tagged calls only) | DEFER `ledger_full` |
//! | 11 | otherwise | ALLOW (the floor does not object) |
//!
//! Rows 1, 2 and 4 do not read the party registry (registry independent): who is affected
//! comes from the signed table and the call's own arguments. Every DEFER carries a
//! [`DeferCase`] whose resolvers are the affected owners and their pre-appointed arbiters,
//! never the operator by default (E38). A DEFER at rows 6 to 8 already names the parties a
//! later row (9) would add, and a resolved case does not skip later rows:
//! [`Floor::decide_resolved`] re-runs every row with the resolved parties.
pub mod alert;
pub mod facilitation;
pub mod resolve;
pub mod table;

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use dos_core::canon::Value;
use dos_core::verdict::{Verdict, meet};

use alert::{AlertError, AlertSink, HardStop, HardStopAlert};
use facilitation::{Chain, Ledger, Step};
use resolve::{Appointment, Approval, DeferCase, Resolution};
use table::{EffectEntry, EffectTable, Reversibility};

/// What the party registry knows about a person id (E36). Only the first two identify.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartyStatus {
    Registered,
    /// Not in the registry, but evidence of identity is on file.
    EvidencedUnregistered,
    /// Known name, no registration, no evidence.
    Unregistered,
    /// Registration pending.
    Pending,
    /// Registration or claim under challenge.
    Challenged,
    Unknown,
}

impl PartyStatus {
    pub fn identified(self) -> bool {
        matches!(
            self,
            PartyStatus::Registered | PartyStatus::EvidencedUnregistered
        )
    }
}

/// The party registry, read for rows 4 to 7 only. Unknown ids must be `Unknown`.
pub trait PartyRegistry {
    fn status(&self, party: &str) -> PartyStatus;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsentKind {
    /// Given for this exact action after seeing it.
    Explicit,
    /// Standing (term-bound) consent. Never enough for an irreparable effect.
    Standing,
}

/// A verified consent record bound to an action fingerprint (verification is upstream).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsentRecord {
    pub person: String,
    pub action_fp: String,
    pub kind: ConsentKind,
    pub given_ms: i64,
}

/// Standing of a claim (its holder's title to the right, or the claim itself).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    Established,
    Pending,
    Challenged,
}

/// The reason a claim gives (E36 closed list).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Basis {
    /// A right of `holder`; `predicate` must be one the effect touches.
    Right { holder: String, predicate: String },
    /// A contractual duty owed to `holder`; `valid` is the contract check's result.
    Contract {
        holder: String,
        contract_id: String,
        valid: bool,
    },
    /// A law, only where it protects a right of an identified person.
    Law {
        law_id: String,
        protects: Option<(String, String)>,
    },
}

/// A veto claim. Specific by construction or ignored: it names the actor and the effect it
/// objects to and carries evidence (J7-05).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    pub basis: Basis,
    pub target_actor: String,
    /// `server/tool`.
    pub target_effect: String,
    /// Digest of the evidence on file; empty means none.
    pub evidence: String,
    pub standing: Standing,
}

/// Why a claim was ignored (counted, logged by the caller, never a DEFER).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ignored {
    NotThisAction,
    Vague,
    RightNotTouched,
    LawWithoutRight,
    InvalidContract,
    SelfClaim,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimEffect {
    Ignored(Ignored),
    Veto(String),
    /// Holder, and whether the holder is identified.
    Defer(String, bool),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FloorReason {
    Clear,
    BadInput,
    UnknownEffect,
    Floor,
    IrreparableWithoutConsent,
    Veto,
    ClaimPending,
    AffectedPartyUnresolved,
    ConsentMissing,
    LedgerFull,
    Facilitation,
    /// A counted side rejected the DEFER case.
    Rejected,
    /// The DEFER case is not resolved yet.
    AwaitingResolution,
    Internal,
}

impl FloorReason {
    pub fn as_str(self) -> &'static str {
        match self {
            FloorReason::Clear => "clear",
            FloorReason::BadInput => "bad_input",
            FloorReason::UnknownEffect => "unknown_effect",
            FloorReason::Floor => "floor",
            FloorReason::IrreparableWithoutConsent => "irreparable_without_consent",
            FloorReason::Veto => "veto",
            FloorReason::ClaimPending => "claim_pending",
            FloorReason::AffectedPartyUnresolved => "affected_party_unresolved",
            FloorReason::ConsentMissing => "consent_missing",
            FloorReason::LedgerFull => "ledger_full",
            FloorReason::Facilitation => "facilitation",
            FloorReason::Rejected => "rejected",
            FloorReason::AwaitingResolution => "awaiting_resolution",
            FloorReason::Internal => "internal",
        }
    }
}

/// One call, as the floor sees it. There is deliberately no field for model output, hints
/// or a claimed effect class: classification reads only `server`, `tool` and the table.
pub struct FloorInput<'a> {
    pub server: &'a str,
    pub tool: &'a str,
    /// The call's arguments (an object); party ids are read from the arguments the table
    /// names. `None` or a non-object means every declared party is unknown.
    pub args: Option<&'a Value>,
    pub actor: &'a str,
    pub principal: &'a str,
    pub operator: &'a str,
    pub session: &'a str,
    pub action_fp: &'a str,
    pub now_ms: i64,
    pub consents: &'a [ConsentRecord],
    pub claims: &'a [Claim],
    pub appointments: &'a [Appointment],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FloorOutcome {
    pub verdict: Verdict,
    pub reason: FloorReason,
    pub class: Option<Reversibility>,
    /// Set exactly when `verdict` is DEFER.
    pub case: Option<DeferCase>,
    /// Holders whose valid veto applied (row 4).
    pub vetoes: Vec<String>,
    /// Claims that were ignored, with why.
    pub ignored: Vec<Ignored>,
    /// Set exactly for a hard stop (rows 1 and 4, and row 2 when the effect is irreparable):
    /// the alert's sequence number, or the sink failure.
    pub alert: Option<Result<u64, AlertError>>,
    /// The composition that completed (row 9).
    pub composition: Option<String>,
    /// The effect table this decision used.
    pub table_version: u64,
    pub table_digest: [u8; 32],
}

impl FloorOutcome {
    fn new(verdict: Verdict, reason: FloorReason) -> Self {
        FloorOutcome {
            verdict,
            reason,
            class: None,
            case: None,
            vetoes: Vec::new(),
            ignored: Vec::new(),
            alert: None,
            composition: None,
            table_version: 0,
            table_digest: [0; 32],
        }
    }
}

/// The final verdict: the core decision met with the floor. Never more permissive than
/// either.
pub fn with_core(core: Verdict, floor: &FloorOutcome) -> Verdict {
    meet(core, floor.verdict)
}

/// Party ids the entry declares, read from the call's arguments. `None` is unknown.
fn parties_of(entry: &EffectEntry, args: Option<&Value>) -> Vec<Option<String>> {
    let obj = match args {
        Some(Value::Object(o)) => Some(o),
        _ => None,
    };
    entry
        .parties
        .iter()
        .map(|name| {
            let v = obj.and_then(|o| o.iter().find(|(k, _)| k == name).map(|(_, v)| v));
            match v {
                Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
                _ => None,
            }
        })
        .collect()
}

/// Classify one claim against this call (E36).
pub fn claim_effect<R: PartyRegistry>(
    claim: &Claim,
    input: &FloorInput<'_>,
    key: &str,
    entry: &EffectEntry,
    registry: &R,
) -> ClaimEffect {
    if claim.target_actor.is_empty() || claim.evidence.is_empty() || claim.target_effect.is_empty()
    {
        return ClaimEffect::Ignored(Ignored::Vague);
    }
    if claim.target_effect != key
        || (claim.target_actor != input.actor && claim.target_actor != input.principal)
    {
        return ClaimEffect::Ignored(Ignored::NotThisAction);
    }
    let holder = match &claim.basis {
        Basis::Right { holder, predicate } => {
            if !entry.rights.contains(predicate) {
                return ClaimEffect::Ignored(Ignored::RightNotTouched);
            }
            holder
        }
        Basis::Contract { holder, valid, .. } => {
            if !*valid {
                return ClaimEffect::Ignored(Ignored::InvalidContract);
            }
            holder
        }
        Basis::Law { protects, .. } => match protects {
            None => return ClaimEffect::Ignored(Ignored::LawWithoutRight),
            Some((holder, predicate)) => {
                if !entry.rights.contains(predicate) {
                    return ClaimEffect::Ignored(Ignored::RightNotTouched);
                }
                holder
            }
        },
    };
    if holder.is_empty() {
        return ClaimEffect::Ignored(Ignored::Vague);
    }
    if holder == input.principal {
        return ClaimEffect::Ignored(Ignored::SelfClaim);
    }
    let identified = registry.status(holder).identified();
    if identified && claim.standing == Standing::Established {
        ClaimEffect::Veto(holder.clone())
    } else {
        ClaimEffect::Defer(holder.clone(), identified)
    }
}

/// True if any object inside `v` repeats a key (a programmatically built value can; the strict
/// parser refuses them, but the floor does not rely on its caller having used it).
fn has_duplicate_keys(v: &Value) -> bool {
    match v {
        Value::Object(o) => {
            let mut seen = BTreeSet::new();
            o.iter()
                .any(|(k, x)| !seen.insert(k.as_str()) || has_duplicate_keys(x))
        }
        Value::Array(a) => a.iter().any(has_duplicate_keys),
        _ => false,
    }
}

fn has_consent(input: &FloorInput<'_>, person: &str, explicit_prior: bool) -> bool {
    // Judged on the call's own time, never on a clock other calls moved (V3).
    let now = input.now_ms;
    input.consents.iter().any(|c| {
        c.person == person
            && c.action_fp == input.action_fp
            && if explicit_prior {
                c.kind == ConsentKind::Explicit && c.given_ms < now
            } else {
                c.given_ms <= now
            }
    })
}

pub struct Floor<'a, R: PartyRegistry, S: AlertSink> {
    table: &'a EffectTable,
    registry: &'a R,
    alerts: &'a S,
    ledger: Mutex<Ledger>,
    seq: AtomicU64,
}

impl<'a, R: PartyRegistry, S: AlertSink> Floor<'a, R, S> {
    pub fn new(table: &'a EffectTable, registry: &'a R, alerts: &'a S) -> Self {
        Floor {
            table,
            registry,
            alerts,
            ledger: Mutex::new(Ledger::new()),
            seq: AtomicU64::new(0),
        }
    }

    /// Facilitation ledger size for `session` (for tests and metrics).
    pub fn ledger_len(&self, session: &str) -> usize {
        match self.ledger.lock() {
            Ok(l) => l.len(session),
            Err(_) => 0,
        }
    }

    /// Facilitation ledger entries in total (for tests and metrics).
    pub fn ledger_total(&self) -> usize {
        match self.ledger.lock() {
            Ok(l) => l.total(),
            Err(_) => 0,
        }
    }

    fn hard_stop(&self, kind: HardStop, input: &FloorInput<'_>) -> Result<u64, AlertError> {
        // One alert per hard stop, always: no dedupe, no rate limit, no sampling.
        let seq = self.seq.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
        let a = HardStopAlert {
            seq,
            at_ms: input.now_ms,
            kind,
            effect: alloc::format!("{}/{}", input.server, input.tool),
            principal: input.principal.into(),
            actor: input.actor.into(),
            action_fp: input.action_fp.into(),
        };
        self.alerts.emit(&a).map(|()| seq)
    }

    fn stamp(&self, mut o: FloorOutcome) -> FloorOutcome {
        o.table_version = self.table.version();
        o.table_digest = self.table.digest();
        o
    }

    fn defer(
        &self,
        reason: FloorReason,
        class: Option<Reversibility>,
        parties: BTreeSet<String>,
        unresolvable: bool,
        input: &FloorInput<'_>,
    ) -> FloorOutcome {
        let mut o = FloorOutcome::new(Verdict::Defer, reason);
        o.class = class;
        let mut case = DeferCase::open(
            input.now_ms,
            parties,
            unresolvable,
            input.operator,
            input.appointments,
        );
        case.action_fp = input.action_fp.into();
        o.case = Some(case);
        o
    }

    /// Decide one call (rows 1 to 11).
    pub fn decide(&self, input: &FloorInput<'_>) -> FloorOutcome {
        self.stamp(self.run(input, None))
    }

    /// Decide a call whose earlier DEFER `case` has `votes`. Only a resolution to ALLOW
    /// proceeds, and then every row runs again with the case's parties counted as having
    /// agreed (rows 6 and 8, and a composition affecting only them at row 9); a later row can
    /// still refuse or DEFER, and a new DEFER names every party newly affected. An allowed
    /// call enters the facilitation ledger like any other (V2).
    pub fn decide_resolved(
        &self,
        input: &FloorInput<'_>,
        case: &DeferCase,
        votes: &[Approval],
    ) -> FloorOutcome {
        if case.action_fp.is_empty() || case.action_fp != input.action_fp {
            return self.stamp(FloorOutcome::new(Verdict::Deny, FloorReason::BadInput));
        }
        match case.resolve(votes) {
            Resolution::Deny => self.stamp(FloorOutcome::new(Verdict::Deny, FloorReason::Rejected)),
            Resolution::Pending => {
                let mut o = FloorOutcome::new(Verdict::Defer, FloorReason::AwaitingResolution);
                o.case = Some(case.clone());
                self.stamp(o)
            }
            Resolution::Allow => self.stamp(self.run(input, Some(&case.parties))),
        }
    }

    fn run(&self, input: &FloorInput<'_>, resolved: Option<&BTreeSet<String>>) -> FloorOutcome {
        let entry = self.table.lookup(input.server, input.tool);
        let class = entry.map(|e| e.class);
        // Row 1: the unwaivable floor. Nothing is read but the table (V4: before any input
        // check, so a malformed call still raises the alert).
        if let Some(e) = entry.filter(|e| e.floor) {
            let mut o = FloorOutcome::new(Verdict::Deny, FloorReason::Floor);
            o.class = Some(e.class);
            o.alert = Some(self.hard_stop(HardStop::Floor, input));
            return o;
        }
        // Row 2: malformed input.
        if input.principal.is_empty()
            || input.actor.is_empty()
            || input.action_fp.is_empty()
            || input.session.is_empty()
            || input.args.is_some_and(has_duplicate_keys)
        {
            // No class on a malformed call: the outcome says only that it was refused.
            let mut o = FloorOutcome::new(Verdict::Deny, FloorReason::BadInput);
            if class == Some(Reversibility::Irreparable) {
                o.alert = Some(self.hard_stop(HardStop::IrreparableWithoutConsent, input));
            }
            return o;
        }
        let mut principal_only = BTreeSet::new();
        principal_only.insert(String::from(input.principal));
        // Row 3: deterministic typing, unknown => DEFER (only a new signed table resolves it).
        let Some(entry) = entry else {
            return self.defer(
                FloorReason::UnknownEffect,
                None,
                principal_only,
                true,
                input,
            );
        };
        let key = alloc::format!("{}/{}", input.server, input.tool);
        let declared = parties_of(entry, input.args);
        // Row 4: irreparable needs prior explicit consent of every affected person, read from
        // the call and the consent records only (registry independent). A resolution is not
        // consent: it never lifts this row.
        if entry.class == Reversibility::Irreparable {
            let everyone_consented = has_consent(input, input.principal, true)
                && declared
                    .iter()
                    .all(|p| p.as_deref().is_some_and(|p| has_consent(input, p, true)));
            if !everyone_consented {
                let mut o =
                    FloorOutcome::new(Verdict::Deny, FloorReason::IrreparableWithoutConsent);
                o.class = class;
                o.alert = Some(self.hard_stop(HardStop::IrreparableWithoutConsent, input));
                return o;
            }
        }
        let agreed = |p: &str| resolved.is_some_and(|r| r.contains(p));
        // Rows 5, 6: claims.
        let mut vetoes = Vec::new();
        let mut ignored = Vec::new();
        let mut pending: Vec<(String, bool)> = Vec::new();
        for c in input.claims {
            match claim_effect(c, input, &key, entry, self.registry) {
                ClaimEffect::Ignored(why) => ignored.push(why),
                ClaimEffect::Veto(h) => vetoes.push(h),
                ClaimEffect::Defer(h, id) => {
                    if !(id && agreed(&h)) {
                        pending.push((h, id));
                    }
                }
            }
        }
        if !vetoes.is_empty() {
            let mut o = FloorOutcome::new(Verdict::Deny, FloorReason::Veto);
            o.class = class;
            o.vetoes = vetoes;
            o.ignored = ignored;
            return o;
        }
        // Who a case would name: the principal, identified third parties, claim holders.
        let mut parties = principal_only.clone();
        if let Some(r) = resolved {
            parties.extend(r.iter().cloned());
        }
        let mut unresolvable = false;
        let mut unresolved_party = false;
        let mut third: BTreeSet<String> = BTreeSet::new();
        for p in &declared {
            match p {
                None => {
                    unresolvable = true;
                    unresolved_party = true;
                }
                Some(p) if p == input.principal => {}
                Some(p) => {
                    if !self.registry.status(p).identified() {
                        unresolvable = true;
                        unresolved_party = true;
                    }
                    parties.insert(p.clone());
                    third.insert(p.clone());
                }
            }
        }
        for (h, id) in &pending {
            parties.insert(h.clone());
            unresolvable |= !id;
        }
        let early = if !pending.is_empty() {
            Some(FloorReason::ClaimPending)
        } else if unresolved_party {
            Some(FloorReason::AffectedPartyUnresolved)
        } else if third
            .iter()
            .any(|p| !agreed(p) && !has_consent(input, p, false))
        {
            Some(FloorReason::ConsentMissing)
        } else {
            None
        };
        // Rows 9, 10. Also consulted for an early DEFER, so its case already names everyone a
        // composition would add (V2).
        let Ok(mut ledger) = self.ledger.lock() else {
            return FloorOutcome::new(Verdict::Deny, FloorReason::Internal);
        };
        let chain = ledger.check(
            &Step {
                principal: input.principal,
                session: input.session,
                tags: &entry.tags,
                subjects: &third,
                now: input.now_ms,
            },
            self.table.compositions(),
        );
        if let Some(reason) = early {
            drop(ledger);
            match &chain {
                Chain::Completes { parties: hit, .. } => {
                    unresolvable |= hit.is_empty();
                    parties.extend(hit.iter().cloned());
                }
                Chain::LedgerFull => unresolvable = true,
                Chain::None => {}
            }
            let unres = unresolvable || reason == FloorReason::AffectedPartyUnresolved;
            let mut o = self.defer(reason, class, parties, unres, input);
            o.ignored = ignored;
            return o;
        }
        match chain {
            Chain::Completes { name, parties: hit }
                if hit.is_empty() || !hit.iter().all(|p| agreed(p)) =>
            {
                drop(ledger);
                let unres = hit.is_empty();
                parties.extend(hit);
                let mut o = self.defer(FloorReason::Facilitation, class, parties, unres, input);
                o.ignored = ignored;
                o.composition = Some(name);
                o
            }
            Chain::LedgerFull => {
                drop(ledger);
                let mut o = self.defer(FloorReason::LedgerFull, class, parties, true, input);
                o.ignored = ignored;
                o
            }
            Chain::Completes { .. } | Chain::None => {
                ledger.record(&Step {
                    principal: input.principal,
                    session: input.session,
                    tags: &entry.tags,
                    subjects: &third,
                    now: input.now_ms,
                });
                let mut o = FloorOutcome::new(Verdict::Allow, FloorReason::Clear);
                o.class = class;
                o.ignored = ignored;
                o
            }
        }
    }
}

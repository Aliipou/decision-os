//! The ownership-registry seam (workstream F, `design/registry.md`).
//!
//! With [`crate::Pep::execute_titled`] the decision must carry a signed `title` member,
//! `{"object": <id>, "principal": <person kid>, "access": "use" | "exclusive"}`, naming the
//! object the action touches and the human it is done for. The PEP asks its own trusted
//! [`TitleSource`] (never the request) for the title verdict at `now` and meets it with
//! the other verdicts: it can only lower the result. A source error refuses
//! (`title_unavailable`); a missing or malformed member refuses (`title_missing`).

use dos_core::canon::Value;
use dos_core::store::StoreError;
use dos_core::verdict::Verdict;

use crate::code::Code;
use crate::value::{as_obj, as_str, get};

/// What the principal does with the object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Use,
    Exclusive,
}

/// One title question.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TitleQuery<'a> {
    pub object: &'a str,
    pub principal: &'a str,
    pub access: Access,
}

/// The registry, as the PEP sees it. Implementations must answer from trusted,
/// verified registry state; an unverifiable registry answers `Deny` or an error.
pub trait TitleSource {
    fn title_verdict(&self, q: &TitleQuery<'_>, now_unix_ms: i64) -> Result<Verdict, StoreError>;
}

/// The signed `title` member: (object, principal, access).
pub(crate) fn parse(d: &[(String, Value)]) -> Result<(String, String, Access), Code> {
    let t = get(d, "title").and_then(as_obj).ok_or(Code::TitleMissing)?;
    if t.len() != 3 {
        return Err(Code::TitleMissing);
    }
    let field = |k: &str| get(t, k).and_then(as_str).ok_or(Code::TitleMissing);
    let object = field("object")?;
    let principal = field("principal")?;
    let access = match field("access")? {
        "use" => Access::Use,
        "exclusive" => Access::Exclusive,
        _ => return Err(Code::TitleMissing),
    };
    if object.is_empty() || principal.is_empty() {
        return Err(Code::TitleMissing);
    }
    Ok((object.to_owned(), principal.to_owned(), access))
}

pub(crate) fn lookup(
    src: &dyn TitleSource,
    t: &(String, String, Access),
    now: i64,
) -> Result<Verdict, Code> {
    src.title_verdict(
        &TitleQuery {
            object: &t.0,
            principal: &t.1,
            access: t.2,
        },
        now,
    )
    .map_err(|_| Code::TitleUnavailable)
}

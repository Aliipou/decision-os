//! The `policy` area: the gateway policy engine (`dos-decision`).
//!
//! Ops `parse`, `classify`, `normalize_path`, `slug`, `evaluate`, `pdp`; the input
//! shapes are those of `conformance/vectors/policy`. Malformed input is
//! `invalid_input`, never a panic.

use dos_conformance::json::Json;
use dos_conformance::protocol::Output;
use dos_decision::{
    Action, Call, FixedEnv, Flavor, GatewayPolicy, Mode, Value, authority_verdict, classify_tool,
    evaluate, normalize_path, parse_policy, slug,
};
use serde_json::{Value as J, json};

use super::conv::{from_serde, invalid, to_serde};

fn to_value(j: &J) -> Option<Value> {
    Some(match j {
        J::Null => Value::Null,
        J::Bool(b) => Value::Bool(*b),
        J::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::Int(i128::from(i))
            } else if let Some(u) = n.as_u64() {
                Value::Int(i128::from(u))
            } else {
                Value::Float(n.as_f64()?)
            }
        }
        J::String(s) => Value::Str(s.clone()),
        J::Array(a) => Value::Array(a.iter().map(to_value).collect::<Option<_>>()?),
        J::Object(m) => Value::Object(
            m.iter()
                .map(|(k, v)| Some((k.clone(), to_value(v)?)))
                .collect::<Option<_>>()?,
        ),
    })
}

fn string(j: &J, key: &str) -> Option<String> {
    j.get(key)?.as_str().map(str::to_owned)
}

fn env(input: &J) -> Option<FixedEnv> {
    let flavor = match input.get("flavor")?.as_str()? {
        "posix" => Flavor::Posix,
        "nt" => Flavor::Nt,
        _ => return None,
    };
    let vars = pairs(input.get("env")?)?;
    Some(FixedEnv { flavor, vars })
}

fn strs(j: &J) -> Option<Vec<String>> {
    j.as_array()?
        .iter()
        .map(|x| x.as_str().map(str::to_owned))
        .collect()
}

/// An object of string values, in order.
fn pairs(j: &J) -> Option<Vec<(String, String)>> {
    j.as_object()?
        .iter()
        .map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
        .collect()
}

fn summary(p: &GatewayPolicy) -> J {
    json!({
        "mode": if p.mode == Mode::Observe { "observe" } else { "enforce" },
        "profile": p.profile.as_str(),
        "ask_timeout_seconds": if p.ask_timeout_seconds.is_finite() {
            json!(p.ask_timeout_seconds)
        } else {
            json!(dos_decision::py::float_repr(p.ask_timeout_seconds))
        },
        "hide_denied_tools": p.hide_denied_tools,
        "notify": p.notify,
        "open_dashboard": p.open_dashboard,
        "dashboard_port": p.dashboard_port,
        "guardrails": {
            "enabled": p.guardrails.enabled,
            "levels": p.guardrails.levels.iter().map(|(a, b)| json!([a, b])).collect::<Vec<_>>(),
            "extra_protected_paths": p.guardrails.extra_protected_paths,
        },
        "rules": p.rules.iter().map(|r| json!({
            "index": r.index,
            "decision": r.decision.as_str(),
            "client": r.client,
            "server": r.server,
            "tool": r.tool,
            "model": r.model,
            "args": r.args.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
            "reason": r.reason,
            "redact": r.redact,
            "describe": r.describe(),
        })).collect::<Vec<_>>(),
        "upstreams": p.upstreams.iter().map(|(a, b)| json!([a, b])).collect::<Vec<_>>(),
        "revision": p.revision,
    })
}

fn opt_value(j: Option<&J>) -> Option<Option<Value>> {
    match j {
        None | Some(J::Null) => Some(None),
        Some(v) => Some(Some(to_value(v)?)),
    }
}

/// `Some(out)` is the vector's output object; `None` is malformed input.
fn run(input: &J) -> Option<J> {
    match input.get("op")?.as_str()? {
        "parse" => Some(
            match parse_policy(input.get("text")?.as_str()?, "policy.toml") {
                Ok(p) => json!({ "ok": summary(&p) }),
                Err(e) if e.0.starts_with("policy.toml: invalid TOML: ") => {
                    json!({ "error": "policy.invalid-toml" })
                }
                Err(e) => json!({ "error": e.0 }),
            },
        ),
        "classify" => {
            let hints = strs(input.get("hints")?)?;
            Some(json!({ "ok": classify_tool(input.get("name")?.as_str()?, &hints).as_str() }))
        }
        "normalize_path" => {
            Some(json!({ "ok": normalize_path(input.get("path")?.as_str()?, &env(input)?) }))
        }
        "slug" => Some(json!({ "ok": slug(input.get("name")?.as_str()?) })),
        "evaluate" => {
            let p = parse_policy(input.get("policy")?.as_str()?, "policy.toml").ok()?;
            let args = opt_value(input.get("args"))?;
            let hints = strs(input.get("hints")?)?;
            let (client, server, tool) = (
                string(input, "client")?,
                string(input, "server")?,
                string(input, "tool")?,
            );
            let model = input.get("model").and_then(J::as_str);
            let call = Call {
                client: &client,
                server: &server,
                tool: &tool,
                model,
                args: args.as_ref(),
                hints: &hints,
            };
            let m = evaluate(&p, &call, &pairs(input.get("learned")?)?, &env(input)?);
            Some(json!({ "ok": {
                "decision": m.decision.as_str(),
                "purpose": m.purpose,
                "reason": m.reason,
                "redact": m.redact,
                "source": m.source.as_str(),
            }}))
        }
        "pdp" => {
            let parsed;
            let policy = match input.get("policy") {
                None | Some(J::Null) => Err(input.get("policy_error")?.as_str()?),
                Some(t) => {
                    parsed = parse_policy(t.as_str()?, "policy.toml").ok()?;
                    Ok(&parsed)
                }
            };
            let a = input.get("action")?;
            let action = Action {
                actor: string(a, "actor")?,
                tool: string(a, "tool")?,
                action_purpose: a
                    .get("action_purpose")
                    .and_then(J::as_str)
                    .map(str::to_owned),
                data_labels: strs(a.get("data_labels")?)?,
                payload: opt_value(a.get("payload"))?,
            };
            let approved = input.get("approved")?.as_bool()?;
            let r = authority_verdict(
                policy,
                &action,
                &pairs(input.get("learned")?)?,
                &env(input)?,
                || approved,
            );
            Some(json!({ "ok": { "verdict": r.verdict.as_str(), "reason": r.reason } }))
        }
        _ => None,
    }
}

pub fn handle(input: &Json) -> Output {
    let Some(v) = to_serde(input) else {
        return invalid();
    };
    let Some(out) = run(&v) else {
        return invalid();
    };
    if let Some(ok) = out.get("ok") {
        return from_serde(ok).map_or_else(invalid, Output::Ok);
    }
    match out.get("error").and_then(J::as_str) {
        Some(code) => Output::Error(code.to_owned()),
        None => invalid(),
    }
}

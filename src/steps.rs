//! The step table and its router. The table is the concatenation of each
//! family's own array (`kv_steps.rs` first, later families appended), so a
//! step's index is its identity and a family only ever appends. `route`
//! finds the family by index range and hands its router the family-local
//! index: the one place that applies the class of a step's own input error
//! and the recorded evidence, so no family can forget either.

use serde_json::{Value, json};

use crate::call::{Ctx, with_recorded_evidence};
use crate::capability_steps;
use crate::kv_steps;
use crate::policy_steps;
use crate::reply;
use crate::transit_key_steps;
use crate::transit_steps;

/// One family's slice of the step table: its entries and its router.
#[derive(Clone, Copy)]
pub struct Family {
    pub specs: fn() -> Value,
    /// Gets the family-local index. `Err` is the tester's own input
    /// (`fatal` `input`); anything else is a reply the family built itself.
    pub route: fn(&Ctx, usize, &Request) -> Result<String, String>,
    /// Gets the family-local index and the step's arguments as written, slots
    /// included, before any instance exists: what `bddkit_validate_step`
    /// refuses before the run.
    pub validate: fn(usize, &[String]) -> Result<(), String>,
}

/// The `validate` of a family with nothing to check before the run.
#[expect(
    clippy::unnecessary_wraps,
    reason = "it stands in for a family's `validate`, whose type is fixed"
)]
fn accepts_all(_: usize, _: &[String]) -> Result<(), String> {
    Ok(())
}

pub const KV: Family = Family {
    specs: kv_steps::specs,
    route: kv_steps::route,
    validate: accepts_all,
};

pub const TRANSIT: Family = Family {
    specs: transit_steps::specs,
    route: transit_steps::route,
    validate: accepts_all,
};

pub const TRANSIT_KEYS: Family = Family {
    specs: transit_key_steps::specs,
    route: transit_key_steps::route,
    validate: accepts_all,
};

pub const POLICIES: Family = Family {
    specs: policy_steps::specs,
    route: policy_steps::route,
    validate: accepts_all,
};

pub const CAPABILITIES: Family = Family {
    specs: capability_steps::specs,
    route: capability_steps::route,
    validate: capability_steps::validate,
};

/// The families in index order. Append only: the adapters' `unsupported_steps`
/// and `bddkit_validate_step` rely on the indices.
const FAMILIES: &[Family] = &[KV, TRANSIT, TRANSIT_KEYS, POLICIES, CAPABILITIES];

fn specs_of(families: &[Family]) -> Value {
    Value::Array(
        families
            .iter()
            .flat_map(|family| (family.specs)().as_array().cloned().unwrap_or_default())
            .collect(),
    )
}

/// The length of the table, derived from the families (tests only: `route_in`
/// walks the same lengths, so an out-of-range index — a host/ABI bug, never a
/// tester's — is a plain `fatal` with no network call).
#[cfg(test)]
pub fn step_count_of(families: &[Family]) -> u32 {
    u32::try_from(specs_of(families).as_array().map_or(0, Vec::len)).unwrap_or(u32::MAX)
}

#[cfg(test)]
pub fn step_count() -> u32 {
    step_count_of(FAMILIES)
}

pub fn spec_json() -> Value {
    specs_of(FAMILIES)
}

pub struct Request {
    pub args: Vec<String>,
    pub docstring: Option<String>,
    pub table: Option<Vec<Vec<String>>>,
    pub ctx: reply::Ctx,
}

impl Request {
    pub fn parse(value: &Value) -> Self {
        let args = value["args"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|v| v.as_str().unwrap_or_default().to_string())
                    .collect()
            })
            .unwrap_or_default();
        Self {
            args,
            docstring: value["docstring"].as_str().map(str::to_string),
            table: value["table"].as_array().map(|rows| {
                rows.iter()
                    .map(|row| {
                        row.as_array()
                            .map(|cells| {
                                cells
                                    .iter()
                                    .map(|c| c.as_str().unwrap_or_default().to_string())
                                    .collect()
                            })
                            .unwrap_or_default()
                    })
                    .collect()
            }),
            ctx: reply::Ctx {
                artifacts_dir: value["artifacts_dir"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
                workspace_dir: value["workspace_dir"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
                debug: value["debug"].as_bool().unwrap_or(false),
            },
        }
    }

    /// A capture the expression guarantees. Absent means the host and this
    /// table disagree about the step, a bug to report, never to panic on.
    pub fn arg(&self, index: usize) -> Result<&str, String> {
        self.args
            .get(index)
            .map(String::as_str)
            .ok_or_else(|| format!("the step payload has no argument {index}"))
    }
}

pub fn route(ctx: &Ctx, step_index: u32, request: &Request) -> String {
    route_in(FAMILIES, ctx, step_index, request)
}

/// The family a step index falls in and the index inside it.
fn family_of(families: &[Family], index: u32) -> Option<(&Family, usize)> {
    let mut local = index as usize;
    for family in families {
        let len = (family.specs)().as_array().map_or(0, Vec::len);
        if local < len {
            return Some((family, local));
        }
        local -= len;
    }
    None
}

pub fn route_in(families: &[Family], ctx: &Ctx, step_index: u32, request: &Request) -> String {
    let Some((family, local)) = family_of(families, step_index) else {
        return reply::fatal(
            &format!("unknown step {step_index}"),
            None,
            &json!([]),
            &request.ctx,
        );
    };
    let reply = (family.route)(ctx, local, request)
        .unwrap_or_else(|error| reply::fatal_input(&error, None, &json!([]), &request.ctx));
    with_recorded_evidence(reply, ctx, request.ctx.debug)
}

/// What the step's own family refuses before the run; an index past the table
/// is the provider check's business, not this one's.
pub fn validate(index: u32, args: &[String]) -> Result<(), String> {
    family_of(FAMILIES, index).map_or(Ok(()), |(family, local)| (family.validate)(local, args))
}

#[cfg(test)]
#[path = "steps_tests.rs"]
mod tests;

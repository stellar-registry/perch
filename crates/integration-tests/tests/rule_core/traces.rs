//! rule-core's document traces as Perch's recovery has them.
//!
//! rule-core's model gives a recovery configuration a ZK factor, an adapter
//! and a pool, which an any-contract rule leaves out and a grant rule may
//! not be scoped to. Perch's recovery has no ZK factor: its account leaves
//! out only the controller. A trace's guardian-only projection drops the
//! factor, the two contracts from every lowered rule's exclusions, and every
//! refused authorization that calls either. No other verdict or record
//! changes: an exclusion only decides a call on the excluded contract, and a
//! refused authorization leaves the records as they were. A trace that still
//! names the adapter or the pool (a grant rule scoped to one, an accepted
//! call) tests what Perch no longer has, and is left out. rule-core's runner
//! checks every projection (`documents::check`).

use rule_eval_conformance::documents::{self, Trace};
use serde_json::Value as J;
use std::path::{Path, PathBuf};

/// One directory's traces, each as Perch's recovery has it.
pub struct Traces {
    /// Every trace kept, projected where it named a ZK factor, by path.
    pub traces: Vec<(PathBuf, Trace)>,
    /// How many of `traces` are projections.
    pub projected: usize,
    /// The traces left out, by name.
    pub left_out: Vec<String>,
}

/// The traces in `dir` ([`documents::load_dir`]) as Perch's recovery has
/// them; panics on a file that does not load, or on a projection rule-core's
/// runner refuses.
pub fn load(dir: &Path) -> Traces {
    let mut out = Traces {
        traces: Vec::new(),
        projected: 0,
        left_out: Vec::new(),
    };
    // `load_dir` checks each file carries its name; the projection reads the
    // same file as JSON.
    for (path, t) in documents::load_dir(dir).unwrap_or_else(|e| panic!("{e}")) {
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{e}"));
        let v: J = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}"));
        match guardian_only(v) {
            Projection::Unchanged => out.traces.push((path, t)),
            Projection::Projected(v) => {
                let p: Trace =
                    serde_json::from_value(v).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
                documents::check(&p).unwrap_or_else(|e| {
                    panic!("{}: the guardian-only projection: {e}", path.display())
                });
                out.projected += 1;
                out.traces.push((path, p));
            }
            Projection::LeftOut => out.left_out.push(t.name),
        }
    }
    out
}

/// The trace `v` as Perch's recovery has it, or `None` if it is left out.
/// rule-core's runner does not check it here; [`load`] does.
pub fn project(v: J) -> Option<J> {
    match guardian_only(v.clone()) {
        Projection::Unchanged => Some(v),
        Projection::Projected(p) => Some(p),
        Projection::LeftOut => None,
    }
}

enum Projection {
    Unchanged,
    Projected(J),
    LeftOut,
}

fn guardian_only(mut v: J) -> Projection {
    let mut zk: Vec<J> = Vec::new();
    for at in ["/document/recovery", "/scoped/admin/recovery"] {
        if let Some(r) = v.pointer_mut(at).and_then(J::as_object_mut) {
            if let Some(z) = r.insert("zk".into(), J::Null).filter(|z| !z.is_null()) {
                zk.extend([z["adapter"].clone(), z["pool"].clone()]);
            }
        }
    }
    if zk.is_empty() {
        return Projection::Unchanged;
    }
    if let Some(rules) = v.pointer_mut("/lowered/ok").and_then(J::as_array_mut) {
        for rule in rules {
            if let Some(except) = rule
                .pointer_mut("/contract/any_except")
                .and_then(J::as_array_mut)
            {
                except.retain(|c| !zk.contains(c));
            }
        }
    }
    if let Some(auths) = v.pointer_mut("/authorizations").and_then(J::as_array_mut) {
        auths.retain(|a| !(a["expected"] == "refused" && names(&a["batch"], &zk)));
    }
    if names(&v, &zk) {
        Projection::LeftOut
    } else {
        Projection::Projected(v)
    }
}

/// Whether any string in `v` is one of `ids`.
fn names(v: &J, ids: &[J]) -> bool {
    match v {
        J::Array(a) => a.iter().any(|x| names(x, ids)),
        J::Object(o) => o.values().any(|x| names(x, ids)),
        J::String(_) => ids.contains(v),
        _ => false,
    }
}

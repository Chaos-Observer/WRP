//! Inspect structure only. Never pass a user template to the node launcher.
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    ffi::OsString,
    io::{self, Write},
    path::Path,
};
use wrp_framework::{Catalog, Placement};
use wrp_node::{runtime::assembly, Result};

/// Evidence is a separately reviewed, per-scenario inventory. The framework
/// never uses these labels for compatibility, activation or authorization.
#[derive(Deserialize)]
struct Coverage {
    id: String,
    layer: String,
    status: String,
    current: String,
    gate: String,
    operation_review: Vec<OperationReview>,
}

#[derive(Deserialize, serde::Serialize)]
struct OperationReview {
    role: String,
    operations: Vec<String>,
    level: String,
    scope: String,
    source: Option<String>,
    test: Option<Scenario>,
}

#[derive(Deserialize, serde::Serialize)]
struct Scenario {
    path: String,
    name: String,
}

#[derive(Deserialize)]
struct Review {
    operation_review_version: String,
    components: Vec<Coverage>,
}

fn review() -> Result<Review> {
    const EVIDENCE: &[u8] = include_bytes!("../../../../../specs/architecture/module-map-v1.json");
    let review: Review =
        serde_json::from_slice(EVIDENCE).map_err(|_| "invalid_module_inventory")?;
    if review.operation_review_version != "wrp-operation-review/1-candidate" {
        return Err("incompatible_module_review".into());
    }
    Ok(review)
}

fn review_counts() -> std::collections::BTreeMap<&'static str, usize> {
    [("scenario", 0), ("building_block", 0), ("unmapped", 0)].into()
}

fn modules(catalog: &Catalog, name: Option<&str>) -> Result<Vec<Value>> {
    let review = review()?;
    let mut rows = Vec::new();
    for module in catalog.modules().filter(|m| name.is_none_or(|n| m.id == n)) {
        let row = review
            .components
            .iter()
            .find(|v| v.id == module.id)
            .ok_or("missing_module_inventory")?;
        let mut counts = review_counts();
        for item in &row.operation_review {
            *counts
                .get_mut(item.level.as_str())
                .ok_or("invalid_review_level")? += item.operations.len();
        }
        let mut value = json!({
            "role_operation_counts":counts,
            "id":module.id,"kind":module.kind,"group":row.layer, "roles":module.roles,
            "purpose":module.purpose, "candidate_operations":module.operations.len(),
            "evidence":{"scope":"per_scenario_only","status":row.status,"current":row.current,"next":row.gate}
        });
        if name.is_some() {
            value["operations"] = json!(module.operations);
            value["operation_review"] = json!(row.operation_review);
            value["dependencies"] = json!(module.dependencies);
            value["role_contracts"] = json!(module.role_contracts);
        }
        rows.push(value);
    }
    Ok(rows)
}

impl Review {
    fn entry(&self, role: &wrp_framework::Role, name: &str) -> Result<&OperationReview> {
        let inventory = self;
        let mut matching = inventory
            .components
            .iter()
            .filter(|m| m.id == role.module)
            .flat_map(|m| &m.operation_review)
            .filter(|item| item.role == role.role && item.operations.iter().any(|op| op == name));
        let entry = matching.next().ok_or("missing_operation_review")?;
        if matching.next().is_some() {
            return Err("duplicate_operation_review".into());
        }
        Ok(entry)
    }
}

fn workflow(catalog: &Catalog, id: &str) -> Result<Value> {
    let flow = catalog
        .workflows()
        .find(|item| item.id == id)
        .ok_or("unknown_workflow")?;
    let review = review()?;
    let mut value = serde_json::to_value(flow)?;
    for (i, step) in flow.steps.iter().enumerate() {
        for (j, call) in step.calls.iter().enumerate() {
            value["steps"][i]["calls"][j]["evidence"] =
                json!(review.entry(&call.consumer.role, &call.operation)?);
        }
    }
    let mut acceptance = Vec::new();
    for module in &flow.modules {
        let row = review
            .components
            .iter()
            .find(|r| r.id == *module)
            .ok_or("missing_module_inventory")?;
        acceptance.push(
            json!({"module":module,"status":row.status,"current":row.current,"next":row.gate}),
        );
    }
    value["acceptance_gates"] = json!(acceptance);
    value["domain_scopes_checked"] = json!(false);
    value["end_to_end_tested"] = json!(false);
    Ok(value)
}

fn call(catalog: &Catalog, profile: &str, label: &str, name: &str) -> Result<Value> {
    let plan = catalog.plan(profile)?;
    let mut selected = plan
        .stages()
        .iter()
        .flatten()
        .filter(|r| r.label() == label);
    let instance = selected.next().ok_or("unknown_role_instance")?;
    if selected.next().is_some() {
        return Err("ambiguous_role_instance".into());
    }
    let (op, gates) = catalog.inspect_operation(&plan, instance, name)?;
    let (scope, exposure) = catalog.role_interface(&instance.role)?;
    let inventory = review()?;
    let entry = inventory.entry(&instance.role, name)?;
    let local: Vec<_> = plan
        .bindings()
        .iter()
        .filter(|b| {
            &b.consumer == instance
                && matches!(b.placement, Placement::Local | Placement::SameDomain)
        })
        .collect();
    Ok(json!({
        "profile":profile, "consumer":instance,"scope":scope,"exposure":exposure,
        "evidence":entry,"operation":op,"role_dependencies":local,"service_conditions":gates,
        "authorization_checked":false,"availability_checked":false
    }))
}

/// Keep acceptance gates even for roles with a scenario. A linked test is
/// neither a release verdict nor a successful run on this particular build.
fn gaps(catalog: &Catalog) -> Result<Value> {
    let review = review()?;
    let mut pending = Vec::new();
    let mut gates = Vec::new();
    let mut counts = review_counts();
    let mut pairs = std::collections::BTreeSet::new();
    for row in &review.components {
        let module = catalog
            .modules()
            .find(|m| m.id == row.id)
            .ok_or("missing_module_inventory")?;
        gates.push(
            json!({"module":row.id,"kind":module.kind,"current":row.current,
            "status":row.status,"next":row.gate}),
        );
        for item in &row.operation_review {
            for op in &item.operations {
                if !pairs.insert((&row.id, &item.role, op))
                    || !module.operations_for(&item.role).any(|o| o.name == *op)
                {
                    return Err("invalid_operation_review".into());
                }
                *counts
                    .get_mut(item.level.as_str())
                    .ok_or("invalid_review_level")? += 1;
                if item.level != "scenario" {
                    pending.push(json!({"module":row.id,"role":item.role,"operation":op,
                        "level":item.level,"source":item.source,"scope":item.scope}));
                }
            }
        }
    }
    let expected: usize = catalog
        .modules()
        .flat_map(|m| &m.operations)
        .map(|op| op.handler_roles.len())
        .sum();
    if pairs.len() != expected || gates.len() != catalog.modules().count() {
        return Err("incomplete_operation_review".into());
    }
    Ok(json!({
        "schema":review.operation_review_version,"role_operation_counts":counts,
        "scope":"scenario_links_only","without_named_scenario":pending,"acceptance_gates":gates,
        "tests_executed":false,"release_evaluated":false
    }))
}

pub(super) fn run(mut args: impl Iterator<Item = OsString>) -> Result<()> {
    let catalog = assembly::catalog()?;
    let arg = args.next().ok_or("missing_template")?;
    let next = args.next();
    if arg != "--call" && args.next().is_some() {
        return Err("invalid_options".into());
    }
    let mut report = json!({
        "schema": "wrp-composition-report/2-candidate",
        "scope": "static_plan_only",
        "services_started": false,
    });
    match (arg.to_str(), next) {
        (Some("--architecture"), None) => report["architecture"] = assembly::architecture()?,
        (Some("--gaps"), None) => report["review"] = gaps(&catalog)?,
        (Some("--list"), None) => {
            report["profiles"] = json!(catalog.profile_names().collect::<Vec<_>>());
        }
        (Some("--workflows"), None) => {
            report["workflows"]=json!(catalog.workflows().map(|flow|json!({
                "id":flow.id,"modules":flow.modules,"domain_slots":flow.domain_slots,
                "steps":flow.steps.len(),"calls":flow.steps.iter().map(|step|step.calls.len()).sum::<usize>()
            })).collect::<Vec<_>>());
        }
        (Some("--workflow"), Some(name)) => {
            report["workflow"] = workflow(&catalog, name.to_str().ok_or("unknown_workflow")?)?;
        }
        (Some("--applications"), None) => {
            report["applications"] = json!(assembly::applications(&catalog)?);
            report["application_scope"] = json!("replicated_state_machines_only");
        }
        (Some("--services"), None) => {
            report["services"] = json!(assembly::registered_services(&catalog)?);
            report["service_scope"] = json!("fixed_membership_profile_inventory");
        }
        (Some("--modules"), None) => {
            report["modules"] = json!(modules(&catalog, None)?);
        }
        (Some("--module"), Some(name)) => {
            let id = name.to_str().ok_or("unknown_module")?;
            report["module"] = modules(&catalog, Some(id))?.pop().ok_or("unknown_module")?;
        }
        (Some("--call"), Some(profile)) => {
            let label = args.next().ok_or("missing_role_instance")?;
            let operation = args.next().ok_or("missing_operation")?;
            if args.next().is_some() {
                return Err("invalid_options".into());
            }
            report["call"] = call(
                &catalog,
                profile.to_str().ok_or("unknown_template")?,
                label.to_str().ok_or("unknown_role_instance")?,
                operation.to_str().ok_or("unknown_operation")?,
            )?;
        }
        (Some("--all"), None) => {
            let plans = catalog
                .profile_names()
                .map(|name| catalog.plan(name))
                .collect::<std::result::Result<Vec<_>, _>>()?;
            report["plans"] = json!(plans);
        }
        (Some("--file"), Some(path)) if !path.is_empty() => {
            report["plans"] = json!([assembly::plan_file(&catalog, Path::new(&path))?]);
        }
        (Some(name), None) if !name.starts_with('-') => {
            report["plans"] = json!([catalog.plan(name)?]);
        }
        _ => return Err("invalid_options".into()),
    }
    let mut stdout = io::stdout().lock();
    serde_json::to_writer(&mut stdout, &report)?;
    writeln!(stdout)?;
    Ok(())
}

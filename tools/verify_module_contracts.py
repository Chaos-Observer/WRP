"""Validate candidate module architecture and regenerate its functional index.

Structural consistency is separate from runtime conformance or release evidence.
Logical operation names in this design are not implemented wire endpoints.
"""
from __future__ import annotations

import argparse
from collections import Counter
from graphlib import CycleError, TopologicalSorter
import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
CONTRACTS = "specs/architecture/module-contracts-v2-candidate.json"
SCHEMA = "specs/architecture/module-contracts-v2-candidate.schema.json"
CATALOG = "specs/architecture/module-map-v1.json"
SYSTEM_PLAN = "specs/architecture/v1.2.json"
CALL_CONTRACT = "specs/architecture/call-observation-1.json"
INDEX = "docs/current/architecture/module-functions.md"
KINDS = {
    "protocol_contract": {"Protocol"},
    "cross_cutting_policy": {"Security"},
    "infrastructure_service": {"IO", "Connection", "State", "Event", "Store", "Replication"},
    "domain_service": {"Identity", "Domain", "Authorization", "Content", "Compute", "Asset", "Things",
                       "Interaction", "Social", "IM", "Agent", "Arbitration", "World"},
    "runtime_subsystem": {"Runtime"},
    "client_library": {"Vault", "SDK"},
    "operations_tooling": {"Ops"},
    "evolution_contract": {"Evolution"},
    "reference_suite": {"Examples"},
}
MODES = {
    "command": "命令", "query": "查询", "subscription": "订阅", "pure": "纯计算",
    "local_control": "本地控制", "verification": "验证",
}
BOUNDARIES = {"none": "无副作用", "session": "会话", "local": "本地", "domain": "域内", "external": "外部履约"}
AUTHORITIES = {"none": "无业务权威", "local": "本地所有", "domain": "按域所有", "split": "客户端与投递域分工"}


def unique_object(items):
    result = {}
    for name, value in items:
        if name in result:
            raise ValueError(f"duplicate JSON field {name}")
        result[name] = value
    return result


def load(path):
    return json.loads((ROOT / path).read_text(encoding="utf8"), object_pairs_hook=unique_object)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def indexed(rows, field, label):
    values = [row[field] for row in rows]
    require(len(values) == len(set(values)), f"duplicate {label}")
    return dict(zip(values, rows))


def topological(graph, label):
    require(all(set(needs) <= graph.keys() for needs in graph.values()), f"unknown {label} dependency")
    try:
        return tuple(TopologicalSorter(graph).static_order())
    except CycleError as error:
        raise ValueError(f"{label} cycle {error.args[-1]}") from None


def merge_domain_bindings(parent_rows, child_rows, *, remote=False):
    """Merge additive template bindings without silently changing their identity."""
    fields = ("binding_role", "for_domain") if remote else ("role",)
    merged = {row["id"]: {**row, "module_roles": list(row["module_roles"])} for row in parent_rows}
    for row in child_rows:
        prior = merged.get(row["id"])
        if prior is not None:
            require(all(prior[field] == row[field] for field in fields),
                    f"{row['id']} changes inherited binding identity")
        else:
            prior = {**row, "module_roles": []}
        by_pair = {(entry["module"], entry["role"]): entry for entry in prior["module_roles"]}
        for entry in row["module_roles"]:
            by_pair[(entry["module"], entry["role"])] = entry
        merged[row["id"]] = {**prior, **row, "module_roles": list(by_pair.values())}
    return merged


def expand_profiles(profiles):
    """Expand additive inheritance before validating the effective composition."""
    by_id = indexed(profiles, "id", "deployment profile")
    graph = {name: [row["extends"]] if row["extends"] is not None else [] for name, row in by_id.items()}
    expanded = {}
    for name in topological(graph, "profile"):
        row = by_id[name]
        parent = expanded.get(row["extends"], {
            "local": set(), "optional": set(), "module_roles": {},
            "local_domains": {}, "remote_domains": {}, "role_constraints": [], "acceptance": [],
        })
        local = parent["local"] | set(row["local_modules"])
        selected = {module: set(roles) for module, roles in parent["module_roles"].items()}
        for entry in row["module_roles"]:
            selected.setdefault(entry["module"], set()).add(entry["role"])
        expanded[name] = {
            "local": local,
            "optional": (parent["optional"] | set(row["optional_modules"])) - local,
            "module_roles": selected,
            "local_domains": merge_domain_bindings(list(parent["local_domains"].values()), row["local_domains"]),
            "remote_domains": merge_domain_bindings(list(parent["remote_domains"].values()), row["remote_domains"], remote=True),
            "role_constraints": list(dict.fromkeys(parent["role_constraints"] + row["role_constraints"])),
            "acceptance": list(dict.fromkeys(parent["acceptance"] + row["acceptance"])),
        }
    return expanded


def role_pairs(domain):
    pairs = [(entry["module"], entry["role"]) for entry in domain["module_roles"]]
    require(len(pairs) == len(set(pairs)), f"{domain['id']} duplicate module role binding")
    return set(pairs)


def role_definitions(row):
    return indexed(row["role_contracts"], "id", f"{row['id']} role contract")


def role_instances(profile, rows):
    """Each domain-scoped role gets one instance for every explicit domain binding."""
    instances = set()
    for module, selected in profile["module_roles"].items():
        for role in selected:
            if role_definitions(rows[module])[role]["scope"] == "domain":
                domains = [name for name, domain in profile["local_domains"].items()
                           if (module, role) in role_pairs(domain)]
                require(domains, f"{module}/{role} selected domain role has no local domain binding")
                instances.update((module, role, name) for name in domains)
            else:
                instances.add((module, role, None))
    return instances


def instance_label(instance):
    module, role, domain = instance
    return f"{domain or 'node'}/{module}/{role}"


def remote_binding(profile, binding_role, consumer_domain):
    """Select the domain-specific relationship, with an explicit node default."""
    candidates = list(profile["remote_domains"].values())
    if consumer_domain is not None:
        exact = [row for row in candidates if row["binding_role"] == binding_role
                 and row["for_domain"] == consumer_domain]
        if exact:
            require(len(exact) == 1, f"ambiguous {binding_role}/{consumer_domain} remote binding")
            return exact[0]
    default = [row for row in candidates if row["binding_role"] == binding_role and row["for_domain"] is None]
    require(len(default) <= 1, f"ambiguous {binding_role} remote default")
    return default[0] if default else None


def local_candidates(dependency, instances):
    return sorted((module, role, domain) for module, role, domain in instances
                  if module == dependency["module"] and role in dependency["provider_roles"] and domain is None)


def assembly_plan(profile, rows, instances=None):
    """Plan required local capabilities. Same-domain and remote calls are separate."""
    instances = role_instances(profile, rows) if instances is None else instances
    host = ("Runtime", "node_host", None)
    require(host in instances, "local assembly requires Runtime/node_host")
    ready = {host}
    waiting = set(instances) - ready
    stages, selected = [[host]], {}
    requirements = {}
    for instance in instances:
        module, role, _ = instance
        requirements[instance] = [dependency for dependency in rows[module]["dependencies"]
                                  if dependency["placement"] == "local"
                                  and dependency["requirement"] == "required"
                                  and role in dependency["consumer_roles"]]
        for dependency in requirements[instance]:
            require(local_candidates(dependency, instances),
                    f"{instance_label(instance)} missing local {dependency['module']}")
    require(not requirements[host], "Runtime bootstrap cannot wait on supervised local roles")
    while waiting:
        batch = sorted(waiting, key=instance_label)
        batch = [instance for instance in batch if all(
            any(candidate in ready for candidate in local_candidates(dependency, instances))
            for dependency in requirements[instance])]
        require(batch, "required local dependency cycle among " + ", ".join(sorted(map(instance_label, waiting))))
        for instance in batch:
            selected[instance] = {
                dependency["id"]: next(candidate for candidate in local_candidates(dependency, instances) if candidate in ready)
                for dependency in requirements[instance]
            }
        stages.append(batch)
        ready.update(batch)
        waiting.difference_update(batch)
    return {"stages": stages, "providers": selected, "shutdown": list(reversed(stages))}


def validate_profiles(profiles, rows):
    # Raw declarations may be deltas. Validate effective coverage after expansion.
    for name, profile in indexed(profiles, "id", "deployment profile").items():
        for field in ("local_modules", "optional_modules"):
            require(set(profile[field]) <= rows.keys(), f"{name} unknown {field}")
        require(not set(profile["local_modules"]) & set(profile["optional_modules"]),
                f"{name} duplicates required and optional local modules")
        pairs = [(entry["module"], entry["role"]) for entry in profile["module_roles"]]
        require(len(pairs) == len(set(pairs)), f"{name} duplicate local module role")
        for module, role in pairs:
            require(module in rows and role in rows[module]["roles"], f"{name} selects unknown {module} role")
        for field in ("local_domains", "remote_domains"):
            indexed(profile[field], "id", f"{name} {field}")
            for domain in profile[field]:
                role_pairs(domain)
    expanded = expand_profiles(profiles)
    for name, profile in expanded.items():
        selected = profile["module_roles"]
        require(sum(map(len, selected.values())) <= 256, f"{name} too many selected roles")
        require(len(profile["local_domains"]) + len(profile["remote_domains"]) <= 64,
                f"{name} too many domain bindings")
        require(set(selected) == profile["local"],
                f"{name} must select roles for every and only enabled local module")
        require("Runtime" in profile["local"], f"{name} requires a local runtime subsystem")
        require("Examples" not in profile["local"] | profile["optional"],
                f"{name} cannot load Examples as an online service")
        local_domains, remote_domains = profile["local_domains"], profile["remote_domains"]
        require(not (set(local_domains) & set(remote_domains)), f"{name} binds one alias as both local and remote")
        for domain_id, domain in local_domains.items():
            bindings = role_pairs(domain)
            require(domain_id != "node", f"{name} reserved domain alias node")
            require(bindings, f"{name}/{domain_id} has no domain roles")
            require({module for module, _ in bindings} <= profile["local"],
                    f"{name}/{domain_id} domain modules must be enabled locally")
            for module, role in bindings:
                require(role in rows[module]["roles"], f"{name}/{domain_id} selects unknown {module} role")
                require(role in selected.get(module, set()),
                        f"{name}/{domain_id} role {module}/{role} is absent from node selection")
                require(role_definitions(rows[module])[role]["scope"] == "domain",
                        f"{name}/{domain_id} has a non-domain role {module}/{role}")
            for module, role, label in [("Domain", "replica", "domain replica binding"),
                                        ("State", "domain_instance", "domain state"),
                                        ("Store", "domain_instance", "domain persistence")]:
                require((module, role) in bindings, f"{name}/{domain_id} lacks {label}")
        slots = [(domain["binding_role"], domain["for_domain"]) for domain in remote_domains.values()]
        require(len(slots) == len(set(slots)), f"{name} ambiguous remote binding purpose and scope")
        for domain_id, domain in remote_domains.items():
            bindings = role_pairs(domain)
            require(bindings, f"{name}/{domain_id} has no remote service bindings")
            require(domain["for_domain"] is None or domain["for_domain"] in local_domains,
                    f"{name}/{domain_id} remote binding names unknown consuming domain")
            require({module for module, _ in bindings} <= rows.keys(),
                    f"{name}/{domain_id} unknown remote module")
            for module, role in bindings:
                require(role in rows[module]["roles"], f"{name}/{domain_id} selects unknown remote {module}/{role}")
                require(role_definitions(rows[module])[role]["exposure"] == "domain_api",
                        f"{name}/{domain_id} remote role {module}/{role} is not a domain API")
        instances = role_instances(profile, rows)
        require(len(instances) <= 512, f"{name} too many role instances")
        resolutions = {}
        purposes = set()
        for instance in sorted(instances, key=instance_label):
            module, role, consumer_domain = instance
            for dependency in rows[module]["dependencies"]:
                if role not in dependency["consumer_roles"]:
                    continue
                providers = set(dependency["provider_roles"])
                placement = dependency["placement"]
                if placement == "local":
                    satisfied = bool(local_candidates(dependency, instances))
                elif placement == "same_domain":
                    satisfied = consumer_domain is not None and any(
                        (dependency["module"], provider) in role_pairs(local_domains[consumer_domain])
                        for provider in providers)
                elif placement == "remote_domain":
                    purposes.add((dependency["binding_role"], consumer_domain))
                    target = remote_binding(profile, dependency["binding_role"], consumer_domain)
                    satisfied = target is not None and any(
                        (dependency["module"], provider) in role_pairs(target) for provider in providers)
                    if target is not None:
                        require(satisfied, f"{name}/{instance_label(instance)} binding {target['id']} "
                                f"does not provide remote_domain {dependency['module']} for {dependency['id']}")
                        resolutions[(instance, dependency["id"])] = target["id"]
                elif placement == "selected_domain":
                    # Future targets are authorized and resolved at call time.
                    continue
                else:
                    satisfied = module == "Examples"
                if dependency["requirement"] == "required":
                    require(satisfied, f"{name}/{instance_label(instance)} needs {placement} "
                            f"{dependency['module']} role {sorted(providers)} for {dependency['id']}")
        for purpose, scope in slots:
            require(any(purpose == key and (scope is None or scope == domain) for key, domain in purposes),
                    f"{name} unused remote binding purpose or scope {purpose}")
        for domain_id, domain in local_domains.items():
            replication = {role for module, role in role_pairs(domain) if module == "Replication"}
            expected = {"replica": {"voter"}, "learner": {"learner"}}
            require(domain["role"] in expected and replication == expected[domain["role"]],
                    f"{name}/{domain_id} replication role must match the declared seat")
        profile["instances"] = instances
        profile["remote_resolutions"] = resolutions
        profile["assembly"] = assembly_plan(profile, rows, instances)
    return expanded


def check_provider_coverage(profiles, rows):
    """Find possible providers, never infer a trusted live route from a template."""
    active = set()
    surfaces = {}
    for name, profile in profiles.items():
        for module, role, domain in profile["instances"]:
            active.add((module, role))
            if domain is not None and profile["local_domains"][domain]["role"] == "learner":
                continue  # A learner cannot provide the complete read/write service.
            if role_definitions(rows[module])[role]["exposure"] == "domain_api":
                surfaces.setdefault((name, domain), set()).add((module, role))
    expected = {(name, role["id"]) for name, row in rows.items() for role in row["role_contracts"]
                if role["scope"] != "reference"}
    require(active == expected, f"templates omit roles {sorted(expected - active)}")
    for name, profile in profiles.items():
        profile["provider_examples"] = {}
        for alias, binding in sorted(profile["remote_domains"].items()):
            required = role_pairs(binding)
            matches = sorted(f"{host}/{domain or 'node'}" for (host, domain), offered in surfaces.items()
                             if required <= offered)
            require(matches, f"{name}/{alias} lacks one provider template for its complete service API")
            profile["provider_examples"][alias] = matches


def validate(data, catalog, schema=None, system_plan=None, call_contract=None):
    schema = load(SCHEMA) if schema is None else schema
    system_plan = load(SYSTEM_PLAN) if system_plan is None else system_plan
    Draft202012Validator.check_schema(schema)
    errors = sorted(Draft202012Validator(schema).iter_errors(data), key=lambda error: repr(list(error.path)))
    require(not errors, "schema: " + "; ".join(f"{list(e.path)} {e.message}" for e in errors[:8]))
    catalog_rows = indexed(catalog["components"], "id", "catalog entry")
    rows = indexed(data["modules"], "id", "module contract")
    require(sum(len(row["dependencies"]) for row in rows.values()) <= 512, "too many catalog dependencies")
    require(rows.keys() == catalog_rows.keys(), "module contracts must cover catalog exactly once")
    require(set(data["kinds"]) == set(KINDS), "review architecture kinds")
    expected_kind = {name: kind for kind, names in KINDS.items() for name in names}
    require(rows.keys() == expected_kind.keys(), "review new catalog entries and architecture kinds")
    for name, row in rows.items():
        require(row["kind"] == expected_kind[name], f"{name} architecture kind")
        require(len(row["roles"]) == len(set(row["roles"])), f"{name} duplicate role")
        operations = indexed(row["operations"], "name", f"{name} operation")
        # The overview records related contracts. Placement and requirement
        # depend on the consumer role, including optional and call-time services.
        catalog_dependencies = set(catalog_rows[name]["requires"])
        indexed(row["dependencies"], "id", f"{name} module dependency")
        roles = role_definitions(row)
        require(set(roles) == set(row["roles"]), f"{name} role contracts must cover roles exactly")
        handled = set()
        for operation in row["operations"]:
            handlers = set(operation["handler_roles"])
            require(handlers <= roles.keys(), f"{name} unknown operation handler")
            handled.update(handlers)
            if operation["mode"] == "pure":
                require(operation["boundary"] == "none", f"{name} pure operation cannot perform effects")
            if operation["mode"] == "command" and operation["boundary"] == "domain":
                require(all(roles[role]["scope"] == "domain" or
                            (name, role, operation["name"]) == ("SDK", "client_library", "submit")
                            for role in handlers), f"{name} domain command requires an authoritative role or SDK submission")
            if operation["mode"] == "command" and operation["boundary"] == "external":
                require(all(roles[role]["scope"] == "node" for role in handlers),
                        f"{name} external command requires an executor")
        require(handled == roles.keys(), f"{name} operations must cover every role")
        for role in roles.values():
            if role["scope"] == "client":
                require(role["exposure"] == "local", f"{name}/{role['id']} client role cannot expose a server API")
            if role["scope"] == "reference":
                require(name == "Examples" and role["exposure"] == "none",
                        f"{name}/{role['id']} reference role cannot expose an online API")
            if name == "Examples":
                require(role["scope"] == "reference", "Examples roles must remain reference-only")
            if name in {"Runtime", "Store", "State", "Protocol", "Security", "IO", "Ops"}:
                require(role["exposure"] == "local", f"{name} implementation roles must stay local")
            if name == "Replication" or (name == "Domain" and role["id"] == "replica"):
                require(role["scope"] == "domain" and role["exposure"] == "peer_protocol",
                        f"{name} replica is a scoped peer, not a business API")
            require((role["exposure"] == "none") == (name == "Examples"), f"{name} missing role interface")
        require(catalog_dependencies <= {dep["module"] for dep in row["dependencies"]},
                f"{name} missing catalog dependency")
        for dependency in row["dependencies"]:
            require(dependency["module"] in rows, f"{name} dependency names unknown module")
            provider = rows[dependency["module"]]
            require(set(dependency["consumer_roles"]) <= set(roles),
                    f"{name} dependency names unknown consumer role")
            require(set(dependency["provider_roles"]) <= set(provider["roles"]),
                    f"{name} dependency names unknown provider role")
            require(dependency["consumer_roles"] and dependency["provider_roles"],
                    f"{name}/{dependency['module']} role binding cannot be empty")
            require(dependency["placement"] != "reference" or name == "Examples",
                    f"{name} cannot make an implementation dependency reference-only")
            provider_definitions = role_definitions(provider)
            require(set(provider_definitions) == set(provider["roles"]),
                    f"{provider['id']} role contracts must cover roles exactly")
            placement = dependency["placement"]
            if placement == "same_domain":
                require(all(roles[role]["scope"] == "domain" for role in dependency["consumer_roles"]),
                        f"{name}/{dependency['id']} same_domain consumer must be domain-scoped")
                require(all(provider_definitions[role]["scope"] == "domain" for role in dependency["provider_roles"]),
                        f"{name}/{dependency['id']} same_domain provider must be domain-scoped")
            if placement == "local":
                require(all(provider_definitions[role]["scope"] in {"node", "client"}
                            for role in dependency["provider_roles"]),
                        f"{name}/{dependency['id']} local dependency cannot borrow a domain-owned role")
            if placement in {"remote_domain", "selected_domain"}:
                usage = dependency["calls"]
                required, conditional = set(usage["required"]), set(usage["conditional"])
                selected = required | conditional
                label = f"{name}/{dependency['id']}"
                require(selected and required.isdisjoint(conditional), f"{label} empty or ambiguous call requirements")
                require(selected <= operations.keys(), f"{label} unknown call")
                consumers = set(dependency["consumer_roles"])
                covered = set()
                for call in selected:
                    op = operations[call]
                    handlers = consumers.intersection(op["handler_roles"])
                    require(handlers and op["mode"] != "pure", f"{label} wrong handler or pure call")
                    covered.update(handlers)
                require(covered == consumers, f"{label} missing consumer call")
                require(all(provider_definitions[role]["exposure"] == "domain_api"
                            for role in dependency["provider_roles"]),
                        f"{name}/{dependency['id']} remote provider must expose a domain API")
        if row["kind"] == "domain_service":
            require(row["state"]["authority"] == ("split" if name == "IM" else "domain"),
                    f"{name} domain state ownership")
        if row["kind"] in {"runtime_subsystem", "client_library", "operations_tooling"}:
            require(row["state"]["authority"] == "local", f"{name} local state ownership")
        if row["kind"] in {"protocol_contract", "reference_suite"}:
            require(row["state"]["authority"] == "none", f"{name} cannot acquire domain authority")
        if name in {"Runtime", "Examples"}:
            require(not any(op["mode"] == "command" and op["boundary"] == "domain"
                            for op in row["operations"]), f"{name} cannot create business authority")
    entities = indexed(data["entities"], "id", "architecture entity")
    require({name: row["kind"] for name, row in entities.items()} == {
        "Specifications": "standard_system", "Framework": "framework", "Node": "distribution",
        "Runtime": "runtime_subsystem", "Platform": "application"
    }, "Specifications, Framework, Node, Runtime and Platform occupy distinct architecture roles")
    require({name: row["catalog_module"] for name, row in entities.items()} == {
        "Specifications": None, "Framework": None, "Node": None, "Runtime": "Runtime", "Platform": None
    }, "Runtime is one subsystem and Specifications/Framework/Node/Platform are not new peer modules")

    model = data["architecture_model"]
    concepts = indexed(model["concepts"], "id", "architecture concept")
    require(all(concepts.get(key, {}).get("category") == category for key, category in {
        "Specifications": "normative_standard_system", "Framework": "development_composition_framework",
        "Node": "installable_distribution", "Runtime": "node_local_host_subsystem",
        "NodeInstance": "running_node_instance", "RuntimeInstance": "node_local_runtime_instance",
        "Platform": "replaceable_application",
    }.items()), "architectural category conflict between standard, framework, distribution and host")
    require(set(concepts) == {"Specifications", "Framework", "Node", "Runtime", "ModuleContract", "SystemComponent",
                              "DomainInstance", "ReplicaGroup", "Platform", "EngineeringUnit",
                              "NodeInstance", "RuntimeInstance", "HostBoundary", "DeploymentProfile",
                              "ModuleRoleBinding", "CapabilityBinding"},
            "architecture model must separate framework, node, runtime, components, modules, domains and packaging")
    relation_keys = [(row["from"], row["relationship"], row["to"]) for row in model["relations"]]
    require(len(relation_keys) == len(set(relation_keys)), "duplicate architecture relation")
    require(all(source in concepts and target in concepts for source, _, target in relation_keys),
            "architecture relation names unknown concept")
    required_relations = {
        ("Specifications", "standardizes", "ModuleContract"): "one_to_many",
        ("Framework", "implements", "Specifications"): "many_to_one",
        ("NodeInstance", "runs_distribution", "Node"): "many_to_one",
        ("HostBoundary", "hosts", "NodeInstance"): "one_to_many",
        ("NodeInstance", "owns_local_host", "RuntimeInstance"): "one_to_one",
        ("RuntimeInstance", "implements_subsystem", "Runtime"): "many_to_one",
        ("RuntimeInstance", "supervises", "ModuleRoleBinding"): "one_to_many",
        ("DeploymentProfile", "selects", "ModuleRoleBinding"): "one_to_many",
        ("DomainInstance", "binds_roles", "ModuleRoleBinding"): "many_to_many",
        ("SystemComponent", "crosswalks", "ModuleContract"): "many_to_many",
        ("Node", "packages", "Framework"): "profile_defined",
        ("ModuleRoleBinding", "realizes", "ModuleContract"): "many_to_one",
        ("DomainInstance", "governs", "ReplicaGroup"): "profile_defined",
        ("DeploymentProfile", "declares_remote_relationship", "CapabilityBinding"): "one_to_many",
        ("CapabilityBinding", "references_api_of", "ModuleContract"): "many_to_many",
        ("Platform", "uses_protocol_contracts", "Specifications"): "many_to_one",
    }
    relations = {key: row["cardinality"] for key, row in zip(relation_keys, model["relations"])}
    require(relations == required_relations,
            "architecture relations must preserve standards, instances, local runtime and domain composition")
    aliases = indexed(data["module_aliases"], "alias", "module alias")
    require(len({name.casefold() for name in aliases}) == len(aliases), "case-ambiguous module alias")
    expected_aliases = {"Link": "Connection", "ID": "Identity", "Calc": "Compute", "Society": "Social",
                        "Interact": "Interaction", "Arbitrament": "Arbitration"}
    require({name: row["canonical"] for name, row in aliases.items()} == expected_aliases,
            "legacy discussion names must map only to their canonical catalog entries")
    require(all(row["canonical"] in rows for row in aliases.values()), "module alias names unknown canonical module")
    reserved = {name.casefold() for name in rows.keys() | concepts.keys()}
    require(not ({name.casefold() for name in aliases} & reserved), "module alias shadows an architecture entity")
    system_components = indexed(system_plan["components"], "id", "system component")
    crosswalk = indexed(model["system_component_crosswalk"], "id", "system component crosswalk")
    require(set(crosswalk) == set(system_components), "system component crosswalk must cover C01-C16")
    expected_crosswalk = {row["id"]: {module["id"] for module in catalog["components"]
                                      if row["id"] in module["components"]}
                          for row in system_plan["components"]}
    require({name: set(row["modules"]) for name, row in crosswalk.items()} == expected_crosswalk,
            "system component crosswalk must match module-map references")
    require(set(model["independent_dimensions"]) >= {
        "system responsibility identifier (C01-C16)", "module contract and architecture type",
        "implementation crate or library", "process and operating-system trust boundary",
        "domain instance and membership", "node deployment profile",
        "repository and distribution package",
    }, "independent architecture dimensions must remain distinct")
    shared = data["shared_contract"]
    call_contract = load(CALL_CONTRACT) if call_contract is None else call_contract
    require(shared["result_contract"] == call_contract["contract"], "shared result contract must reuse call observation")
    require(shared["result_schema"] == "specs/architecture/call-observation-1.schema.json",
            "shared result schema must reuse call observation")
    require(set(shared["result_states"]) == set(call_contract["statuses"]),
            "shared result states must match call observation")
    require(call_contract["operation_fields"] == ["profile", "domain", "subject", "stream", "key", "body_ref"],
            "review all original operation fields before changing the call contract")
    require("original_operation_ref" in shared["invocation_fields"],
            "shared invocation must retain the complete original operation reference")
    require(set(shared["operation_semantics"]) == set(MODES), "operation modes require common semantics")
    runtime = data["runtime_contract"]
    require(set(indexed(runtime["subsystems"], "id", "runtime subsystem")) ==
            {"assembly", "supervision", "invocation", "recovery", "dispatch", "readiness", "shutdown"},
            "runtime local subsystem coverage")
    require(set(indexed(runtime["interfaces"], "name", "runtime interface")) ==
            {"ModuleDescriptor", "AssemblyPlan", "ModuleLifecycle", "InvocationContext", "ModuleHealth", "RecoveryReport"},
            "runtime interface coverage")
    require(set(runtime["lifecycle_states"]) ==
            {"created", "validating", "recovering", "serving", "draining", "stopped", "quarantined"},
            "runtime lifecycle coverage")
    expanded = validate_profiles(data["deployment_profiles"], rows)
    check_provider_coverage(expanded, rows)
    workflows = indexed(data["workflows"], "id", "workflow")
    for name, workflow in workflows.items():
        require(len(workflow["modules"]) >= 2 and set(workflow["modules"]) <= rows.keys(),
                f"{name} workflow module references")
        participants = {}
        used = set()
        slots = {}
        for slot in workflow["domain_slots"]:
            key = (slot["participant"], slot["domain"])
            require(key not in slots, f"{name} duplicate domain slot")
            slots[key] = slot["authority"]
        referenced = set()
        for step in workflow["steps"]:
            for call in step["examples"]:
                participant, profile = call["participant"], call["profile"]
                require(participants.setdefault(participant, profile) == profile,
                        f"{name} participant changes profile")
                module, role, domain = call["module"], call["role"], call["domain"]
                require(module in rows, f"{name} unknown operation module")
                operation = next((op for op in rows[module]["operations"] if op["name"] == call["operation"]), None)
                require(operation is not None and role in operation["handler_roles"],
                        f"{name} operation is not provided by this role")
                if profile is None:
                    require(module == "Examples" and domain is None, f"{name} offline reference required")
                else:
                    require(profile in expanded and (module, role, domain) in expanded[profile]["instances"],
                            f"{name} missing operation role in template and domain")
                    if domain is not None and expanded[profile]["local_domains"][domain]["role"] == "learner":
                        require((operation["mode"], operation["boundary"]) != ("command", "domain"),
                                f"{name} learner cannot decide a command")
                if domain is not None:
                    referenced.add((participant, domain))
                used.add(module)
        require(referenced == set(slots), f"{name} mismatched workflow domains")
        require(len({(p, a) for (p, _), a in slots.items()}) == len(slots),
                f"{name} same participant aliases one domain twice")
        require(used == set(workflow["modules"]), f"{name} workflow must exercise its listed modules")
    stages = indexed(data["delivery_stages"], "id", "delivery stage")
    for name, stage in stages.items():
        require(stage["modules"] and set(stage["modules"]) <= rows.keys(), f"{name} delivery module references")
    topological({name: stage["depends_on"] for name, stage in stages.items()}, "delivery")
    require({module for stage in stages.values() for module in stage["modules"]} == rows.keys(),
            "delivery stages must cover every catalog entry")
    return expanded


def inline(values):
    return "、".join(values) or "无"


def table_text(value):
    return value.replace("|", "\\|").replace("\n", " ")


DIMENSIONS = {
    "system responsibility identifier (C01-C16)": "系统责任编号（C01–C16）",
    "module contract and architecture type": "模块契约及架构类型",
    "functional group": "功能组",
    "implementation crate or library": "实现所用的 crate 或库",
    "process and operating-system trust boundary": "进程和操作系统信任边界",
    "domain instance and membership": "域实例及成员配置",
    "node deployment profile": "节点部署剖面",
    "repository and distribution package": "仓库及分发工件",
    "running node instance and host failure domain": "运行中的节点实例及宿主的物理故障域",
    "runtime subsystem definition and per-node runtime instance": "Runtime 子系统与各节点的 Runtime 实例",
    "module role selection and domain-instance binding": "被选中的模块角色与域实例绑定",
    "named remote capability binding and per-request selected target": "具名远端能力绑定与逐次调用选择的目标"
}
WORKFLOW_NAMES = {
    "account-across-worlds": "同一账户进入不同世界",
    "same-domain-scarce-interaction": "同域争用稀缺物品",
    "cross-domain-asset-use": "跨域使用资产",
    "ai-create-and-publish": "AI 协作创作与发布",
    "private-community-messaging": "私密社区与消息",
    "region-handoff": "区域交接",
    "device-twin-effect": "数字孪生与设备履约",
    "upgrade-and-recover": "升级与恢复",
    "global-connectivity-and-feedback": "全球连接与自愿反馈"
}


def module_links(names):
    return inline([f"[WRP-{name}](#wrp-{name.lower()})" for name in names])


def render(data, catalog, profiles):
    rows = {row["id"]: row for row in data["modules"]}
    placement_names = {
        "local": "节点本地能力",
        "same_domain": "同一域实例的决定边界",
        "remote_domain": "具名远端服务绑定",
        "selected_domain": "按操作选择的服务契约",
        "reference": "参考或测试依赖",
    }
    requirement_names = {"required": "必需", "optional": "可选"}
    lines = [
        "# WRP 模块功能与组合契约", "",
        "此页由 `python tools/verify_module_contracts.py --write` 根据[候选功能契约](../../../" + CONTRACTS + ")生成。",
        "本文是架构目标与候选接口定义。表中操作名称不代表已经发布的线上端点。设计结构、源码实现、验证证据和发布验收分别记录。", "",
        "[架构与层次](#架构实体与层次) · [责任交叉表](#c01c16-系统责任与模块交叉表) · [模块目录](#目录分类) · "
        "[调用结果](#通用调用与状态结果) · [依赖](#模块依赖与角色绑定) · [宿主](#runtime-本地子系统) · "
        "[部署模板](#候选部署剖面) · [组合流程](#端到端组合流程) · [交付条件](#候选交付阶段)", "",
        "要查看当前可运行范围，请先读[实现组合与源码命令](implementation-composition.md)和[实现证据](module-index.md)。", "",
        "## 架构实体与层次", "",
        data["architecture_model"]["purpose"], "",
        "以下概念处于不同架构位置，不能当作平级模块或可部署服务。", "",
        "| 概念 | 架构类别 | 责任范围 |", "| --- | --- | --- |",
    ]
    for concept in data["architecture_model"]["concepts"]:
        lines.append(f"| {tick(concept['id'])} | {tick(concept['category'])} | {table_text(concept['scope'])} |")
    lines += ["", "WRP 标准体系规定互通语义。WRP-Framework 提供开发与组合支持，独立实现可直接遵守规约。WRP-Node 是可安装的参考程序，运行后形成各自的节点实例和本地 Runtime 实例。域通过绑定角色与成员规则跨节点运行。WRP-Platform 是可替换应用。关闭门户不得改变账户、资产、域权威或恢复能力。", "",
              "工程包装的选择属于另一组维度。一个 crate 可以承载多个契约实现，一个契约可以跨 crate 或进程。进程隔离按信任与故障边界决定。同机部署不自动产生域内事务，跨进程也不会自动形成新的协议域。", "",
              "### 独立建模维度", ""]
    lines += ["- " + DIMENSIONS.get(item, item) for item in data["architecture_model"]["independent_dimensions"]]
    lines += ["", "### 组合不变量", ""]
    lines += ["- " + item for item in data["architecture_model"]["rules"]]
    cardinalities = {"one_to_one": "一对一", "one_to_many": "一对多", "many_to_one": "多对一",
                     "many_to_many": "多对多", "profile_defined": "由剖面定义"}
    lines += ["", "### 组合关系", "", "| 起点 | 关系 | 终点 | 数量关系 | 边界 |", "| --- | --- | --- | --- | --- |"]
    for relation in data["architecture_model"]["relations"]:
        lines.append(f"| {tick(relation['from'])} | {tick(relation['relationship'])} | {tick(relation['to'])} | "
                     f"{cardinalities[relation['cardinality']]} | {table_text(relation['constraint'])} |")
    lines += ["", "### 目录命名", "", "早期讨论中的名称映射如下。别名只用于导航，不会自动改名线上剖面、crate、目录或签名字节。", "",
              "| 讨论名称 | 当前目录项 | 说明 |", "| --- | --- | --- |"]
    for alias in data["module_aliases"]:
        lines.append(f"| WRP-{alias['alias']} | WRP-{alias['canonical']} | {table_text(alias['scope'])} |")
    lines += ["", "## C01–C16 系统责任与模块交叉表", "",
              "C01–C16 描述端到端责任。一个责任可以由多个模块共同实现，一个模块也可以支持多个责任。机器交叉表必须与模块映射中各项组件引用一致。", "",
              "| 系统责任 | 关联目录契约 |", "| --- | --- |"]
    component_titles = {c["id"]: c["title"] for c in load(SYSTEM_PLAN)["components"]}
    for component in data["architecture_model"]["system_component_crosswalk"]:
        title = table_text(component_titles[component["id"]])
        lines.append(f"| {tick(component['id'])} {title} | {module_links(component['modules'])} |")
    lines += ["", "## 目录分类", "",
              "架构类型回答目录项承担什么契约责任。功能组回答它主要服务于哪类能力。两者都是独立分类轴。", "",
              "| 目录项 | 架构类型 | 功能组 | 状态所有权 | 目标职责 |", "| --- | --- | --- | --- | --- |"]
    for catalog_row in catalog["components"]:
        row = rows[catalog_row["id"]]
        lines.append(f"| [WRP-{row['id']}](#wrp-{row['id'].lower()}) | {data['kinds'][row['kind']]} | "
                     f"{catalog_row['layer']} | {AUTHORITIES[row['state']['authority']]} | {table_text(row['purpose'])} |")

    lines += ["", "## 通用调用与状态结果", "",
              "操作表列出角色提供的逻辑接口。输入列补充业务参数，具体线协议另行约定必填字段、格式和上限。SDK 的 submit 负责向所选域提交请求，决定权始终属于目标域。", "",
              "领域命令在适用时携带目标域和配置代次、认证主体与设备、完整原操作引用、契约与规则版本、授权引用、预期状态版本、时限与资源预算，以及因果引用。原操作引用保留 profile、domain、subject、stream、key 和 body_ref。纯函数、传输初始化和本地管理只携带相关字段。", "",
              "领域命令复用[调用观察契约](../../../specs/architecture/call-observation-1.schema.json)及[结果语义](protocol.md#结果结构与八种状态)。其观察状态为 " + inline([tick(state) for state in data["shared_contract"]["result_states"]]) + "。", "",
              "传输确认、持久受理、域内决定、指定节点安装和外部履约各自携带对应证据。历史缺口或证明不可用按现有错误及重试语义报告。后续未知观察不撤销已核验终局。", "",
              "同一决定域内，业务状态、操作去重记录和待发事件按该域承诺原子安装。跨域调用使用显式协议和恢复状态。它们不共享隐式事务。历史重放不再次调用模型、设备或其他外部执行方。", "",
              "## 模块依赖与角色绑定", "",
              "依赖记录描述逻辑能力，并分别列出调用方角色、提供方角色、绑定位置和必需程度。部署剖面必须将必需能力绑定到相应的本地角色、同域实例或远端域服务。可选能力缺失时按模块契约降级。", "",
              "装配要求与调用条件分开。操作表中的必查依赖在相应操作中一律检查。条件依赖由受信任的处理器按数据分类、用途和用户策略启用。缺少获准目标时关闭该操作，禁止通过请求字段跳过检查或把私人访问改为公开读取。纯函数只处理已取得的输入。", "",
              "| 绑定位置 | 装配语义 |", "| --- | --- |",
              "| 节点本地能力 | 同一节点 Runtime 可访问的能力。它形成节点内装配要求，仍不代表共同事务。 |",
              "| 同一域实例的决定边界 | 调用方和提供方角色必须同时绑定到同一个域实例。仅仅同机运行不满足此要求。 |",
              "| 具名远端服务绑定 | 调用方通过所声明用途与作用域的绑定访问独立服务。远端服务不进入本节点启动依赖图。 |",
              "| 按操作选择的服务契约 | 适用操作在调用时指定目标域和证明，信任由用户批准的配置提供。缺少可验证目标时拒绝该操作。 |",
              "| 参考或测试依赖 | 仅用于示例、测试或验证材料，不装载为在线业务服务。 |", "",
              "<details><summary>展开全部依赖与提供角色</summary>", "",
              "| 调用方模块与依赖 | 调用方角色 | 提供方契约 | 提供方角色 | 绑定位置 | 要求 |", "| --- | --- | --- | --- | --- | --- |"]
    for row in data["modules"]:
        for dependency in row["dependencies"]:
            lines.append(f"| WRP-{row['id']}/{tick(dependency['id'])} | {inline(dependency['consumer_roles'])} | "
                         f"WRP-{dependency['module']} | {inline(dependency['provider_roles'])} | "
                         f"{placement_names[dependency['placement']]} | {requirement_names[dependency['requirement']]} |")
    lines += ["", "</details>", "", "## Runtime 本地子系统", "",
              "Runtime 负责单节点装配、运行和恢复。它不持有领域决定权，也不管理其他运营者的节点。", "",
              "| 子系统 | 责任 |", "| --- | --- |"]
    for subsystem in data["runtime_contract"]["subsystems"]:
        lines.append(f"| {tick(subsystem['id'])} | {table_text(subsystem['responsibility'])} |")
    lines += ["", "| 候选接口 | 责任 |", "| --- | --- |"]
    for interface in data["runtime_contract"]["interfaces"]:
        lines.append(f"| {tick(interface['name'])} | {table_text(interface['purpose'])} |")
    lines += ["", "就绪状态分别表示进程存活、历史可读位置、过期读取能力、写意图受理和严格决定能力。监听端口绑定、请求排队或成功转发均不表示业务决定已确认。", "",
              "## 候选部署剖面", "",
              "剖面描述一个节点的本地装配。域绑定说明哪些本地角色共同处于某个域实例，远端绑定只描述调用方所需的协议表面。模板中的别名尚未绑定真实地址、域身份、凭据或工件，不能直接当成生产配置。", "",
              "提供方模板只说明一个节点服务或单个域实例能否同时提供要求的接口。实际选择还需验证身份、配置、成员和在线能力。模板匹配不会建立信任或自动路由。", "",
              "| 模板 | 用途 | 域实例数 | 本地角色实例数 | 启动阶段数 |", "| --- | --- | --- | --- | --- |"]
    for profile in data["deployment_profiles"]:
        key = profile["id"]
        expanded = profiles[key]
        lines.append(f"| [{key}](#{key}) | {table_text(profile['purpose'])} | {len(expanded['local_domains'])} | "
                     f"{len(expanded['instances'])} | {len(expanded['assembly']['stages'])} |")
    lines += ["", "角色数包括运行宿主。域角色按域分别计数。阶段只反映必需本地依赖，不能据此推断投票权、写就绪或并发容量。", "",
              "### 装配规则", ""]
    lines += ["- " + rule for rule in data["runtime_contract"]["assembly_rules"]]
    lines += [""]
    for profile in data["deployment_profiles"]:
        expanded = profiles[profile["id"]]
        lines += ["### " + profile["id"], "", profile["purpose"], "",
                  "<details><summary>查看角色、域绑定、启动顺序和验收条件</summary>", "",
                  f"- 继承 [{profile['extends']}](#{profile['extends']})。" if profile["extends"] else "- 独立模板。",
                  "- 必需本地目录项为 " + inline(sorted(expanded["local"])) + "。",
                  "- 可选本地目录项为 " + inline(sorted(expanded["optional"])) + "。",
                  "- 本节点已选择的模块角色如下。"]
        for module in sorted(expanded["module_roles"]):
            lines.append(f"  - WRP-{module} 承担 {inline(sorted(expanded['module_roles'][module]))}。")
        lines += ["- 本地域实例绑定如下。"]
        if not expanded["local_domains"]:
            lines.append("  - 无。")
        for domain_id, domain in sorted(expanded["local_domains"].items()):
            bindings = [f"WRP-{module}/{role}" for module, role in sorted(role_pairs(domain))]
            lines.append(f"  - {tick(domain_id)}（{domain['role']}）绑定 {inline(bindings)}。")
        lines.append("- 远端域服务绑定如下。")
        if not expanded["remote_domains"]:
            lines.append("  - 无。")
        for domain_id, domain in sorted(expanded["remote_domains"].items()):
            bindings = [f"WRP-{module}/{role}" for module, role in sorted(role_pairs(domain))]
            scope = f"消费域 {tick(domain['for_domain'])}" if domain["for_domain"] else "节点默认"
            lines.append(f"  - {tick(domain_id)} 为 {tick(domain['binding_role'])} 的{scope}绑定，提供 {inline(bindings)}。")
            possible = expanded["provider_examples"][domain_id]
            lines.append(f"    - 能提供整组接口的模板为 {inline([tick(item) for item in possible])}。")
        lines += ["- 候选本地启动阶段如下。"]
        for index, stage in enumerate(expanded["assembly"]["stages"]):
            lines.append(f"  - 阶段 {index} 启用 " + inline([tick(instance_label(item)) for item in stage]) + "。")
        lines += ["  - 排空和资源释放按上述阶段逆序进行。同域恢复和调用就绪另行校验。"]
        if expanded["remote_resolutions"]:
            lines += ["- 必需或已配置的远端依赖解析如下。"]
            for (instance, dependency), target in sorted(expanded["remote_resolutions"].items(), key=lambda item: (instance_label(item[0][0]), item[0][1])):
                lines.append(f"  - {tick(instance_label(instance) + '/' + dependency)} 使用 {tick(target)}。")
        lines += ["- 角色约束如下。"]
        lines += ["  - " + rule for rule in expanded["role_constraints"]]
        lines += ["- 验收条件如下。"]
        lines += ["  - " + rule for rule in expanded["acceptance"]]
        lines += ["", "</details>", ""]

    lines += ["## 端到端组合流程", "",
              "每步列出候选调用示例，用于核对参与者、模板、域实例与操作角色。表中顺序用于说明业务过程，实际消息依具体协议执行。source 和 destination 代表两个独立实例，reference 只运行验证材料。", "",
              "在同一流程内，以参与者和本地域别名定位角色。相同的决定域名称要求实际域标识、配置代次、规则版本和存储版本一致。不同名称必须使用不同域标识。名称只在当前流程内有效。对照这些字段不能证明身份、授权、日志终局或独立运营。", ""]
    lines += [inline([f"[{WORKFLOW_NAMES.get(w['id'], w['id'])}](#{w['id']})" for w in data["workflows"]]), ""]
    for workflow in data["workflows"]:
        label = WORKFLOW_NAMES.get(workflow["id"], workflow["id"])
        lines += ["### " + workflow["id"], "", "**" + label + "**", "", module_links(workflow["modules"]), ""]
        slots = workflow["domain_slots"]
        if slots:
            labels = [tick(slot["participant"] + "/" + slot["domain"]) + " → " + tick(slot["authority"])
                      for slot in slots]
            lines += ["**决定域绑定**　" + inline(labels) + "。", ""]
        for i, step in enumerate(workflow["steps"], 1):
            lines.append(f"{i}. {step['description']}")
            for call in step["examples"]:
                profile = call["profile"]
                label = call["participant"]
                if profile and profile != label:
                    label += "@" + profile
                if call["domain"]:
                    label += "/" + call["domain"]
                operation = f"{call['module']}.{call['operation']}"
                lines.append(f"   - {tick(label)} 由 {tick(call['role'])} 提供 {tick(operation)}。")
        lines += ["", "**安全边界**　" + workflow["safety"], "", "**故障注入**　" + workflow["failure_probe"], ""]
    lines += ["## 候选交付阶段", "", "这些阶段组织实现工作，不能替代发布需求的运行证据和验收。", "",
              "| 阶段 | 目标 | 前置阶段 | 退出条件 |", "| --- | --- | --- | --- |"]
    for stage in data["delivery_stages"]:
        lines.append(f"| {stage['id']} | {stage['goal']} | {inline(stage['depends_on'])} | {table_text(stage['exit'])} |")

    lines += ["", "## 逐项模块功能契约", "",
              "状态与权威部分描述模块承担的整体责任。具体角色的作用域及域绑定决定权威状态所在位置。客户端视图、纯函数引擎和节点执行器均不继承领域服务角色的决定权。", ""]
    scopes = {"node": "节点本地", "domain": "具体域实例", "client": "客户端本地", "reference": "参考验证"}
    exposures = {"local": "本地接口", "domain_api": "受限域或服务 API", "peer_protocol": "成员或对端协议", "none": "无在线接口"}
    for catalog_row in catalog["components"]:
        row = rows[catalog_row["id"]]
        state = row["state"]
        lines += ["### WRP-" + row["id"], "",
                  data["kinds"][row["kind"]] + "，属于“" + catalog_row["layer"] + "”功能组。", "", row["purpose"], "",
                  "<details><summary>展开完整角色、状态、操作和验收契约</summary>", "",
                  "#### 实现角色", "", "| 角色 | 作用域 | 暴露表面 | 责任 |", "| --- | --- | --- | --- |"]
        for role in row["role_contracts"]:
            lines.append(f"| {tick(role['id'])} | {scopes[role['scope']]} | {exposures[role['exposure']]} | {table_text(role['responsibility'])} |")
        lines += ["", "#### 功能范围", ""]
        lines += ["- " + item for item in row["functions"]]
        lines += ["", "#### 状态与权威", "",
                  "- 状态归属为" + AUTHORITIES[state["authority"]] + "。",
                  "- 自有责任包括" + inline(state["owns"]) + "。",
                  "- 派生或缓存内容包括" + inline(state["derived"]) + "。",
                  "- 权限边界排除" + inline(state["excludes"]) + "。", "",
                  "#### 候选操作", "", "| 操作 | 实现角色 | 逻辑输入 | 类型 | 决定或执行边界 | 结果语义 |", "| --- | --- | --- | --- | --- | --- |"]
        for operation in row["operations"]:
            lines.append(f"| {tick(operation['name'])} | {inline(operation['handler_roles'])} | "
                         f"{inline(operation['inputs'])} | {MODES[operation['mode']]} | {BOUNDARIES[operation['boundary']]} | "
                         f"{table_text(operation['result'])} |")
        gates = [dep for dep in row["dependencies"] if "calls" in dep]
        if gates:
            lines += ["", "#### 逐次调用的服务条件", "",
                      "| 依赖 | 每次必查的操作 | 按功能或策略检查的操作 |", "| --- | --- | --- |"]
            for gate in gates:
                usage = gate["calls"]
                lines.append(f"| {tick(gate['id'])} | {inline(usage['required'])} | {inline(usage['conditional'])} |")
            lines += [""]
            for gate in gates:
                if gate["calls"]["conditional"]:
                    lines.append(f"- {tick(gate['id'])} · {gate['calls']['activation']}")
        for title, field in [("失败规则", "failure_rules"), ("首版目标范围", "v1_scope"),
                             ("暂缓范围", "deferred"), ("验收条件", "acceptance")]:
            lines += ["", "#### " + title, ""]
            lines += ["- " + item for item in row[field]]
        dependencies = row["dependencies"]
        lines += ["", "#### 逻辑依赖", ""]
        if dependencies:
            for dependency in dependencies:
                lines.append("- " + tick(dependency["id"]) + " 使用 " + dependency["module"] + " 的 " +
                             inline(dependency["provider_roles"]) + "，由" +
                             placement_names[dependency["placement"]] + "提供，属于" +
                             requirement_names[dependency["requirement"]] + "能力。" +
                             ("绑定用途为 " + tick(dependency["binding_role"]) + "。" if "binding_role" in dependency else "") +
                             dependency["reason"])
        else:
            lines.append("- 无模块运行依赖。")
        lines += ["", "#### 当前证据与下一项验收", "",
                  catalog_row["current"], "", "**下一项验收**　" + catalog_row["gate"], "",
                  f"[WRP-{row['id']} 源码与证据](module-index.md#wrp-{row['id'].lower()}) · [返回目录](#目录分类)",
                  "", "</details>", ""]
    return "\n".join(lines).rstrip() + "\n"


def tick(value):
    return f"`{value}`"


def plan_projection(data, profiles):
    """Independent, complete comparison with the Rust planner's public output."""
    rows = {row["id"]: row for row in data["modules"]}

    def instance_record(instance):
        module, role, domain = instance
        return dict(module=module, role=role, domain=domain)

    plans = []
    for name, profile in sorted(profiles.items()):
        order = profile["assembly"]
        stages = [[instance_record(i) for i in stage] for stage in order["stages"]]
        bindings = []
        for instance in sorted(profile["instances"], key=lambda x: (x[0], x[1], x[2] or "")):
            module, role, domain = instance
            for dep in sorted(rows[module]["dependencies"], key=lambda row: row["id"]):
                if role not in dep["consumer_roles"]:
                    continue
                placement = dep["placement"]
                providers = sorted(dep["provider_roles"])
                target = dict(kind="unavailable")
                if placement == "local":
                    if dep["requirement"] == "required":
                        choices = [order["providers"][instance][dep["id"]]]
                    else:
                        choices = local_candidates(dep, profile["instances"])
                    if choices:
                        target = dict(kind=placement, provider=instance_record(choices[0]))
                elif placement == "same_domain":
                    choices = [(dep["module"], p, domain) for p in providers
                               if (dep["module"], p, domain) in profile["instances"]]
                    if choices:
                        target = dict(kind=placement, provider=instance_record(choices[0]))
                elif placement == "remote_domain":
                    alias = profile["remote_resolutions"].get((instance, dep["id"]))
                    if alias:
                        offered = role_pairs(profile["remote_domains"][alias])
                        provider = next(p for p in providers if (dep["module"], p) in offered)
                        target = dict(kind=placement, alias=alias, provider=dict(module=dep["module"], role=provider))
                elif placement == "selected_domain":
                    target = dict(kind=placement)
                bindings.append(dict(consumer=instance_record(instance), dependency=dep["id"],
                                     placement=placement, requirement=dep["requirement"],
                                     provider_module=dep["module"], provider_roles=providers,
                                     purpose=dep.get("binding_role"), target=target))
                if "calls" in dep:
                    handlers = {op["name"] for op in rows[module]["operations"] if role in op["handler_roles"]}
                    usage = {key: sorted(handlers.intersection(dep["calls"][key]))
                             for key in ("required", "conditional")}
                    if usage["conditional"]:
                        usage["activation"] = dep["calls"]["activation"]
                    bindings[-1]["calls"] = usage
        plans.append(dict(profile=name, stages=stages, bindings=bindings,
                          optional_modules=sorted(profile["optional"]),
                          domains={d: row["role"] for d, row in profile["local_domains"].items()}))
    return dict(schema="wrp-composition-report/2-candidate", scope="static_plan_only",
                services_started=False, plans=plans)


def compare_plan(data, profiles, report):
    expected = plan_projection(data, profiles)
    require(isinstance(report, dict) and report.get("services_started") is False,
            "expected a static report with no services started")
    require(set(report) == set(expected) and report["scope"] == expected["scope"]
            and report["schema"] == expected["schema"], "unknown composition report format")
    require(isinstance(report["plans"], list) and len(report["plans"]) == len(expected["plans"]),
            "planner report must contain every template")
    for actual, plan in zip(report["plans"], expected["plans"]):
        require(actual == plan, f"Rust planner disagrees with the reference for {plan['profile']}")
    return sum(len(p["bindings"]) for p in expected["plans"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate the functional index")
    parser.add_argument("--compare-plan", metavar="REPORT", help="compare a wrp-trial plan --all JSON file, or - for stdin")
    args = parser.parse_args()
    try:
        data, catalog = load(CONTRACTS), load(CATALOG)
        profiles = validate(data, catalog)
        if args.compare_plan:
            if args.compare_plan == "-":
                raw = sys.stdin.buffer.read(4_194_305)
            else:
                with Path(args.compare_plan).open("rb") as stream:
                    raw = stream.read(4_194_305)
            require(len(raw) <= 4_194_304, "planner report outside size limit")
            report = json.loads(raw, object_pairs_hook=unique_object)
            compared = compare_plan(data, profiles, report)
            print(f"PASS Rust/reference agreement for {len(profiles)} plans and {compared} dependency bindings")
        output = render(data, catalog, profiles)
        if args.write:
            (ROOT / INDEX).write_text(output, encoding="utf8", newline="\n")
        require((ROOT / INDEX).read_text(encoding="utf8") == output, "stale functional index, rerun with --write")
    except (KeyError, OSError, TypeError, ValueError) as error:
        print(f"FAIL module contracts: {error}")
        return 1
    counts = Counter(row["kind"] for row in data["modules"])
    operations = sum(len(row["operations"]) for row in data["modules"])
    roles = sum(len(row["role_contracts"]) for row in data["modules"])
    dependencies = sum(len(row["dependencies"]) for row in data["modules"])
    call_gates = sum("calls" in dependency for row in data["modules"] for dependency in row["dependencies"])
    print(f"PASS structural contracts only: {len(data['modules'])} catalog entries and {len(counts)} architecture kinds; "
          f"{roles} roles, {operations} candidate operations, {dependencies} dependencies and {call_gates} call gates; "
          f"{len(profiles)} deployment templates, {len(data['workflows'])} workflows and "
          f"{len(data['delivery_stages'])} delivery stages; no implementation or release status promoted")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

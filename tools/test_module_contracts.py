"""Regression checks for the WRP architecture and role-aware composition model."""
from copy import deepcopy
from unittest import TestCase, main

import verify_module_contracts as contracts


class ModuleContracts(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = contracts.load(contracts.CONTRACTS)
        cls.catalog = contracts.load(contracts.CATALOG)
        cls.schema = contracts.load(contracts.SCHEMA)
        cls.system_plan = contracts.load(contracts.SYSTEM_PLAN)

    def setUp(self):
        self.data = deepcopy(self.original)

    def module(self, name):
        return next(row for row in self.data["modules"] if row["id"] == name)

    def profile(self, name):
        return next(row for row in self.data["deployment_profiles"] if row["id"] == name)

    def validate(self):
        return contracts.validate(self.data, self.catalog, self.schema, self.system_plan)

    def materialize(self, name):
        profile = self.profile(name)
        expanded = contracts.expand_profiles(self.data["deployment_profiles"])[name]
        profile.update(
            extends=None,
            local_modules=sorted(expanded["local"]),
            optional_modules=sorted(expanded["optional"]),
            module_roles=[{"module": module, "role": role}
                          for module, roles in sorted(expanded["module_roles"].items()) for role in sorted(roles)],
            local_domains=deepcopy(list(expanded["local_domains"].values())),
            remote_domains=deepcopy(list(expanded["remote_domains"].values())),
        )
        return profile

    def dependency(self, module, name):
        return next(row for row in self.module(module)["dependencies"] if row["id"] == name)

    def test_design_and_generated_index_are_reproducible_and_read_only(self):
        original = deepcopy(self.data)
        profiles = self.validate()
        self.assertEqual(self.data, original)
        self.assertEqual(contracts.render(self.data, self.catalog, profiles),
                         (contracts.ROOT / contracts.INDEX).read_text(encoding="utf8"))

    def test_module_contract_coverage_is_exact(self):
        for mutation in ("missing", "duplicate", "unknown"):
            with self.subTest(mutation=mutation):
                self.data = deepcopy(self.original)
                if mutation == "missing":
                    self.data["modules"].pop()
                elif mutation == "duplicate":
                    self.data["modules"].append(deepcopy(self.data["modules"][0]))
                else:
                    self.data["modules"][0]["id"] = "Unplanned"
                with self.assertRaises(ValueError):
                    self.validate()

    def test_architecture_type_and_function_group_are_independent(self):
        self.assertEqual(len({row["layer"] for row in self.catalog["components"]}), 7)
        self.assertEqual(len({row["kind"] for row in self.data["modules"]}), 9)
        for name in ("Protocol", "Security", "Runtime", "SDK", "Ops", "Evolution", "Examples"):
            with self.subTest(module=name):
                self.data = deepcopy(self.original)
                self.module(name)["kind"] = "domain_service"
                with self.assertRaisesRegex(ValueError, "architecture kind"):
                    self.validate()

    def test_system_components_are_crosswalked_separately_from_modules(self):
        self.assertEqual({row["id"] for row in self.data["architecture_model"]["system_component_crosswalk"]},
                         {row["id"] for row in self.system_plan["components"]})
        self.data["architecture_model"]["system_component_crosswalk"].pop()
        with self.assertRaisesRegex(ValueError, "cover C01-C16"):
            self.validate()
        self.data = deepcopy(self.original)
        self.data["architecture_model"]["system_component_crosswalk"][0]["modules"].append("Runtime")
        with self.assertRaisesRegex(ValueError, "must match module-map"):
            self.validate()

    def test_framework_node_runtime_and_platform_are_distinct_entities(self):
        for entity in ("Framework", "Node", "Runtime", "Platform"):
            with self.subTest(entity=entity):
                self.data = deepcopy(self.original)
                next(row for row in self.data["entities"] if row["id"] == entity)["catalog_module"] = "Domain"
                with self.assertRaisesRegex(ValueError, "not new peer modules"):
                    self.validate()
        self.data = deepcopy(self.original)
        runtime = next(row for row in self.data["entities"] if row["id"] == "Runtime")
        runtime["catalog_module"] = None
        with self.assertRaisesRegex(ValueError, "one subsystem"):
            self.validate()
        self.data = deepcopy(self.original)
        self.data["entities"].append(deepcopy(self.data["entities"][2]))
        with self.assertRaisesRegex(ValueError, "duplicate architecture entity"):
            self.validate()

    def test_contracts_do_not_promote_evidence_or_add_undeclared_fields(self):
        for field, value in (("status", "physical"), ("verified", True), ("release_acceptance", True)):
            with self.subTest(field=field):
                self.data = deepcopy(self.original)
                self.data["modules"][0][field] = value
                with self.assertRaisesRegex(ValueError, "schema"):
                    self.validate()

    def test_every_module_declares_scope_failure_state_and_acceptance(self):
        for field in ("purpose", "functions", "state", "operations", "failure_rules", "v1_scope", "deferred", "acceptance"):
            with self.subTest(missing=field):
                self.data = deepcopy(self.original)
                del self.data["modules"][0][field]
                with self.assertRaisesRegex(ValueError, "schema"):
                    self.validate()
        self.data = deepcopy(self.original)
        self.data["modules"][0]["failure_rules"] = []
        with self.assertRaisesRegex(ValueError, "schema"):
            self.validate()

    def test_dependency_roles_and_binding_locations_are_checked(self):
        for mutation in ("consumer", "provider", "placement"):
            with self.subTest(mutation=mutation):
                self.data = deepcopy(self.original)
                dep = self.module("Asset")["dependencies"][0]
                if mutation == "consumer":
                    dep["consumer_roles"] = ["not_a_role"]
                elif mutation == "provider":
                    dep["provider_roles"] = ["not_a_role"]
                else:
                    dep["placement"] = "same_process"
                with self.assertRaises(ValueError):
                    self.validate()

    def test_duplicate_operations_and_unknown_modes_fail(self):
        operation = self.module("Asset")["operations"][0]
        self.module("Asset")["operations"].append(deepcopy(operation))
        with self.assertRaisesRegex(ValueError, "duplicate Asset operation"):
            self.validate()
        self.data = deepcopy(self.original)
        self.module("Asset")["operations"][0]["mode"] = "global_commit"
        with self.assertRaisesRegex(ValueError, "schema"):
            self.validate()

    def test_runtime_lifecycle_and_shared_results_preserve_unknown_states(self):
        self.data["runtime_contract"]["lifecycle_states"].remove("quarantined")
        with self.assertRaisesRegex(ValueError, "runtime lifecycle"):
            self.validate()
        self.data = deepcopy(self.original)
        self.data["shared_contract"]["result_states"].remove("unknown")
        with self.assertRaisesRegex(ValueError, "result states"):
            self.validate()

    def test_profile_roles_and_domain_instance_bindings_are_separate(self):
        profiles = self.validate()
        world = profiles["world-region"]
        self.assertIn("Runtime", world["local"])
        self.assertIn("World", world["local"])
        self.assertIn("identity", world["remote_domains"])
        self.assertNotIn("Identity", world["local"])
        self.assertIn(("World", "region_service"), contracts.role_pairs(world["local_domains"]["primary"]))
        self.assertIn(("State", "domain_instance"), contracts.role_pairs(world["local_domains"]["primary"]))
        self.assertNotIn("Replication", profiles["directory-relay"]["local"])

    def test_two_modules_on_one_node_do_not_satisfy_same_domain_requirement(self):
        self.data = deepcopy(self.original)
        world = self.materialize("world-region")
        world["local_domains"][0]["module_roles"] = [
            pair for pair in world["local_domains"][0]["module_roles"] if pair["module"] != "State"
        ]
        world["local_domains"].append({
            "id": "detached-state", "role": "replica",
            "module_roles": [{"module": "Domain", "role": "replica"}, {"module": "State", "role": "domain_instance"},
                             {"module": "Store", "role": "domain_instance"}]
        })
        with self.assertRaisesRegex(ValueError, "lacks domain state"):
            self.validate()

    def test_remote_dependency_needs_explicit_remote_role_binding(self):
        self.data = deepcopy(self.original)
        participant = self.profile("participant")
        domain = next(row for row in participant["remote_domains"] if row["id"] == "identity")
        domain["module_roles"] = [{"module": "Event", "role": "domain_instance"}]
        with self.assertRaisesRegex(ValueError, "remote_domain Identity"):
            self.validate()

    def test_remote_domains_never_bind_runtime_or_sdk_as_services(self):
        self.profile("participant")["remote_domains"][0]["module_roles"].append(
            {"module": "Runtime", "role": "node_host"})
        with self.assertRaisesRegex(ValueError, "not a domain API"):
            self.validate()

    def test_profile_inheritance_adds_domain_role_bindings_by_domain_id(self):
        profiles = self.validate()
        world = profiles["world-region"]
        self.assertIn(("World", "region_service"), contracts.role_pairs(world["local_domains"]["primary"]))
        self.assertNotIn(("World", "region_service"), contracts.role_pairs(
            profiles["domain-replica"]["local_domains"]["primary"]))
        self.assertIn("identity", world["remote_domains"])
        self.assertIn("content", world["remote_domains"])

    def test_profiles_reject_cycles_unknown_parents_and_duplicate_profiles(self):
        for mutation in ("cycle", "unknown", "duplicate"):
            with self.subTest(mutation=mutation):
                self.data = deepcopy(self.original)
                if mutation == "cycle":
                    self.data["deployment_profiles"][0]["extends"] = self.data["deployment_profiles"][0]["id"]
                elif mutation == "unknown":
                    self.data["deployment_profiles"][0]["extends"] = "unavailable"
                else:
                    self.data["deployment_profiles"].append(deepcopy(self.data["deployment_profiles"][0]))
                with self.assertRaises(ValueError):
                    self.validate()

    def test_profiles_cannot_start_examples_or_omit_runtime(self):
        self.data = deepcopy(self.original)
        self.profile("participant")["local_modules"].append("Examples")
        self.profile("participant")["module_roles"].append({"module": "Examples", "role": "test_suite"})
        with self.assertRaises(ValueError):
            self.validate()
        self.data = deepcopy(self.original)
        participant = self.profile("participant")
        participant["local_modules"].remove("Runtime")
        participant["module_roles"] = [entry for entry in participant["module_roles"] if entry["module"] != "Runtime"]
        with self.assertRaisesRegex(ValueError, "local runtime"):
            self.validate()

    def test_profiles_reject_duplicate_role_assignments_and_missing_roles(self):
        self.profile("participant")["module_roles"].append({"module": "IM", "role": "client_session"})
        with self.assertRaisesRegex(ValueError, "duplicate local module role"):
            self.validate()
        self.data = deepcopy(self.original)
        participant = self.profile("participant")
        participant["module_roles"] = [entry for entry in participant["module_roles"] if entry["module"] != "IM"]
        with self.assertRaisesRegex(ValueError, "select roles for every"):
            self.validate()

    def test_workflows_and_delivery_stages_reject_unknown_modules(self):
        for group in ("workflows", "delivery_stages"):
            with self.subTest(group=group):
                self.data = deepcopy(self.original)
                self.data[group][0]["modules"].append("Unknown")
                with self.assertRaisesRegex(ValueError, "module references"):
                    self.validate()

    def test_delivery_requires_full_coverage_and_acyclic_dependencies(self):
        for stage in self.data["delivery_stages"]:
            stage["modules"] = [module for module in stage["modules"] if module != "Arbitration"]
        with self.assertRaisesRegex(ValueError, "cover every catalog entry"):
            self.validate()
        self.data = deepcopy(self.original)
        self.data["delivery_stages"][0]["depends_on"] = [self.data["delivery_stages"][-1]["id"]]
        with self.assertRaisesRegex(ValueError, "delivery cycle"):
            self.validate()

    def test_each_domain_instance_must_satisfy_its_own_dependencies(self):
        world = self.profile("world-region")
        world["local_domains"].append({
            "id": "second", "role": "replica", "module_roles": [
                {"module": "Domain", "role": "replica"},
                {"module": "State", "role": "domain_instance"},
                {"module": "Store", "role": "domain_instance"},
                {"module": "World", "role": "region_service"},
            ]})
        with self.assertRaisesRegex(ValueError, "same_domain Interaction"):
            self.validate()

    def test_unknown_remote_module_reports_validation_error(self):
        self.profile("participant")["remote_domains"][0]["module_roles"].append(
            {"module": "Missing", "role": "service"})
        with self.assertRaisesRegex(ValueError, "unknown remote module"):
            self.validate()


    def test_role_contracts_have_exact_coverage_and_known_scopes(self):
        for mutation in ("missing", "duplicate", "unknown_scope", "extra"):
            with self.subTest(mutation=mutation):
                self.data = deepcopy(self.original)
                module = self.module("IM")
                if mutation == "missing":
                    module["role_contracts"].pop()
                elif mutation == "duplicate":
                    module["role_contracts"].append(deepcopy(module["role_contracts"][0]))
                elif mutation == "unknown_scope":
                    module["role_contracts"][0]["scope"] = "global_authority"
                else:
                    module["role_contracts"][0]["state_is_final"] = True
                with self.assertRaises(ValueError):
                    self.validate()

    def test_domain_roles_cannot_remain_unbound_even_without_same_domain_calls(self):
        participant = self.profile("participant")
        participant["local_modules"].append("Identity")
        participant["module_roles"].append({"module": "Identity", "role": "authority_service"})
        with self.assertRaisesRegex(ValueError, "no local domain binding"):
            self.validate()

    def test_each_selected_domain_role_is_bound_separately(self):
        replica = self.profile("domain-replica")
        replica["module_roles"].append({"module": "Domain", "role": "governance_authority"})
        with self.assertRaisesRegex(ValueError, "Domain/governance_authority.*no local domain binding"):
            self.validate()

    def test_domain_binding_rejects_client_and_node_roles(self):
        for module, role in (("Store", "node_store"), ("Authorization", "policy_engine")):
            with self.subTest(module=module):
                self.data = deepcopy(self.original)
                profile = self.profile("domain-replica")
                pair = {"module": module, "role": role}
                if pair not in profile["module_roles"]:
                    profile["module_roles"].append(pair)
                profile["local_domains"][0]["module_roles"].append(pair)
                with self.assertRaisesRegex(ValueError, "non-domain role"):
                    self.validate()

    def test_local_dependency_cannot_borrow_domain_storage(self):
        dep = self.dependency("Content", "block_store")
        dep["provider_roles"] = ["domain_instance"]
        with self.assertRaisesRegex(ValueError, "cannot borrow a domain-owned role"):
            self.validate()

    def test_client_planner_cannot_acquire_same_domain_authority_by_dependency(self):
        dep = self.dependency("Agent", "authorization_domain")
        dep["consumer_roles"].append("planner")
        with self.assertRaisesRegex(ValueError, "consumer must be domain-scoped"):
            self.validate()

    def test_remote_binding_uses_its_named_purpose(self):
        identity = next(row for row in self.profile("participant")["remote_domains"] if row["id"] == "identity")
        identity["binding_role"] = "unrelated_identity"
        with self.assertRaisesRegex(ValueError, "remote_domain Identity"):
            self.validate()

    def test_remote_binding_rejects_internal_replica_and_client_roles(self):
        for module, role in (("Store", "domain_instance"), ("Replication", "voter"),
                             ("Event", "subscriber"), ("Authorization", "policy_engine"),
                             ("Content", "consumer")):
            with self.subTest(module=module, role=role):
                self.data = deepcopy(self.original)
                self.profile("participant")["remote_domains"][0]["module_roles"].append(
                    {"module": module, "role": role})
                with self.assertRaisesRegex(ValueError, "not a domain API"):
                    self.validate()

    def test_remote_dependencies_cannot_name_client_or_internal_providers(self):
        self.dependency("Vault", "selected_events")["provider_roles"] = ["subscriber"]
        with self.assertRaisesRegex(ValueError, "remote provider must expose a domain API"):
            self.validate()

    def test_remote_binding_purpose_and_consumer_scope_are_unambiguous(self):
        participant = self.profile("participant")
        duplicate = deepcopy(participant["remote_domains"][-1])
        duplicate["id"] = "other-identity"
        participant["remote_domains"].append(duplicate)
        with self.assertRaisesRegex(ValueError, "ambiguous remote binding"):
            self.validate()

    def test_domain_specific_remote_binding_precedes_default_without_fallback(self):
        profile = self.profile("domain-replica")
        override = deepcopy(profile["remote_domains"][0])
        override.update(id="primary-identity", for_domain="primary")
        profile["remote_domains"].append(override)
        profiles = self.validate()
        instance = ("Authorization", "domain_instance", "primary")
        self.assertEqual(profiles["domain-replica"]["remote_resolutions"][(instance, "identity_authority")],
                         "primary-identity")
        override["module_roles"] = [{"module": "Event", "role": "domain_instance"}]
        with self.assertRaisesRegex(ValueError, "remote_domain Identity"):
            self.validate()

    def test_remote_binding_cannot_name_an_unknown_consuming_domain(self):
        self.profile("participant")["remote_domains"][0]["for_domain"] = "not-hosted-here"
        with self.assertRaisesRegex(ValueError, "unknown consuming domain"):
            self.validate()

    def test_inheritance_allows_genuine_deltas_and_empty_role_additions(self):
        child = deepcopy(self.profile("world-region"))
        child.update(id="world-operator", extends="world-region", local_modules=[], optional_modules=[],
                     module_roles=[], local_domains=[], remote_domains=[])
        self.data["deployment_profiles"].append(child)
        profiles = self.validate()
        self.assertEqual(profiles["world-operator"]["instances"], profiles["world-region"]["instances"])
        self.assertEqual(profiles["world-operator"]["assembly"], profiles["world-region"]["assembly"])

    def test_inheritance_promotes_optional_modules_only_when_roles_are_selected(self):
        profiles = self.validate()
        self.assertNotIn("World", profiles["world-region"]["optional"])
        self.assertNotIn("World", profiles["domain-replica"]["local"])
        self.profile("world-region")["module_roles"] = []
        with self.assertRaisesRegex(ValueError, "select roles for every"):
            self.validate()

    def test_inherited_binding_identity_cannot_be_silently_replaced(self):
        for remote in (False, True):
            with self.subTest(remote=remote):
                self.data = deepcopy(self.original)
                world = self.profile("world-region")
                if remote:
                    identity = deepcopy(self.profile("domain-replica")["remote_domains"][0])
                    identity["binding_role"] = "other_identity"
                    world["remote_domains"].append(identity)
                else:
                    world["local_domains"][0]["role"] = "other_authority"
                with self.assertRaisesRegex(ValueError, "changes inherited binding identity"):
                    self.validate()

    def test_inherited_local_and_remote_aliases_cannot_collide(self):
        remote = deepcopy(self.profile("world-region")["remote_domains"][0])
        remote["id"] = "primary"
        self.profile("world-region")["remote_domains"] = [remote]
        with self.assertRaisesRegex(ValueError, "both local and remote"):
            self.validate()

    def test_sdk_can_be_an_unselected_optional_library(self):
        self.profile("directory-relay")["optional_modules"].append("SDK")
        profiles = self.validate()
        self.assertIn("SDK", profiles["directory-relay"]["optional"])
        self.assertNotIn("SDK", profiles["directory-relay"]["local"])

    def test_local_required_cycle_fails_before_runtime(self):
        self.module("Protocol")["dependencies"].append({
            "id": "cycle", "module": "Security", "placement": "local", "requirement": "required",
            "consumer_roles": ["codec"], "provider_roles": ["policy_provider"], "reason": "Test local cycle."})
        with self.assertRaisesRegex(ValueError, "required local dependency cycle"):
            self.validate()

    def test_optional_local_cycle_does_not_block_required_startup(self):
        self.module("Protocol")["dependencies"].append({
            "id": "optional_observer", "module": "Security", "placement": "local", "requirement": "optional",
            "consumer_roles": ["codec"], "provider_roles": ["policy_provider"], "reason": "Test optional service."})
        self.validate()

    def test_local_plan_contains_every_role_once_and_stops_in_reverse_order(self):
        for name, profile in self.validate().items():
            with self.subTest(profile=name):
                plan = profile["assembly"]
                all_instances = [instance for stage in plan["stages"] for instance in stage]
                self.assertEqual(len(all_instances), len(set(all_instances)))
                self.assertEqual(set(all_instances), profile["instances"])
                self.assertEqual(plan["stages"][0], [("Runtime", "node_host", None)])
                self.assertEqual(plan["shutdown"], list(reversed(plan["stages"])))
                positions = {instance: i for i, stage in enumerate(plan["stages"]) for instance in stage}
                for consumer, dependencies in plan["providers"].items():
                    for provider in dependencies.values():
                        self.assertLess(positions[provider], positions[consumer])

    def test_alternative_local_provider_avoids_false_cycle(self):
        participant = self.profile("participant")
        participant["module_roles"].append({"module": "Connection", "role": "node_service"})
        self.module("Connection")["dependencies"].append({
            "id": "client_extension", "module": "SDK", "placement": "local", "requirement": "required",
            "consumer_roles": ["origin_client"], "provider_roles": ["client_library"], "reason": "Test alternative."})
        # Do not add this artificial SDK prerequisite to unrelated operator profiles.
        profile = contracts.validate_profiles([participant], {m["id"]: m for m in self.data["modules"]})["participant"]
        provider = profile["assembly"]["providers"][("SDK", "client_library", None)]["connection"]
        self.assertEqual(provider, ("Connection", "node_service", None))

    def test_local_plan_is_independent_of_declaration_order(self):
        before = self.validate()
        self.data["modules"].reverse()
        self.data["deployment_profiles"].reverse()
        for profile in self.data["deployment_profiles"]:
            for field in ("module_roles", "local_domains", "remote_domains"):
                profile[field].reverse()
        after = self.validate()
        self.assertEqual({name: row["assembly"] for name, row in before.items()},
                         {name: row["assembly"] for name, row in after.items()})

    def test_selected_domain_dependencies_remain_call_time_gates(self):
        participant = self.validate()["participant"]
        self.assertNotIn("Identity", participant["local"])
        sdk_instance = ("SDK", "client_library", None)
        self.assertNotIn("selected_identity", participant["assembly"]["providers"][sdk_instance])
        self.assertEqual(self.dependency("SDK", "selected_identity")["placement"], "selected_domain")

    def test_independent_planner_and_content_consumer_need_no_domain_authority(self):
        participant = deepcopy(self.profile("participant"))
        participant.update(
            id="personal-creator", extends="participant", local_modules=["Agent", "Content"],
            optional_modules=[], module_roles=[{"module": "Agent", "role": "planner"},
                                               {"module": "Content", "role": "consumer"}],
            local_domains=[], remote_domains=[])
        self.data["deployment_profiles"].append(participant)
        profile = self.validate()["personal-creator"]
        self.assertEqual(profile["local_domains"], {})
        self.assertIn(("Agent", "planner", None), profile["instances"])
        self.assertNotIn(("Agent", "executor", None), profile["instances"])
        self.assertNotIn(("Content", "domain_service", "primary"), profile["instances"])

    def test_json_duplicate_fields_and_markdown_table_escaping(self):
        with self.assertRaisesRegex(ValueError, "duplicate JSON field"):
            contracts.unique_object([("id", 1), ("id", 2)])
        self.assertEqual(contracts.table_text("a|b\nc"), "a\\|b c")



    def test_all_architecture_relations_preserve_required_cardinalities(self):
        original_relations = deepcopy(self.data["architecture_model"]["relations"])
        for index, relation in enumerate(original_relations):
            with self.subTest(relation=relation):
                self.data = deepcopy(self.original)
                self.data["architecture_model"]["relations"][index]["cardinality"] = (
                    "many_to_many" if relation["cardinality"] != "many_to_many" else "one_to_one")
                with self.assertRaisesRegex(ValueError, "relations must preserve"):
                    self.validate()

    def test_architecture_relations_reject_duplicates_unknown_concepts_and_missing_edges(self):
        for mutation in ("duplicate", "unknown", "missing"):
            with self.subTest(mutation=mutation):
                self.data = deepcopy(self.original)
                relations = self.data["architecture_model"]["relations"]
                if mutation == "duplicate":
                    relations.append(deepcopy(relations[0]))
                elif mutation == "unknown":
                    relations[0]["to"] = "GlobalRuntime"
                else:
                    relations.pop()
                with self.assertRaises(ValueError):
                    self.validate()

    def test_aliases_are_navigation_with_exact_legacy_meanings(self):
        expected = {"Link": "Connection", "ID": "Identity", "Calc": "Compute", "Society": "Social",
                    "Interact": "Interaction", "Arbitrament": "Arbitration"}
        self.assertEqual({row["alias"]: row["canonical"] for row in self.data["module_aliases"]}, expected)
        for mutation in ("remap", "case_duplicate", "shadow", "unknown", "missing"):
            with self.subTest(mutation=mutation):
                self.data = deepcopy(self.original)
                aliases = self.data["module_aliases"]
                if mutation == "remap":
                    aliases[0]["canonical"] = "Runtime"
                elif mutation == "case_duplicate":
                    extra = deepcopy(aliases[0])
                    extra["alias"] = extra["alias"].lower()
                    aliases.append(extra)
                elif mutation == "shadow":
                    aliases[0]["alias"] = "Framework"
                elif mutation == "unknown":
                    aliases[0]["canonical"] = "GlobalStore"
                else:
                    aliases.pop()
                with self.assertRaises(ValueError):
                    self.validate()

    def test_call_observation_contract_references_and_full_original_are_retained(self):
        for field, value in (
            ("result_contract", "parallel-result/1"),
            ("result_schema", "specs/architecture/not-the-call-schema.json"),
            ("result_states", ["confirmed", "pending", "history_unavailable"]),
            ("invocation_fields", ["target_domain"]),
        ):
            with self.subTest(field=field):
                self.data = deepcopy(self.original)
                self.data["shared_contract"][field] = value
                with self.assertRaises(ValueError):
                    self.validate()
        call_contract = deepcopy(contracts.load(contracts.CALL_CONTRACT))
        call_contract["statuses"].append("future_status")
        with self.assertRaisesRegex(ValueError, "result states"):
            contracts.validate(self.original, self.catalog, self.schema, self.system_plan, call_contract)

    def test_optional_remote_relationship_may_be_absent_but_explicit_mismatch_fails(self):
        # Private content authorization is optional under its explicit purpose.
        content = self.materialize("content-node")
        optional = next(dep for dep in self.module("Content")["dependencies"]
                        if dep["placement"] == "remote_domain" and dep["requirement"] == "optional")
        target = next(row for row in content["remote_domains"] if row["binding_role"] == optional["binding_role"])
        content["remote_domains"].remove(target)
        self.validate()
        target["module_roles"] = [{"module": "Event", "role": "domain_instance"}]
        content["remote_domains"].append(target)
        with self.assertRaisesRegex(ValueError, "does not provide remote_domain"):
            self.validate()

    def test_missing_provider_role_definition_reports_value_error_in_any_module_order(self):
        for name in ("Store", "Authorization", "Protocol"):
            with self.subTest(provider=name):
                self.data = deepcopy(self.original)
                self.module(name)["role_contracts"].pop()
                with self.assertRaisesRegex(ValueError, "cover roles exactly"):
                    self.validate()


    def test_client_roles_cannot_masquerade_as_remote_servers(self):
        for name, role_id in (("Content", "consumer"), ("IM", "client_session"), ("Identity", "client_verifier")):
            with self.subTest(module=name):
                self.data = deepcopy(self.original)
                role = next(row for row in self.module(name)["role_contracts"] if row["id"] == role_id)
                role["exposure"] = "domain_api"
                with self.assertRaisesRegex(ValueError, "client role cannot expose"):
                    self.validate()

    def test_reference_roles_cannot_be_online_or_domain_authorities(self):
        for mutation in ("exposure", "scope"):
            with self.subTest(mutation=mutation):
                self.data = deepcopy(self.original)
                role = self.module("Examples")["role_contracts"][0]
                role[mutation] = "domain_api" if mutation == "exposure" else "domain"
                with self.assertRaises(ValueError):
                    self.validate()



    def test_templates_cover_all_online_roles_and_each_remote_api_as_a_unit(self):
        profiles = self.validate()
        actual = {(m, r) for p in profiles.values() for m, r, _ in p["instances"]}
        expected = {(m["id"], r["id"]) for m in self.data["modules"]
                    for r in m["role_contracts"] if r["scope"] != "reference"}
        self.assertEqual(actual, expected)
        for profile in profiles.values():
            self.assertEqual(profile["remote_domains"].keys(), profile["provider_examples"].keys())
            for matches in profile["provider_examples"].values():
                self.assertTrue(matches)
                self.assertFalse(any(m.startswith("history-learner/") for m in matches))
        self.assertFalse(profiles["identity-authority"]["remote_domains"])
        self.assertIn("agent-authority/primary", profiles["agent-executor"]["provider_examples"]["delegation"])

    def test_a_remote_api_cannot_be_assembled_from_unrelated_domains(self):
        # Both services exist, but no single domain offers both interfaces.
        target = next(r for r in self.profile("participant")["remote_domains"] if r["id"] == "asset-home")
        target["module_roles"].append({"module":"Social","role":"domain_service"})
        with self.assertRaisesRegex(ValueError, "one provider template"):
            self.validate()

    def test_learning_seat_and_domain_aliases_must_be_unambiguous(self):
        for mutation in ("missing", "voter", "both", "reserved"):
            with self.subTest(mutation=mutation):
                self.data = deepcopy(self.original)
                p = self.profile("history-learner")
                domain = p["local_domains"][0]
                if mutation == "missing":
                    domain["module_roles"] = [item for item in domain["module_roles"] if item["module"] != "Replication"]
                elif mutation == "voter":
                    domain["role"] = "replica"
                elif mutation == "both":
                    voter = {"module":"Replication", "role":"voter"}
                    p["module_roles"].append(voter)
                    domain["module_roles"].append(voter)
                else:
                    domain["id"] = "node"
                with self.assertRaises(ValueError):
                    self.validate()

    def test_role_and_operation_input_invariants(self):
        for mutation in ("missing_inputs", "unknown_handler", "client_authority", "pure_effect", "orphan"):
            with self.subTest(mutation=mutation):
                self.data = deepcopy(self.original)
                op = self.module("IM")["operations"][0]
                if mutation == "missing_inputs":
                    op["inputs"] = []
                elif mutation == "unknown_handler":
                    op["handler_roles"] = ["server"]
                elif mutation == "client_authority":
                    op["handler_roles"] = ["client_session"]
                elif mutation == "pure_effect":
                    self.module("State")["operations"][0]["boundary"] = "external"
                else:
                    self.module("Agent")["operations"] = [
                        action for action in self.module("Agent")["operations"]
                        if "planner" not in action["handler_roles"]]
                with self.assertRaises(ValueError):
                    self.validate()

    def test_workflow_domain_slots_cover_only_referenced_participants_and_aliases(self):
        for mutation in ("missing", "extra", "conflict", "unknown_participant", "bad_name"):
            with self.subTest(mutation=mutation):
                self.data = deepcopy(self.original)
                rows = next(w["domain_slots"] for w in self.data["workflows"] if w["id"] == "region-handoff")
                if mutation == "missing":
                    rows.pop()
                elif mutation == "extra":
                    rows.append(dict(rows[0], domain="unknown"))
                elif mutation == "conflict":
                    rows.append(dict(rows[0], authority="another"))
                elif mutation == "unknown_participant":
                    rows[0]["participant"] = "unknown"
                else:
                    rows[0]["authority"] = ""
                with self.assertRaises(ValueError):
                    self.validate()

    def test_crossing_is_separate_and_upgrade_uses_the_original_history(self):
        slots = {w["id"]: w["domain_slots"] for w in self.data["workflows"]}
        self.assertEqual(len({s["authority"] for s in slots["region-handoff"]}), 2)
        self.assertEqual(len({s["authority"] for s in slots["upgrade-and-recover"]}), 1)
        self.assertEqual(slots["global-connectivity-and-feedback"], [])

    def test_all_workflow_calls_require_the_selected_profile_domain_and_operation(self):
        for mutation in ("handler","alias","role","profile","operation","reference","participant"):
            with self.subTest(mutation=mutation):
                self.data = deepcopy(self.original)
                flow = self.data["workflows"][0]
                call = flow["steps"][0]["examples"][0]
                if mutation == "handler":
                    call["role"] = "node_service"
                elif mutation == "alias":
                    call["domain"] = "primary"
                elif mutation == "role":
                    call["role"] = "unrelated"
                elif mutation == "profile":
                    call["profile"] = "not-present"
                elif mutation == "operation":
                    call["operation"] = "invented"
                elif mutation == "reference":
                    call["profile"] = None
                else:
                    call["participant"] = "world-region"
                with self.assertRaises(ValueError):
                    self.validate()

    def test_reference_plan_comparison_checks_each_binding_and_scope(self):
        profiles = self.validate()
        reference = contracts.plan_projection(self.data, profiles)
        self.assertGreater(contracts.compare_plan(self.data, profiles, reference), 0)
        for mutation in ("missing", "promote", "wrong_type", "stages", "remote", "provider"):
            with self.subTest(mutation=mutation):
                report = deepcopy(reference)
                if mutation == "missing":
                    report["plans"].pop()
                elif mutation == "promote":
                    report["services_started"] = True
                elif mutation == "wrong_type":
                    report["services_started"] = 0
                elif mutation == "stages":
                    report["plans"][0]["stages"].reverse()
                else:
                    target = next(b["target"] for p in report["plans"] for b in p["bindings"]
                                  if b["target"]["kind"] == "remote_domain")
                    if mutation == "remote":
                        target["alias"] = "wrong"
                    else:
                        target["provider"]["role"] = "voter"
                with self.assertRaises(ValueError):
                    contracts.compare_plan(self.data, profiles, report)


    def test_remote_checks_have_an_unambiguous_scope_and_active_handler(self):
        for mutation in ("missing", "local", "empty", "ambiguous", "pure", "unknown", "other", "uncovered"):
            with self.subTest(mutation=mutation):
                self.data = deepcopy(self.original)
                dep = self.dependency("IM", "identity_authority")
                if mutation == "missing":
                    del dep["calls"]
                elif mutation == "local":
                    self.dependency("IM", "security")["calls"] = dep["calls"]
                elif mutation == "empty":
                    dep["calls"] = {"required": [], "conditional": []}
                elif mutation == "ambiguous":
                    dep["calls"]["conditional"] = ["deliverEnvelope"]
                elif mutation == "pure":
                    self.dependency("Identity", "selected_authority")["calls"]["required"] = ["verifyControl"]
                elif mutation == "unknown":
                    dep["calls"]["required"] = ["invented"]
                elif mutation == "other":
                    self.dependency("IM", "mailbox")["calls"]["required"] = ["bindMessagingDevice"]
                else:
                    dep["calls"]["required"] = ["sendEnvelope"]
                with self.assertRaises(ValueError):
                    self.validate()

    def test_internal_roles_cannot_be_selected_as_business_endpoints(self):
        for module in ("Store", "State", "Runtime", "Replication", "Security", "Ops", "Protocol", "IO"):
            with self.subTest(module=module):
                self.data = deepcopy(self.original)
                self.module(module)["role_contracts"][0]["exposure"] = "domain_api"
                with self.assertRaises(ValueError):
                    self.validate()

    def test_reference_plan_rejects_omitted_call_conditions(self):
        profiles = self.validate()
        report = contracts.plan_projection(self.data, profiles)
        binding = next(b for p in report["plans"] for b in p["bindings"] if "calls" in b)
        binding.pop("calls")
        with self.assertRaisesRegex(ValueError, "disagrees"):
            contracts.compare_plan(self.data, profiles, report)

    def test_strict_authority_purposes_and_reference_shapes(self):
        for field in ("unused", "null_scope", "unsafe_id", "future_dependency"):
            with self.subTest(field=field):
                self.data = deepcopy(self.original)
                content = self.profile("content-node")["remote_domains"][0]
                if field == "unused":
                    content["binding_role"] = "typo"
                elif field == "null_scope":
                    del content["for_domain"]
                elif field == "unsafe_id":
                    content["id"] = "unexpected\n"
                else:
                    self.data["architecture_model"]["relations"].append({
                        "from":"Runtime", "to":"DomainInstance", "relationship":"controls",
                        "cardinality":"many_to_many", "constraint":"Unexpected global authority"})
                with self.assertRaises(ValueError):
                    self.validate()


if __name__ == "__main__":
    main()

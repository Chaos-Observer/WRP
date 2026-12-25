"""Regression checks for the offline architecture review."""
from copy import deepcopy
from unittest import TestCase, main

import verify_module_map as review


class ModuleMap(TestCase):
    def setUp(self):
        self.data = review.load(review.MAP)
        self.rows = {r['id']: r for r in self.data['components']}

    def test_current_index_is_reproducible_and_validation_read_only(self):
        original = deepcopy(self.data)
        graph = review.validate(self.data)
        self.assertEqual(review.render(self.data, graph), review.local_file(review.INDEX).read_text(encoding='utf8'))
        self.assertEqual(self.data, original)

    def test_review_requires_one_exact_role_per_operation(self):
        contract = next(m for m in review.load(review.CONTRACTS)["modules"] if m["id"] == "IO")
        for fault in ("omit", "duplicate", "role", "operation", "empty"):
            row = deepcopy(self.rows["IO"])
            items = row["operation_review"]
            if fault == "omit":
                items.pop()
            elif fault == "duplicate":
                items.append(deepcopy(items[0]))
            elif fault == "role":
                items[0]["role"] = "device_adapter"
            elif fault == "operation":
                items[0]["operations"][0] = "invented"
            else:
                items[0]["operations"].clear()
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                review.review_pairs(row, contract)

    def test_review_does_not_manufacture_a_test_or_promote_a_scenario(self):
        contract = next(m for m in review.load(review.CONTRACTS)["modules"] if m["id"] == "IO")
        for fault in ("outside", "unknown", "renamed", "promote", "dangling", "doc", "no_scope", "fabricate"):
            row = deepcopy(self.rows["IO"])
            example = next(i for i in row["operation_review"] if i["level"] == "scenario")
            if fault == "outside":
                example["source"] = "crates/../tools/verify_module_map.py"
            elif fault == "unknown":
                example["level"] = "physical"
            elif fault == "renamed":
                example["test"]["name"] = "imaginary_success"
            elif fault == "promote":
                example["level"] = "unmapped"
            elif fault == "dangling":
                example["test"] = None
            elif fault == "doc":
                example["source"] = "docs/README.md"
            elif fault == "no_scope":
                example["scope"] = " "
            else:
                example["test"]["passed"] = True
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                review.review_pairs(row, contract)

    def test_review_header_is_independent_of_the_catalog_version(self):
        self.data["operation_review_version"] = "other"
        with self.assertRaises(ValueError):
            review.validate(self.data)

    def test_unassigned_or_duplicate_work(self):
        for field in ('architecture', 'release'):
            for extra in (True, False):
                invalid = deepcopy(self.data)
                source = next(r for r in invalid['components'] if r[field])
                if extra:
                    other = next(r for r in invalid['components'] if not r[field])
                    other[field].append(source[field][0])
                else:
                    source[field].pop()
                with self.subTest(field=field, extra=extra), self.assertRaises(ValueError):
                    review.validate(invalid)

    def test_cycles_unknown_contracts_and_unmapped_proposals(self):
        for field, value in [('requires', ['Protocol']), ('requires', ['Undeclared']),
                             ('components', ['C99']), ('interfaces', ['I00']), ('proposal', 'WRP-Link')]:
            invalid = deepcopy(self.data)
            next(r for r in invalid['components'] if r['id'] == 'Protocol')[field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                review.validate(invalid)

    def test_scope_cannot_be_promoted_by_status_or_by_inventing_a_check(self):
        self.rows['Agent']['status'] = 'physical'
        for refs in ([], ['world/not-a-real-test']):
            self.rows['Agent']['physical'] = refs
            with self.assertRaises(ValueError):
                review.validate(self.data)

    def test_two_host_checks_never_count_as_three_hosts(self):
        row = self.rows['Authorization']
        self.assertEqual(row['status'], 'physical')
        row['physical'] = list(row['two_host'])
        row['status'] = 'physical'
        with self.assertRaises(ValueError):
            review.validate(self.data)
        row['physical'] = []
        row['status'] = 'pair'
        for refs in ([], ['invented'], ['device-revoked', 'device-revoked']):
            row['two_host'] = refs
            with self.subTest(refs=refs), self.assertRaises(ValueError):
                review.validate(self.data)

    def test_physical_report_cannot_be_substituted_by_cohosted_processes(self):
        with self.assertRaises(ValueError):
            review.physical_workshop_checks(review.load(review.PAIR))
        for key, value in [('physical_hosts', 2), ('voter_hosts', [1, 2, 2]),
                           ('passed', False), ('changed_inputs', ['source.rs'])]:
            report = review.load(review.WORKSHOP)
            report[key] = value
            with self.subTest(field=key), self.assertRaises(ValueError):
                review.physical_workshop_checks(report)

    def test_six_group_comparison_never_promotes_a_single_host_or_missing_check(self):
        valid = review.load(review.COMPARISON)
        cases = review.replica.validate(valid)
        self.assertIn('account/replacement-retained-after-restart', cases)
        self.assertIn('asset/journal-read-only-import-after-leader-loss', cases)
        self.assertIn('workshop/journal-repeated-sync-does-not-duplicate', cases)
        for path, replacement in [
            (('passed',), False),
            (('trials','physical','voter_hosts'), [1,2,2]),
            (('trials','physical','network'), 'public IPv6'),
            (('trials','local','voter_hosts'), [1,2,3]),
            (('trials','physical','checks_passed'), 1),
            (('trials','physical','leaders','account'), [1,1,3]),
            (('trials','physical','temporary_directories_removed'), 2),
            (('trials','physical','report_sha256'), valid['trials']['local']['report_sha256']),
            (('scope','independent_operators'), True),
            (('scope','public_ipv6'), True),
            (('scope','release_acceptance'), True),
            (('source','revision'), 'main'),
            (('source','crlf_checkout'), ['../../unknown']),
            (('local_binaries','wrp-account-client.exe'), 'none'),
            (('verified_remote_binaries','aarch64-unknown-linux-musl'), {}),
            (('profiles','account'), valid['profiles']['asset']),
            (('checks','asset'), valid['checks']['asset'][:-1]),
            (('private_context',), {}),
        ]:
            invalid = deepcopy(valid)
            target = invalid
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = replacement
            with self.subTest(path=path), self.assertRaises(ValueError):
                review.replica.validate(invalid)

    def test_missing_minority_check_fails_even_after_updating_count_and_digest(self):
        invalid = review.load(review.COMPARISON)
        invalid['checks']['alpine'].remove('survey-minority-fenced')
        invalid['checks_sha256'] = review.replica.fingerprint(invalid['checks'])
        for trial in invalid['trials'].values():
            trial['checks_passed'] -= 1
        with self.assertRaisesRegex(ValueError, 'comparison checks'):
            review.replica.validate(invalid)

    def test_six_group_profile_cannot_be_downgraded_or_refingerprinted(self):
        original = review.load(review.COMPARISON)
        for change in ['reverse', 'substitute', 'remove', 'profile']:
            invalid = deepcopy(original)
            cases = invalid['checks']['world']
            if change == 'reverse':
                cases.reverse()
            elif change == 'substitute':
                cases[0] = 'another-passing-world-scenario'
            elif change == 'remove':
                cases.pop()
                for trial in invalid['trials'].values():
                    trial['checks_passed'] -= 1
            else:
                invalid['schema'] = (review.replica.FIRST_SCHEMA if original['schema'] == review.replica.SCHEMA
                                     else review.replica.SCHEMA)
            invalid['checks_sha256'] = review.replica.fingerprint(invalid['checks'])
            with self.subTest(change=change), self.assertRaises(ValueError):
                review.replica.validate(invalid)

    def test_account_comparison_checks_clients_routes_and_scope(self):
        valid = review.load(review.ACCOUNT_ASSETS)
        passed = review.replica.validate(valid)
        self.assertEqual(len(passed), 74)
        self.assertIn('account-assets/cross-device-receipt-confirmed', passed)
        self.assertIn('account-assets/device-8-pinned-relay-quorum-read', passed)
        for path, replacement in [
            (('trials', 'physical', 'client_placement'), valid['trials']['local']['client_placement']),
            (('trials', 'physical', 'client_placement', 2, 'completed_calls'), 0),
            (('trials', 'physical', 'client_placement', 1, 'synthetic_devices'), [2, 4, 6, 9]),
            (('trials', 'physical', 'client_placement', 0, 'host'), True),
            (('trials', 'physical', 'relay_host'), 1),
            (('trials', 'physical', 'paths', '7', 1, 'adapter'), 'direct'),
            (('trials', 'physical', 'paths', '8', 1, 'status'), 'handshake_timeout'),
            (('trials', 'physical', 'paths', '8', 0, 'address'), 'private'),
            (('trials', 'local', 'paths', '7', 0, 'status'), 'unavailable'),
            (('trials', 'physical', 'leaders', 'account-assets'), [3, 1, 2]),
            (('trials', 'physical', 'voter_hosts'), [1, 2, 2]),
            (('scope', 'independent_operators'), True),
            (('scope', 'public_ipv6'), True),
            (('scope', 'remote_workspace_tests'), True),
        ]:
            invalid = deepcopy(valid)
            target = invalid
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = replacement
            with self.subTest(path=path), self.assertRaises(ValueError):
                review.replica.validate(invalid)
        for target, binary in [('aarch64-unknown-linux-musl', 'wrp-account-assets-client'),
                               ('x86_64-unknown-linux-musl', 'wrp-zeroconf')]:
            invalid = deepcopy(valid)
            del invalid['verified_remote_binaries'][target][binary]
            with self.subTest(missing=binary), self.assertRaises(ValueError):
                review.replica.validate(invalid)

    def test_account_inventory_cannot_be_substituted_and_refingerprinted(self):
        for case in ('no-cross-account-device', 'minority-balance-fenced',
                     'no-unregistered-recipient', 'supply-conserved-after-full-restart'):
            invalid = review.load(review.ACCOUNT_ASSETS)
            checks = invalid['checks']['account-assets']
            checks[checks.index(case)] = 'replacement-test'
            invalid['checks_sha256'] = review.replica.fingerprint(invalid['checks'])
            with self.subTest(missing=case), self.assertRaisesRegex(ValueError, 'comparison checks'):
                review.replica.validate(invalid)

    def test_pair_report_preserves_real_placement_and_scope(self):
        for key, value in [('physical_hosts', 3), ('voter_hosts', [1, 2, 3]),
                           ('passed', False), ('changed_inputs', ['source.rs'])]:
            report = review.load(review.PAIR)
            report[key] = value
            with self.subTest(field=key), self.assertRaises(ValueError):
                review.pair_checks(report)

    def test_missing_files_and_nonlocal_paths_fail(self):
        for name in ('missing.rs', '../outside', '/absolute', 'C:/elsewhere', 'x\\y', './README.md'):
            self.rows['Store']['code'] = [name]
            with self.subTest(name=name), self.assertRaises(ValueError):
                review.validate(self.data)

    def test_downstream_counts_distinct_work_independent_of_order(self):
        items = [{"id": name, "depends_on": parents} for name, parents in
                 [("end", ["left", "right"]), ("left", ["start"]), ("start", []),
                  ("right", ["start"]), ("independent", [])]]
        expected = {"start": {"left", "right", "end"}, "left": {"end"}, "right": {"end"},
                    "end": set(), "independent": set()}
        self.assertEqual(review.downstream_work(items), expected)
        self.assertEqual(review.downstream_work(list(reversed(items))), expected)

    def test_downstream_rejects_bad_edges_and_duplicate_work(self):
        root = {"id": "root", "depends_on": []}
        for invalid in [root, {"id": "child", "depends_on": ["other"]},
                        {"id": "child", "depends_on": ["root", "root"]},
                        {"id": "child", "depends_on": ["child"]}]:
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                review.downstream_work([root, invalid])

    def test_duplicate_json_fields_fail(self):
        with self.assertRaises(ValueError):
            review.unique_object([('id', 'A'), ('id', 'B')])


if __name__ == '__main__':
    main()

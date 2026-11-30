#!/usr/bin/env python3
"""Offline unit tests for gt13_checkpoint_check.

Run with: python3 -m unittest test_gt13_checkpoint_check -v
Standard library only. No network access.
"""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

import gt13_checkpoint_check as checker

HERE = os.path.dirname(os.path.abspath(__file__))


def verdict_of(**kwargs):
    return checker.evaluate(**kwargs)["verdict"]


class VersionParsingTests(unittest.TestCase):
    def test_parse_full_versions(self):
        self.assertEqual(checker.parse_version("R82.10"), (82, 10))
        self.assertEqual(checker.parse_version("R81.20"), (81, 20))
        self.assertEqual(checker.parse_version("R77.30"), (77, 30))

    def test_parse_major_only(self):
        self.assertEqual(checker.parse_version("R82"), (82, 0))
        self.assertEqual(checker.parse_version("R81"), (81, 0))

    def test_parse_case_insensitive_and_embedded(self):
        self.assertEqual(checker.parse_version("r81.10"), (81, 10))
        self.assertEqual(
            checker.parse_version("Management R80.40 (legacy)"), (80, 40)
        )

    def test_parse_garbage_returns_none(self):
        self.assertIsNone(checker.parse_version("not-a-version"))
        self.assertIsNone(checker.parse_version(""))
        self.assertIsNone(checker.parse_version(None))
        self.assertIsNone(checker.parse_version("R8"))

    def test_format_version(self):
        self.assertEqual(checker.format_version((82, 10)), "R82.10")
        self.assertEqual(checker.format_version((82, 0)), "R82")
        self.assertEqual(checker.format_version((81, 20)), "R81.20")

    def test_classify_supported_lines(self):
        for version in ("R81.20", "R82", "R82.10"):
            self.assertEqual(
                checker.classify_version(version), "supported", version
            )

    def test_classify_end_of_support(self):
        for version in ("R81.10", "R81", "R80.40", "R80", "R77.30"):
            self.assertEqual(
                checker.classify_version(version), "end_of_support", version
            )

    def test_classify_above_range(self):
        self.assertEqual(checker.classify_version("R82.20"), "above_range")
        self.assertEqual(checker.classify_version("R83"), "above_range")

    def test_classify_unknown(self):
        self.assertEqual(checker.classify_version("garbage"), "unknown")
        self.assertEqual(checker.classify_version(""), "unknown")
        self.assertEqual(checker.classify_version(None), "unknown")
        # A line between the named lines gets no guessed class.
        self.assertEqual(checker.classify_version("R81.30"), "unknown")
        self.assertEqual(checker.classify_version("R82.5"), "unknown")


class TakeParsingTests(unittest.TestCase):
    def test_integer_and_string_forms(self):
        self.assertEqual(checker.parse_jumbo_take(118), 118)
        self.assertEqual(checker.parse_jumbo_take("118"), 118)
        self.assertEqual(checker.parse_jumbo_take("Take 36"), 36)
        self.assertEqual(checker.parse_jumbo_take("take_158"), 158)

    def test_unknown_forms(self):
        self.assertIsNone(checker.parse_jumbo_take(None))
        self.assertIsNone(checker.parse_jumbo_take("unknown"))
        self.assertIsNone(checker.parse_jumbo_take(""))
        self.assertIsNone(checker.parse_jumbo_take(-5))
        self.assertIsNone(checker.parse_jumbo_take(True))


class ProductTests(unittest.TestCase):
    def test_known_products(self):
        self.assertEqual(checker.normalize_product("sms"), "sms")
        self.assertEqual(
            checker.normalize_product("Security Management Server"), "sms"
        )
        self.assertEqual(checker.normalize_product("MDS"), "mds")
        self.assertEqual(
            checker.normalize_product(
                "Multi-Domain Security Management Server"
            ),
            "mds",
        )
        self.assertEqual(
            checker.normalize_product("Smart-1 Cloud"), "smart1-cloud"
        )
        self.assertEqual(checker.normalize_product("other"), "other")

    def test_unknown_products(self):
        self.assertEqual(checker.normalize_product(None), "unknown")
        self.assertEqual(checker.normalize_product(""), "unknown")
        self.assertEqual(checker.normalize_product("firewall"), "unknown")


class TristateTests(unittest.TestCase):
    def test_true_spellings(self):
        for value in (True, 1, "true", "TRUE", "yes", "enabled", "on"):
            self.assertIs(checker.parse_tristate(value), True, repr(value))

    def test_false_spellings(self):
        for value in (False, 0, "false", "False", "no", "disabled", "off"):
            self.assertIs(checker.parse_tristate(value), False, repr(value))

    def test_unknown_spellings(self):
        for value in (None, "", "unknown", "n/a", "maybe"):
            self.assertIsNone(checker.parse_tristate(value), repr(value))


class PatchedMatrixTests(unittest.TestCase):
    def test_patched_at_fixed_take_each_line(self):
        cases = [
            ("R82.10", 36), ("R82", 118), ("R81.20", 158),
        ]
        for version, take in cases:
            self.assertEqual(
                verdict_of(
                    product="sms", version=version, jumbo_take=take,
                    internet_reachable=True,
                    trusted_clients_restricted=False,
                ),
                checker.VERDICT_PATCHED,
                (version, take),
            )

    def test_patched_above_fixed_take(self):
        cases = [("R82.10", 40), ("R82", 200), ("R81.20", 999)]
        for version, take in cases:
            self.assertEqual(
                verdict_of(
                    product="mds", version=version, jumbo_take=take,
                ),
                checker.VERDICT_PATCHED,
                (version, take),
            )

    def test_one_below_fixed_take_not_patched_each_line(self):
        cases = [("R82.10", 35), ("R82", 117), ("R81.20", 157)]
        for version, take in cases:
            self.assertEqual(
                verdict_of(
                    product="sms", version=version, jumbo_take=take,
                    internet_reachable=True,
                    trusted_clients_restricted=False,
                ),
                checker.VERDICT_EXPOSED,
                (version, take),
            )

    def test_take_compared_per_line_not_globally(self):
        # Take 118 patches R82 but sits far below the R81.20 fix.
        self.assertEqual(
            verdict_of(
                product="sms", version="R81.20", jumbo_take=118,
                internet_reachable=True, trusted_clients_restricted=False,
            ),
            checker.VERDICT_EXPOSED,
        )
        # Take 36 patches R82.10 but not R82.
        self.assertEqual(
            verdict_of(
                product="sms", version="R82", jumbo_take=36,
                internet_reachable=True, trusted_clients_restricted=False,
            ),
            checker.VERDICT_EXPOSED,
        )

    def test_patched_carries_precaution_hunt_in_remediation(self):
        result = checker.evaluate(
            product="sms", version="R82", jumbo_take=118,
        )
        self.assertEqual(result["verdict"], checker.VERDICT_PATCHED)
        self.assertIn("application token", result["hunt_note"])
        self.assertEqual(result["fixed_take"], 118)


class ExposedMatrixTests(unittest.TestCase):
    def test_exposed_both_conditions_met(self):
        result = checker.evaluate(
            product="sms", version="R81.20", jumbo_take=100,
            internet_reachable=True, trusted_clients_restricted=False,
        )
        self.assertEqual(result["verdict"], checker.VERDICT_EXPOSED)
        self.assertIn("HUNT", result["hunt_note"])
        self.assertIn("application token", result["hunt_note"])
        self.assertIn("GT13", result["campaign_note"])
        self.assertIn("24 Security Management Servers",
                      result["campaign_note"])
        self.assertIn("belief", result["campaign_note"])
        self.assertIn("CVE-2026-62144", result["cluster_note"])
        self.assertIn("Take 158", " ".join(result["reasons"]))

    def test_exposed_take_unknown_counts_unpatched(self):
        result = checker.evaluate(
            product="mds", version="R82", jumbo_take=None,
            internet_reachable=True, trusted_clients_restricted=False,
        )
        self.assertEqual(result["verdict"], checker.VERDICT_EXPOSED)
        joined = " ".join(result["reasons"])
        self.assertIn("unknown", joined)
        self.assertIn("never counts as clean", joined)

    def test_exposed_accepts_string_facts(self):
        result = checker.evaluate(
            product="sms", version="R82.10", jumbo_take="12",
            internet_reachable="true", trusted_clients_restricted="false",
        )
        self.assertEqual(result["verdict"], checker.VERDICT_EXPOSED)
        self.assertEqual(result["jumbo_take"], 12)
        self.assertEqual(result["internet_reachable"], "true")
        self.assertEqual(result["trusted_clients_restricted"], "false")


class AtRiskMatrixTests(unittest.TestCase):
    def test_at_risk_internet_unreachable(self):
        result = checker.evaluate(
            product="sms", version="R81.20", jumbo_take=100,
            internet_reachable=False, trusted_clients_restricted=False,
        )
        self.assertEqual(result["verdict"], checker.VERDICT_AT_RISK)
        self.assertIn("HUNT", result["hunt_note"])
        self.assertIn("CVE-2026-62144", result["cluster_note"])
        self.assertIn("still required", result["remediation"])

    def test_at_risk_trusted_clients_restricted(self):
        result = checker.evaluate(
            product="sms", version="R82", jumbo_take=50,
            internet_reachable=True, trusted_clients_restricted=True,
        )
        self.assertEqual(result["verdict"], checker.VERDICT_AT_RISK)
        joined = " ".join(result["reasons"])
        self.assertIn("Trusted Clients are restricted", joined)

    def test_at_risk_both_conditions_blocked(self):
        self.assertEqual(
            verdict_of(
                product="sms", version="R82.10", jumbo_take=1,
                internet_reachable=False, trusted_clients_restricted=True,
            ),
            checker.VERDICT_AT_RISK,
        )

    def test_at_risk_definitive_block_beats_unknown_fact(self):
        result = checker.evaluate(
            product="sms", version="R82", jumbo_take=50,
            internet_reachable=False, trusted_clients_restricted=None,
        )
        self.assertEqual(result["verdict"], checker.VERDICT_AT_RISK)
        joined = " ".join(result["reasons"])
        self.assertIn("unknown", joined)

    def test_needs_confirmation_internet_unknown(self):
        result = checker.evaluate(
            product="sms", version="R81.20", jumbo_take=100,
            internet_reachable=None, trusted_clients_restricted=False,
        )
        self.assertEqual(
            result["verdict"], checker.VERDICT_AT_RISK_UNCONFIRMED
        )
        joined = " ".join(result["reasons"])
        self.assertIn("internet_reachable unknown", joined)
        self.assertIn("HUNT", result["hunt_note"])

    def test_needs_confirmation_restricted_unknown(self):
        result = checker.evaluate(
            product="sms", version="R81.20", jumbo_take=100,
            internet_reachable=True, trusted_clients_restricted=None,
        )
        self.assertEqual(
            result["verdict"], checker.VERDICT_AT_RISK_UNCONFIRMED
        )
        joined = " ".join(result["reasons"])
        self.assertIn("trusted_clients_restricted unknown", joined)

    def test_needs_confirmation_both_unknown(self):
        result = checker.evaluate(
            product="sms", version="R81.20", jumbo_take=100,
        )
        self.assertEqual(
            result["verdict"], checker.VERDICT_AT_RISK_UNCONFIRMED
        )
        joined = " ".join(result["reasons"])
        self.assertIn("internet_reachable unknown", joined)
        self.assertIn("trusted_clients_restricted unknown", joined)
        self.assertIn("never counts as clean", joined)


class EndOfSupportTests(unittest.TestCase):
    def test_eos_versions(self):
        for version in ("R81.10", "R81", "R80.40", "R80", "R77.30"):
            self.assertEqual(
                verdict_of(
                    product="sms", version=version, jumbo_take=999,
                    internet_reachable=False,
                    trusted_clients_restricted=True,
                ),
                checker.VERDICT_EOS,
                version,
            )

    def test_eos_ignores_take(self):
        # No take exists for an end-of-support line; a large take
        # value cannot patch the line.
        result = checker.evaluate(
            product="mds", version="R81.10", jumbo_take=500,
        )
        self.assertEqual(result["verdict"], checker.VERDICT_EOS)
        self.assertIn("Upgrade", result["remediation"])
        self.assertIn("CVE-2026-62144", result["cluster_note"])

    def test_eos_with_both_conditions_carries_hunt_and_campaign(self):
        result = checker.evaluate(
            product="sms", version="R80.40",
            internet_reachable=True, trusted_clients_restricted=False,
        )
        self.assertEqual(result["verdict"], checker.VERDICT_EOS)
        self.assertIn("HUNT", result["hunt_note"])
        self.assertIn("GT13", result["campaign_note"])


class NotAffectedAndUnknownTests(unittest.TestCase):
    def test_smart1_cloud_not_affected(self):
        result = checker.evaluate(product="smart1-cloud")
        self.assertEqual(result["verdict"], checker.VERDICT_NOT_AFFECTED)
        self.assertIn("already protected", " ".join(result["reasons"]))

    def test_smart1_cloud_not_affected_even_with_version(self):
        self.assertEqual(
            verdict_of(
                product="Smart-1 Cloud", version="R81.20", jumbo_take=1,
                internet_reachable=True, trusted_clients_restricted=False,
            ),
            checker.VERDICT_NOT_AFFECTED,
        )

    def test_other_product_not_affected(self):
        self.assertEqual(
            verdict_of(product="other", version="R81.20", jumbo_take=1),
            checker.VERDICT_NOT_AFFECTED,
        )

    def test_unknown_product(self):
        for product in (None, "", "unknown", "firewall"):
            self.assertEqual(
                verdict_of(
                    product=product, version="R81.20", jumbo_take=1,
                ),
                checker.VERDICT_UNKNOWN,
                repr(product),
            )

    def test_missing_or_unparseable_version(self):
        for version in (None, "", "garbage", "R8"):
            self.assertEqual(
                verdict_of(
                    product="sms", version=version, jumbo_take=100,
                ),
                checker.VERDICT_UNKNOWN,
                repr(version),
            )

    def test_above_range_version_unknown(self):
        for version in ("R82.20", "R83", "R90"):
            self.assertEqual(
                verdict_of(
                    product="sms", version=version, jumbo_take=999,
                ),
                checker.VERDICT_UNKNOWN,
                version,
            )

    def test_unnamed_line_unknown(self):
        self.assertEqual(
            verdict_of(product="sms", version="R81.30", jumbo_take=999),
            checker.VERDICT_UNKNOWN,
        )

    def test_every_verdict_carries_remediation_and_status(self):
        cases = [
            dict(product="sms", version="R81.20", jumbo_take=158),
            dict(product="sms", version="R81.20", jumbo_take=1,
                 internet_reachable=True,
                 trusted_clients_restricted=False),
            dict(product="sms", version="R81.20", jumbo_take=1,
                 internet_reachable=False),
            dict(product="sms", version="R81.20", jumbo_take=1),
            dict(product="sms", version="R81.10"),
            dict(product="smart1-cloud"),
            dict(product="unknown"),
        ]
        for kwargs in cases:
            result = checker.evaluate(**kwargs)
            self.assertTrue(result["remediation"], kwargs)
            self.assertIn("KEV", result["status_note"], kwargs)
            if result["verdict"] != checker.VERDICT_NOT_AFFECTED:
                self.assertIn(
                    "Trusted Clients", result["remediation"], kwargs
                )


class InventoryTests(unittest.TestCase):
    def test_exposed_sample_json(self):
        instances = checker.load_inventory_file(
            os.path.join(HERE, "samples", "exposed-inventory.json")
        )
        verdicts = [checker.evaluate(**row)["verdict"] for row in instances]
        self.assertEqual(len(verdicts), 3)
        self.assertTrue(
            all(v == checker.VERDICT_EXPOSED for v in verdicts)
        )

    def test_exposed_sample_csv_matches_json(self):
        instances = checker.load_inventory_file(
            os.path.join(HERE, "samples", "exposed-inventory.csv")
        )
        verdicts = [checker.evaluate(**row)["verdict"] for row in instances]
        self.assertEqual(len(verdicts), 3)
        self.assertTrue(
            all(v == checker.VERDICT_EXPOSED for v in verdicts)
        )

    def test_patched_restricted_sample_json(self):
        instances = checker.load_inventory_file(
            os.path.join(
                HERE, "samples", "patched-restricted-inventory.json"
            )
        )
        verdicts = [checker.evaluate(**row)["verdict"] for row in instances]
        self.assertEqual(verdicts[0], checker.VERDICT_PATCHED)
        self.assertEqual(verdicts[1], checker.VERDICT_AT_RISK)
        self.assertEqual(verdicts[2], checker.VERDICT_NOT_AFFECTED)

    def test_json_list_form(self):
        text = json.dumps([
            {"name": "a", "product": "sms", "version": "R82",
             "jumbo_take": 118},
            {"name": "b", "product": "sms", "version": "R81.10"},
        ])
        instances = checker.load_inventory_text(text)
        self.assertEqual(instances[0]["name"], "a")
        self.assertEqual(
            checker.evaluate(**instances[0])["verdict"],
            checker.VERDICT_PATCHED,
        )
        self.assertEqual(
            checker.evaluate(**instances[1])["verdict"],
            checker.VERDICT_EOS,
        )

    def test_csv_text_with_aliases(self):
        text = (
            "host,product,version,take,internet,trusted_clients\n"
            "mgmt-9,sms,R81.20,100,true,false\n"
        )
        instances = checker.load_inventory_text(text)
        self.assertEqual(instances[0]["name"], "mgmt-9")
        self.assertEqual(
            checker.evaluate(**instances[0])["verdict"],
            checker.VERDICT_EXPOSED,
        )

    def test_empty_inventory_rejected(self):
        with self.assertRaises(ValueError):
            checker.load_inventory_text("   ")

    def test_non_object_entry_rejected(self):
        with self.assertRaises(ValueError):
            checker.load_inventory_text(json.dumps([42]))


class CliTests(unittest.TestCase):
    def run_cli(self, argv):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = checker.main(argv)
        return code, buffer.getvalue()

    def test_cli_single_exposed_exit_1(self):
        code, out = self.run_cli([
            "--product", "sms", "--version", "R81.20",
            "--jumbo-take", "100", "--internet-reachable", "true",
            "--trusted-clients-restricted", "false",
        ])
        self.assertEqual(code, 1)
        self.assertIn("VERDICT: EXPOSED", out)
        self.assertIn("HUNT", out)
        self.assertIn("GT13", out)

    def test_cli_single_patched_exit_0(self):
        code, out = self.run_cli([
            "--product", "sms", "--version", "R82",
            "--jumbo-take", "118",
        ])
        self.assertEqual(code, 0)
        self.assertIn("VERDICT: PATCHED", out)

    def test_cli_single_at_risk_exit_0(self):
        code, out = self.run_cli([
            "--product", "sms", "--version", "R81.20",
            "--jumbo-take", "100", "--internet-reachable", "false",
        ])
        self.assertEqual(code, 0)
        self.assertIn("AT RISK", out)

    def test_cli_no_args_exit_2(self):
        code = checker.main([])
        self.assertEqual(code, 2)

    def test_cli_inventory_exposed_exit_1(self):
        code, out = self.run_cli([
            "--inventory",
            os.path.join(HERE, "samples", "exposed-inventory.json"),
        ])
        self.assertEqual(code, 1)
        self.assertIn("Summary: 3 instance(s) checked.", out)
        self.assertIn("EXPOSED: 3", out)

    def test_cli_inventory_patched_restricted_exit_0(self):
        code, out = self.run_cli([
            "--inventory",
            os.path.join(
                HERE, "samples", "patched-restricted-inventory.json"
            ),
        ])
        self.assertEqual(code, 0)
        self.assertIn("PATCHED: 1", out)
        self.assertIn("NOT AFFECTED: 1", out)

    def test_cli_json_output_parseable(self):
        code, out = self.run_cli([
            "--product", "sms", "--version", "R81.20",
            "--jumbo-take", "100", "--internet-reachable", "true",
            "--trusted-clients-restricted", "false", "--json",
        ])
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual(payload[0]["verdict"], checker.VERDICT_EXPOSED)
        self.assertEqual(payload[0]["cve"], "CVE-2026-16232")
        self.assertEqual(payload[0]["fixed_take"], 158)

    def test_cli_missing_inventory_file_exit_2(self):
        code = checker.main(["--inventory", "/nonexistent/nope.json"])
        self.assertEqual(code, 2)

    def test_cli_temp_csv_inventory(self):
        with tempfile.NamedTemporaryFile(
            "w", suffix=".csv", delete=False
        ) as handle:
            handle.write(
                "name,product,version,jumbo_take,"
                "internet_reachable,trusted_clients_restricted\n"
                "tmp-mgmt,sms,R82,118,true,true\n"
            )
            path = handle.name
        try:
            code, out = self.run_cli(["--inventory", path])
            self.assertEqual(code, 0)
            self.assertIn("VERDICT: PATCHED", out)
        finally:
            os.unlink(path)


class LocalOnlyTests(unittest.TestCase):
    def test_no_network_modules_imported(self):
        path = os.path.join(HERE, "gt13_checkpoint_check.py")
        with open(path, "r", encoding="utf-8") as handle:
            source = handle.read()
        for banned in ("socket", "urllib", "requests", "http.client",
                       "ftplib", "telnetlib", "subprocess"):
            self.assertNotIn("import " + banned, source, banned)
            self.assertNotIn("from " + banned, source, banned)


if __name__ == "__main__":
    unittest.main()

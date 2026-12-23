#!/usr/bin/env python3
# Copyright (c) 2026 OVIA. All rights reserved.
# Free to run and read. Anyone may download, run and read this checker,
# including inside a company, at no charge. Redistribution, resale,
# hosting as a service, and embedding in a paid product need a written
# OVIA licence. Licensed estate coverage, updated builds and triage
# across a full estate are paid. Copyright OVIA. All other rights
# reserved.
"""
Check Point SmartConsole exposure checker -- CVE-2026-16232, the
GreyNoise GT13 campaign lever.

Checks one question per Check Point management instance, from
facts the operator supplies: does the SmartConsole authentication
bypass reach the instance on the vendor-stated exploitation
conditions, and what state does the instance sit in?

Encoded facts (verified Nov 28, 2026; sources in README.md):
  - CVE-2026-16232 (CWE-287, improper authentication): a flaw in
    the SmartConsole login process lets an unauthenticated remote
    attacker obtain an application login token and log in through
    SmartConsole with full administrator rights, then change
    security policy and configuration. NVD scores the flaw CVSS
    3.1 9.8; Check Point (CNA) scores the flaw CVSS 4.0 9.3.
    Source: Check Point sk185169 and the Check Point advisory of
    Jul 22, 2026.
  - Affected products: Check Point Security Management Server
    and Multi-Domain Security Management Server (MDS), versions
    R77.30 through R82.10. Smart-1 Cloud is already protected,
    per Check Point.
  - Fixed in the Jumbo Hotfix Accumulator: R82.10 from Take 36,
    R82 from Take 118, R81.20 from Take 158, and later Takes on
    each line. R81.10, R81 and older are end of support with no
    fix -- upgrade required.
  - Vendor-stated exploitation conditions, both required: (1)
    the management server is reachable from the internet, and
    (2) Trusted Clients (GUI clients) are not restricted.
  - CISA added CVE-2026-16232 to the Known Exploited
    Vulnerabilities catalog on Jul 22, 2026, with a federal due
    date of Jul 25, 2026 and forensic triage flagged.
    Exploitation in the wild is confirmed for this vulnerability,
    and every report from the checker says so plainly.
  - GT13 campaign (GreyNoise, Nov 23, 2026): an actor tracked as
    GT13 compromised 24 Security Management Servers at 22
    organisations in 17 countries; confirmed activity ran Oct 17
    to Nov 2, 2026, and the campaign is assessed ongoing. The
    actor ran 100+ management tasks, copied firewall databases
    and the Internal CA, and attempted a policy unload. A public
    exploit exists; GreyNoise reports the actor script is
    purportedly an adaptation of a Metasploit module.
    GreyNoise also states a belief that the actor used LLMs and
    agentic tooling -- a belief, reported as a belief wherever
    the campaign comes up.
  - Cluster: the same Jumbo takes also fix CVE-2026-62144, a
    second management authentication bypass. CVE-2026-62144
    carries no CISA KEV listing.
  - Hunt guidance (sk185169): in SmartConsole Logs & Monitor >
    Audit Logs, search for "Authentication method: application
    token" and "Authentication method: Password based
    application token" logins. Patching does not remove an actor
    already inside.

Local-only by design (standing rule, Nov 27, 2026): cyber tools
run on the operator's own estate and make NO network calls of
any kind. The checker never probes, never fetches, and never
scans. Verdicts come only from supplied facts: command-line
flags for one instance, or an operator-supplied JSON/CSV
inventory file.

Standard library only. Runs fully offline.
"""

import argparse
import csv
import json
import re
import sys

CVE_MAIN = "CVE-2026-16232"
CVE_CLUSTER = "CVE-2026-62144"

# Fixed Jumbo Hotfix Accumulator takes, keyed by version line.
FIXED_TAKES = {
    (82, 10): 36,
    (82, 0): 118,
    (81, 20): 158,
}

# Highest affected version line on record.
MAX_AFFECTED = (82, 10)
# Highest end-of-support version line on record: R81.10 and older
# sit inside the affected range with no fix available.
MAX_END_OF_SUPPORT = (81, 10)

VERDICT_EXPOSED = "EXPOSED"
VERDICT_AT_RISK = "AT RISK — VENDOR CONDITIONS NOT BOTH MET"
VERDICT_AT_RISK_UNCONFIRMED = "AT RISK — NEEDS CONFIRMATION"
VERDICT_PATCHED = "PATCHED"
VERDICT_EOS = "END OF SUPPORT — UPGRADE REQUIRED"
VERDICT_NOT_AFFECTED = "NOT AFFECTED"
VERDICT_UNKNOWN = "UNKNOWN-NEEDS-MANUAL-CHECK"

STATUS_NOTE = (
    "Status note: CVE-2026-16232 sits in the CISA Known Exploited "
    "Vulnerabilities (KEV) catalog (added Jul 22, 2026; federal "
    "remediation due date Jul 25, 2026, forensic triage flagged). "
    "Exploitation in the wild is confirmed for this vulnerability."
)

CAMPAIGN_NOTE = (
    "Campaign context (GreyNoise GT13 investigation, Nov 23, "
    "2026): the actor tracked as GT13 compromised 24 Security "
    "Management Servers at 22 organisations in 17 countries, "
    "with confirmed activity from Oct 17 to Nov 2, 2026, and the "
    "campaign assessed ongoing. The actor ran 100+ management "
    "tasks, copied firewall databases and the Internal CA, and "
    "attempted a policy unload. A public exploit exists; "
    "GreyNoise reports the actor script is purportedly an "
    "adaptation of a Metasploit module. GreyNoise also states a "
    "belief that the actor used LLMs and agentic tooling -- a "
    "belief, not a confirmed fact."
)

HUNT_NOTE = (
    "HUNT: patching does not remove an actor already inside. "
    "Before treating the server as clean, open SmartConsole "
    "Logs & Monitor > Audit Logs and search for logins recorded "
    "as \"Authentication method: application token\" and "
    "\"Authentication method: Password based application "
    "token\" (hunt guidance from Check Point sk185169). Any "
    "application-token login nobody on the operator team can "
    "account for means the server needs forensic triage, not "
    "just a patch."
)

CLUSTER_NOTE = (
    "CLUSTER: the same fixed Jumbo takes also close "
    "CVE-2026-62144, a second management authentication bypass "
    "in the same products. CVE-2026-62144 carries no CISA KEV "
    "listing. Installing the fixed take for the version line "
    "closes both flaws together."
)

REMEDIATION = {
    VERDICT_EXPOSED: (
        "Install the fixed Jumbo Hotfix Accumulator take for the "
        "version line at once (R82.10 Take 36 or later, R82 Take "
        "118 or later, R81.20 Take 158 or later; the exact take "
        "for the checked version is named in the reasons). "
        "Restrict Trusted Clients (GUI clients) to named "
        "administrator addresses -- never Any. Restrict "
        "management access with firewall rules so the management "
        "server is not reachable from the internet. Run the "
        "audit-log hunt in the HUNT note before treating the "
        "server as clean: patching does not remove an actor "
        "already inside. Installing the fixed take also closes "
        "CVE-2026-62144. Re-run the checker after patching."
    ),
    VERDICT_AT_RISK: (
        "Patching is still required: install the fixed Jumbo "
        "Hotfix Accumulator take for the version line (R82.10 "
        "Take 36 or later, R82 Take 118 or later, R81.20 Take "
        "158 or later; the exact take for the checked version is "
        "named in the reasons). One vendor exploitation "
        "condition is not met on the supplied facts, and "
        "conditions change: keep Trusted Clients restricted to "
        "named administrator addresses -- never Any -- and keep "
        "management access restricted by firewall rules so the "
        "management server stays unreachable from the internet. "
        "Run the audit-log hunt in the HUNT note as a "
        "precaution. Installing the fixed take also closes "
        "CVE-2026-62144."
    ),
    VERDICT_AT_RISK_UNCONFIRMED: (
        "Confirm the missing fact named in the reasons, then "
        "re-run the checker. Treat the server as at risk until "
        "the facts settle: an unpatched affected server never "
        "counts as clean on incomplete facts. Patch regardless "
        "-- install the fixed Jumbo Hotfix Accumulator take for "
        "the version line (R82.10 Take 36 or later, R82 Take 118 "
        "or later, R81.20 Take 158 or later; the exact take for "
        "the checked version is named in the reasons). Restrict "
        "Trusted Clients to named administrator addresses -- "
        "never Any -- and restrict management access with "
        "firewall rules so the management server is not "
        "reachable from the internet. Run the audit-log hunt in "
        "the HUNT note as a precaution. Installing the fixed "
        "take also closes CVE-2026-62144."
    ),
    VERDICT_PATCHED: (
        "No action required for CVE-2026-16232 on the checked "
        "instance: the installed Jumbo take meets the fixed take "
        "for the version line, and the same take closes "
        "CVE-2026-62144. Stay on the normal Jumbo cycle. As a "
        "one-time precaution, run the audit-log hunt in the HUNT "
        "note, because patching does not remove an actor already "
        "inside. Keep Trusted Clients restricted to named "
        "administrator addresses -- never Any -- and keep "
        "management access restricted by firewall rules."
    ),
    VERDICT_EOS: (
        "Upgrade required: the version line is end of support "
        "and no Jumbo fix exists for the line. Upgrade the "
        "management server to a supported line (R81.20, R82, or "
        "R82.10) and install the fixed take for the new line "
        "(R81.20 Take 158 or later, R82 Take 118 or later, "
        "R82.10 Take 36 or later). Until the upgrade lands: "
        "restrict Trusted Clients to named administrator "
        "addresses -- never Any -- and restrict management "
        "access with firewall rules so the management server is "
        "not reachable from the internet. Run the audit-log hunt "
        "in the HUNT note, because exploitation of "
        "CVE-2026-16232 is confirmed in the wild and an "
        "end-of-support server has carried the flaw unpatched "
        "the longest. The upgrade also closes CVE-2026-62144."
    ),
    VERDICT_NOT_AFFECTED: (
        "No action required for CVE-2026-16232 on the checked "
        "instance, on the supplied facts. Keep the product and "
        "version record on file; if the instance later takes on "
        "a Security Management Server or Multi-Domain Security "
        "Management role on an affected version, re-run the "
        "checker."
    ),
    VERDICT_UNKNOWN: (
        "Confirm the facts named in the reasons by hand -- "
        "product class, exact version, installed Jumbo take, "
        "internet reachability, and Trusted Clients restriction "
        "-- then re-run the checker. Until the facts settle, "
        "restrict Trusted Clients to named administrator "
        "addresses -- never Any -- and restrict management "
        "access with firewall rules so the management server is "
        "not reachable from the internet, as a precaution. Never "
        "treat an unpatched affected server as clean on "
        "incomplete facts."
    ),
}


# ---------------------------------------------------------------------------
# Fact parsing: products, versions, takes, tri-state inputs
# ---------------------------------------------------------------------------

_PRODUCT_ALIASES = {
    "sms": "sms",
    "security management server": "sms",
    "security management": "sms",
    "management server": "sms",
    "management": "sms",
    "smartconsole": "sms",
    "mds": "mds",
    "multi-domain": "mds",
    "multi-domain security management": "mds",
    "multi-domain security management server": "mds",
    "multi domain": "mds",
    "smart1-cloud": "smart1-cloud",
    "smart-1 cloud": "smart1-cloud",
    "smart1 cloud": "smart1-cloud",
    "smart-1": "smart1-cloud",
    "cloud": "smart1-cloud",
    "other": "other",
    "unknown": "unknown",
    "": "unknown",
}


def normalize_product(value):
    """Normalize a product value to sms / mds / smart1-cloud / other / unknown."""
    if value is None:
        return "unknown"
    text = str(value).strip().lower()
    return _PRODUCT_ALIASES.get(text, "unknown")


_VERSION_RE = re.compile(r"R?(\d{2})(?:\.(\d{1,2}))?", re.IGNORECASE)


def parse_version(raw):
    """
    Parse a Check Point version string.

    Returns a (major, minor) tuple, for example "R82.10" ->
    (82, 10), "R82" -> (82, 0), "R81.20" -> (81, 20), and
    "R77.30" -> (77, 30). Returns None when no version of that
    shape can be found in the supplied text.
    """
    if raw is None:
        return None
    match = _VERSION_RE.search(str(raw).strip())
    if not match:
        return None
    major = int(match.group(1))
    minor = int(match.group(2)) if match.group(2) is not None else 0
    return (major, minor)


def format_version(parsed):
    """Render a parsed version tuple in Check Point spelling."""
    major, minor = parsed
    if minor == 0:
        return "R%d" % major
    return "R%d.%d" % (major, minor)


def classify_version(raw):
    """
    Classify a Check Point version string against the encoded facts.

    Returns one of: supported (a line with a fixed Jumbo take on
    record: R81.20, R82, R82.10), end_of_support (R81.10 or older,
    inside the affected range with no fix), above_range (past
    R82.10 -- no verdict gets guessed), or unknown (unparseable,
    missing, or a version line the sources never named).
    """
    parsed = parse_version(raw)
    if parsed is None:
        return "unknown"
    if parsed in FIXED_TAKES:
        return "supported"
    if parsed <= MAX_END_OF_SUPPORT:
        return "end_of_support"
    if parsed > MAX_AFFECTED:
        return "above_range"
    return "unknown"


def parse_jumbo_take(value):
    """
    Normalize a Jumbo Hotfix Accumulator take to an int or None.

    Accepts integers and strings such as "118", "Take 118", or
    "take_118". Anything else -- empty, "unknown", negative --
    returns None, which the verdict logic treats as an
    unconfirmed patch state, never as patched.
    """
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, float):
        return int(value) if value >= 0 else None
    match = re.search(r"(\d+)", str(value))
    if not match:
        return None
    return int(match.group(1))


_TRUE_WORDS = ("true", "yes", "on", "1", "enabled", "enable", "y")
_FALSE_WORDS = ("false", "no", "off", "0", "disabled", "disable", "n")


def parse_tristate(value):
    """
    Normalize a tri-state fact to True, False, or None (unknown).

    Accepts booleans, numbers, and the usual string spellings.
    Anything unrecognized, empty, or missing returns None, which
    the verdict logic treats as unknown -- never as false.
    """
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    text = str(value).strip().lower()
    if text in _TRUE_WORDS:
        return True
    if text in _FALSE_WORDS:
        return False
    return None


def _tristate_word(value):
    if value is True:
        return "true"
    if value is False:
        return "false"
    return "unknown"


# ---------------------------------------------------------------------------
# Core verdict logic
# ---------------------------------------------------------------------------

def evaluate(name="", product=None, version=None, jumbo_take=None,
             internet_reachable=None, trusted_clients_restricted=None):
    """
    Core verdict logic. Pure function, fully testable offline.

    name: optional instance label from the operator inventory.
    product: sms / mds / smart1-cloud / other / unknown.
    version: Check Point version string, for example R81.20.
    jumbo_take: installed Jumbo Hotfix Accumulator take, an
        integer or unknown.
    internet_reachable: tri-state -- whether the management
        server is reachable from the internet (vendor
        exploitation condition 1).
    trusted_clients_restricted: tri-state -- whether Trusted
        Clients (GUI clients) are restricted to named addresses
        (vendor exploitation condition 2 concerns the absence of
        a restriction).
    """
    product_class = normalize_product(product)
    parsed_version = parse_version(version)
    version_class = classify_version(version)
    take = parse_jumbo_take(jumbo_take)
    internet = parse_tristate(internet_reachable)
    restricted = parse_tristate(trusted_clients_restricted)
    fixed_take = FIXED_TAKES.get(parsed_version) if parsed_version else None

    reasons = []
    hunt_note = ""
    campaign_note = ""
    cluster_note = ""

    if product_class == "smart1-cloud":
        verdict = VERDICT_NOT_AFFECTED
        reasons.append(
            "Smart-1 Cloud is already protected against "
            "CVE-2026-16232, per Check Point sk185169. The flaw "
            "sits in on-premise Security Management Server and "
            "Multi-Domain Security Management Server software."
        )
    elif product_class == "other":
        verdict = VERDICT_NOT_AFFECTED
        reasons.append(
            "The supplied product sits outside the affected "
            "product classes. CVE-2026-16232 affects Check Point "
            "Security Management Server and Multi-Domain Security "
            "Management Server, versions R77.30 through R82.10, "
            "and no other product class on record."
        )
    elif product_class == "unknown":
        verdict = VERDICT_UNKNOWN
        reasons.append(
            "Product supplied as "
            + repr("" if product is None else str(product))
            + " cannot be settled against the affected product "
            "classes (Security Management Server, Multi-Domain "
            "Security Management Server, Smart-1 Cloud). Confirm "
            "the product class by hand."
        )
    elif parsed_version is None:
        verdict = VERDICT_UNKNOWN
        reasons.append(
            "Version supplied as "
            + repr("" if version is None else str(version))
            + " is missing or unparseable, so no version class "
            "can be settled. Confirm the exact version on the "
            "management server by hand."
        )
    elif version_class == "above_range":
        verdict = VERDICT_UNKNOWN
        reasons.append(
            "Version "
            + format_version(parsed_version)
            + " sits past R82.10, the highest affected version on "
            "record. The sources state no verdict for later "
            "versions, so none gets guessed here. Confirm the "
            "version against current Check Point guidance by "
            "hand."
        )
    elif version_class == "unknown":
        verdict = VERDICT_UNKNOWN
        reasons.append(
            "Version "
            + format_version(parsed_version)
            + " is not a version line the sources named: fixed "
            "Jumbo takes are on record for R81.20, R82, and "
            "R82.10 only, and the end-of-support lines run to "
            "R81.10. No verdict gets guessed for an unnamed line."
        )
    elif version_class == "end_of_support":
        verdict = VERDICT_EOS
        cluster_note = CLUSTER_NOTE
        reasons.append(
            "Version "
            + format_version(parsed_version)
            + " sits inside the affected range (R77.30 through "
            "R82.10) on an end-of-support line: R81.10, R81 and "
            "older carry no Jumbo fix for CVE-2026-16232, so no "
            "patch state can clear the instance. Upgrade is the "
            "only route to a fix."
        )
        if internet is True and restricted is False:
            hunt_note = HUNT_NOTE
            campaign_note = CAMPAIGN_NOTE
            reasons.append(
                "Both vendor exploitation conditions are also "
                "met on the supplied facts -- the management "
                "server is reachable from the internet and "
                "Trusted Clients are not restricted -- so treat "
                "the server as exposed in practice until the "
                "upgrade lands, and run the hunt in the HUNT "
                "note now."
            )
    else:  # supported line: patch state decides first
        if take is not None and take >= fixed_take:
            verdict = VERDICT_PATCHED
            hunt_note = HUNT_NOTE
            reasons.append(
                "Version "
                + format_version(parsed_version)
                + " with Jumbo Hotfix Accumulator Take "
                + str(take)
                + " meets the fixed take for the line (Take "
                + str(fixed_take)
                + " or later), per Check Point sk185169."
            )
        else:
            cluster_note = CLUSTER_NOTE
            if take is None:
                reasons.append(
                    "Version "
                    + format_version(parsed_version)
                    + " is an affected line and the installed "
                    "Jumbo take was supplied as unknown. The "
                    "fixed take for the line is Take "
                    + str(fixed_take)
                    + " or later; with the take unconfirmed, the "
                    "patch state cannot be settled and the "
                    "server counts as unpatched. An unpatched "
                    "affected server never counts as clean."
                )
            else:
                reasons.append(
                    "Version "
                    + format_version(parsed_version)
                    + " with Jumbo Hotfix Accumulator Take "
                    + str(take)
                    + " sits below the fixed take for the line "
                    "(Take "
                    + str(fixed_take)
                    + " or later), per Check Point sk185169. The "
                    "SmartConsole login process on the checked "
                    "server still carries the improper "
                    "authentication flaw (CVE-2026-16232, CWE-287; "
                    "NVD CVSS 3.1 9.8, Check Point CVSS 4.0 9.3): "
                    "an unauthenticated remote attacker can "
                    "obtain an application login token and log in "
                    "with full administrator rights."
                )
            if internet is True and restricted is False:
                verdict = VERDICT_EXPOSED
                hunt_note = HUNT_NOTE
                campaign_note = CAMPAIGN_NOTE
                reasons.append(
                    "Both vendor-stated exploitation conditions "
                    "are met on the supplied facts: the "
                    "management server is reachable from the "
                    "internet, and Trusted Clients (GUI clients) "
                    "are not restricted. Exploitation of "
                    "CVE-2026-16232 is confirmed in the wild "
                    "(CISA KEV, Jul 22, 2026), and the GT13 "
                    "campaign built on the flaw is assessed "
                    "ongoing."
                )
            elif internet is False or restricted is True:
                verdict = VERDICT_AT_RISK
                hunt_note = HUNT_NOTE
                blockers = []
                if internet is False:
                    blockers.append(
                        "the management server is not reachable "
                        "from the internet"
                    )
                if restricted is True:
                    blockers.append(
                        "Trusted Clients are restricted"
                    )
                reasons.append(
                    "The server is unpatched and affected, but "
                    "the vendor exploitation conditions are not "
                    "both met on the supplied facts: "
                    + "; ".join(blockers)
                    + ". The verdict is AT RISK, not clean: "
                    "conditions change, and the flaw stays in "
                    "place until the fixed take lands."
                )
                missing = []
                if internet is None:
                    missing.append("internet reachability")
                if restricted is None:
                    missing.append("Trusted Clients restriction")
                if missing:
                    reasons.append(
                        "One fact was supplied as unknown ("
                        + " and ".join(missing)
                        + "); the unmet condition above already "
                        "settles the verdict, and the unknown "
                        "fact still needs confirmation for the "
                        "record."
                    )
            else:
                verdict = VERDICT_AT_RISK_UNCONFIRMED
                hunt_note = HUNT_NOTE
                missing = []
                if internet is None:
                    missing.append(
                        "internet reachability "
                        "(internet_reachable unknown)"
                    )
                if restricted is None:
                    missing.append(
                        "Trusted Clients restriction "
                        "(trusted_clients_restricted unknown)"
                    )
                reasons.append(
                    "The server is unpatched and affected, and "
                    "the vendor exploitation conditions cannot "
                    "be settled because "
                    + " and ".join(missing)
                    + ". With a condition unconfirmed, exposure "
                    "can neither be confirmed nor ruled out, so "
                    "the verdict is AT RISK — NEEDS "
                    "CONFIRMATION. An unpatched affected server "
                    "never counts as clean on incomplete facts."
                )

    return {
        "name": str(name or ""),
        "cve": CVE_MAIN,
        "cluster": [CVE_MAIN, CVE_CLUSTER],
        "product_input": "" if product is None else str(product),
        "product": product_class,
        "version_input": "" if version is None else str(version),
        "version_class": version_class,
        "jumbo_take_input": "" if jumbo_take is None else str(jumbo_take),
        "jumbo_take": take,
        "fixed_take": fixed_take,
        "internet_reachable": _tristate_word(internet),
        "trusted_clients_restricted": _tristate_word(restricted),
        "verdict": verdict,
        "reasons": reasons,
        "hunt_note": hunt_note,
        "campaign_note": campaign_note,
        "cluster_note": cluster_note,
        "remediation": REMEDIATION[verdict],
        "status_note": STATUS_NOTE,
    }


# ---------------------------------------------------------------------------
# Inventory loading: JSON or CSV files supplied by the operator
# ---------------------------------------------------------------------------

_KEY_ALIASES = {
    "name": ("name", "instance", "host", "label"),
    "product": ("product", "product_class", "type"),
    "version": ("version", "cp_version", "management_version"),
    "jumbo_take": ("jumbo_take", "jumbo", "take", "hotfix_take"),
    "internet_reachable": (
        "internet_reachable", "internet", "reachable_from_internet",
    ),
    "trusted_clients_restricted": (
        "trusted_clients_restricted", "trusted_clients",
        "gui_clients_restricted", "trusted_clients_restriction",
    ),
}


def _pick(row, field):
    """Read a field from an inventory row through the alias table."""
    lowered = {str(key).strip().lower(): value for key, value in row.items()}
    for alias in _KEY_ALIASES[field]:
        if alias in lowered and lowered[alias] not in (None, ""):
            return lowered[alias]
    return None


def normalize_instance(row, index=0):
    """Turn one raw inventory row into evaluate() arguments."""
    if not isinstance(row, dict):
        raise ValueError(
            "Inventory entry %d is not an object: %r" % (index, row)
        )
    name = _pick(row, "name")
    return {
        "name": "" if name is None else str(name),
        "product": _pick(row, "product"),
        "version": _pick(row, "version"),
        "jumbo_take": _pick(row, "jumbo_take"),
        "internet_reachable": _pick(row, "internet_reachable"),
        "trusted_clients_restricted": _pick(
            row, "trusted_clients_restricted"
        ),
    }


def load_inventory_text(text):
    """Parse inventory text as JSON first, then as CSV."""
    stripped = text.strip()
    if not stripped:
        raise ValueError("Inventory file is empty.")
    if stripped.startswith("{") or stripped.startswith("["):
        data = json.loads(stripped)
        if isinstance(data, dict):
            rows = data.get("instances")
            if rows is None:
                rows = [data]
        else:
            rows = data
        if not isinstance(rows, list):
            raise ValueError("JSON inventory must be a list of instances.")
        return [normalize_instance(row, i) for i, row in enumerate(rows)]
    reader = csv.DictReader(stripped.splitlines())
    if reader.fieldnames is None:
        raise ValueError("CSV inventory has no header row.")
    return [
        normalize_instance(row, i) for i, row in enumerate(reader)
    ]


def load_inventory_file(path):
    with open(path, "r", encoding="utf-8") as handle:
        return load_inventory_text(handle.read())


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def print_human(result):
    print("Instance: " + (result["name"] or "unnamed"))
    print(
        "CVE: " + result["cve"]
        + " (Check Point SmartConsole authentication bypass)"
    )
    print("Cluster: " + ", ".join(result["cluster"]))
    print("Product checked: " + (result["product_input"] or "not supplied"))
    print("Product class: " + result["product"])
    print("Version checked: " + (result["version_input"] or "not supplied"))
    print("Version class: " + result["version_class"])
    print(
        "Jumbo take checked: "
        + (result["jumbo_take_input"] or "not supplied")
    )
    if result["fixed_take"] is not None:
        print("Fixed take for the line: %d" % result["fixed_take"])
    print("Internet reachable: " + result["internet_reachable"])
    print(
        "Trusted Clients restricted: "
        + result["trusted_clients_restricted"]
    )
    print("VERDICT: " + result["verdict"])
    for reason in result["reasons"]:
        print("Reason: " + reason)
    if result["hunt_note"]:
        print(result["hunt_note"])
    if result["campaign_note"]:
        print(result["campaign_note"])
    if result["cluster_note"]:
        print(result["cluster_note"])
    print("Remediation: " + result["remediation"])
    print(result["status_note"])


def print_summary(results):
    counts = {}
    for result in results:
        counts[result["verdict"]] = counts.get(result["verdict"], 0) + 1
    print("=" * 60)
    print("Summary: %d instance(s) checked." % len(results))
    for verdict in (
        VERDICT_EXPOSED,
        VERDICT_AT_RISK,
        VERDICT_AT_RISK_UNCONFIRMED,
        VERDICT_PATCHED,
        VERDICT_EOS,
        VERDICT_NOT_AFFECTED,
        VERDICT_UNKNOWN,
    ):
        if counts.get(verdict):
            print("  %s: %d" % (verdict, counts[verdict]))


def build_parser():
    parser = argparse.ArgumentParser(
        description=(
            "Check Point SmartConsole exposure checker for "
            "CVE-2026-16232 (the GreyNoise GT13 campaign lever), "
            "with cluster partner CVE-2026-62144. Local-only: no "
            "network calls, no probing. Single-instance mode "
            "takes facts from flags; inventory mode reads an "
            "operator-supplied JSON or CSV file."
        )
    )
    parser.add_argument(
        "--product",
        dest="product",
        default=None,
        help=(
            "Product class: sms, mds, smart1-cloud, other, "
            "unknown."
        ),
    )
    parser.add_argument(
        "--version",
        dest="version",
        default=None,
        help="Check Point version, for example R81.20 or R82.10.",
    )
    parser.add_argument(
        "--jumbo-take",
        dest="jumbo_take",
        default=None,
        help="Installed Jumbo Hotfix Accumulator take, or unknown.",
    )
    parser.add_argument(
        "--internet-reachable",
        dest="internet_reachable",
        default=None,
        choices=("true", "false", "unknown"),
        help="Whether the management server is reachable from the internet.",
    )
    parser.add_argument(
        "--trusted-clients-restricted",
        dest="trusted_clients_restricted",
        default=None,
        choices=("true", "false", "unknown"),
        help=(
            "Whether Trusted Clients (GUI clients) are restricted "
            "to named addresses."
        ),
    )
    parser.add_argument(
        "--name",
        dest="name",
        default="",
        help="Instance label for single-instance mode.",
    )
    parser.add_argument(
        "--inventory",
        dest="inventory",
        default=None,
        help="Path to an operator-supplied JSON or CSV inventory file.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit results as JSON.",
    )
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    results = []

    try:
        if args.inventory:
            instances = load_inventory_file(args.inventory)
            for instance in instances:
                results.append(evaluate(**instance))
        elif (
            args.product is not None
            or args.version is not None
            or args.jumbo_take is not None
        ):
            results.append(
                evaluate(
                    name=args.name,
                    product=args.product,
                    version=args.version,
                    jumbo_take=args.jumbo_take,
                    internet_reachable=args.internet_reachable,
                    trusted_clients_restricted=(
                        args.trusted_clients_restricted
                    ),
                )
            )
        else:
            build_parser().print_help(sys.stderr)
            print(
                "\nSupply --product, --version and/or --jumbo-take "
                "for a single instance, or --inventory for a file.",
                file=sys.stderr,
            )
            return 2
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print("Error: %s" % exc, file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for index, result in enumerate(results):
            if index:
                print("-" * 60)
            print_human(result)
        if len(results) > 1:
            print_summary(results)

    if any(item["verdict"] == VERDICT_EXPOSED for item in results):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

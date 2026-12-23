# GT13 Check Point Check, an OVIA original

Check Check Point SmartConsole and management servers against CVE-2026-16232, the GT13 campaign authentication bypass, and partner CVE-2026-62144.

Sample output, single-instance mode on an exposed instance:

```text
Instance: hq-sms-01
CVE: CVE-2026-16232 (Check Point SmartConsole authentication bypass)
VERDICT: EXPOSED
HUNT: patching does not remove an actor already inside. Before
treating the server as clean, open SmartConsole Logs & Monitor >
Audit Logs and search for logins recorded as "Authentication
method: application token" ...
```

Run it: `python3 gt13_checkpoint_check.py --product sms --version R81.20 --jumbo-take 100 --internet-reachable true --trusted-clients-restricted false --name hq-sms-01`

## OVIA Inc Studio Lab

OVIA is a studio and a lab that designs, builds and runs technology for anyone, in any domain: systems that answer, learn, create, immerse, secure and last, all of it managed end to end.

This repository carries the Check Point SmartConsole checker, built by OVIA from the CVE watch: a local, offline checker for CVE-2026-16232, the SmartConsole authentication bypass scored 9.8 by NVD, with cluster partner CVE-2026-62144. Verdicts come only from facts the operator supplies, and nothing supplied to the checker leaves the machine.

This checker is the free front door. Licensed estate coverage, with updated builds and triage across a full estate, is the paid layer behind it.

## Story

CVE-2026-16232 is the lever of the GreyNoise GT13 campaign: an application token accepted where a password belongs, against the management console that guards the firewall estate. A flaw that central deserves a checker that asks the estate quietly, from the inside, with no probing and no network calls, and that is the shape built here.

# Check Point SmartConsole Checker — CVE-2026-16232 (GT13)

A local, offline checker for the Check Point SmartConsole
authentication bypass, CVE-2026-16232 (NVD CVSS 3.1 **9.8**;
Check Point CVSS 4.0 **9.3**), the lever of the GreyNoise GT13
campaign, with cluster partner CVE-2026-62144. Python 3,
standard library only.

**Local-only by design.** Cyber tools run on the operator's own
estate, and the checker makes no network calls of any kind: no
probing, no fetching, no scanning. Verdicts come only from facts
the operator supplies — command-line flags for one instance, or
an operator-supplied JSON/CSV inventory file. Nothing supplied
to the checker leaves the machine.

## The flaw

### CVE-2026-16232 — an application token instead of a password (9.8)

- Advisory: Check Point sk185169 and the Check Point security
  advisory of July 22, 2026; weakness CWE-287 (improper
  authentication)
- Detail: a flaw in the SmartConsole login process lets an
  unauthenticated remote attacker obtain an application login
  token and log in through SmartConsole with full administrator
  rights, then change security policy and configuration.
- Affected products: Check Point **Security Management Server**
  and **Multi-Domain Security Management Server (MDS)**,
  versions **R77.30 through R82.10**. Smart-1 Cloud is already
  protected, per Check Point.
- Vendor-stated exploitation conditions, both required: (1) the
  management server is reachable from the internet, and (2)
  Trusted Clients (GUI clients) are not restricted.
- Exploitation status, stated plainly: exploitation in the wild
  is **confirmed**. CISA added the CVE to the Known Exploited
  Vulnerabilities catalog on July 22, 2026, with a federal due
  date of July 25, 2026 and forensic triage flagged.

### The GT13 campaign (GreyNoise, November 23, 2026)

GreyNoise reports that an actor tracked as GT13 compromised 24
Security Management Servers at 22 organisations in 17
countries, with confirmed activity from October 17 to November
2, 2026, and the campaign assessed ongoing. The actor ran 100+
management tasks, copied firewall databases and the Internal
CA, and attempted a policy unload. A public exploit exists;
GreyNoise reports the actor script is purportedly an adaptation
of a Metasploit module. GreyNoise also states a belief that the
actor used LLMs and agentic tooling — a belief, and reports
from the checker label the point as a belief wherever the
campaign comes up.

### Cluster partner — CVE-2026-62144

The same Jumbo Hotfix Accumulator takes that fix
CVE-2026-16232 also fix CVE-2026-62144, a second management
authentication bypass in the same products. CVE-2026-62144
carries no CISA KEV listing. Affected verdicts from the checker
carry a cluster note, and installing the fixed take closes both
flaws together.

### Fixed takes

| Version line | Fixed in Jumbo Hotfix Accumulator |
|---|---|
| R82.10 | Take 36 and later |
| R82 | Take 118 and later |
| R81.20 | Take 158 and later |

R81.10, R81 and older are end of support: no fix exists on those
lines, and upgrade is the only route.

### Hunt guidance (sk185169)

Patching does not remove an actor already inside. Before
treating a server as clean, open SmartConsole Logs & Monitor >
Audit Logs and search for logins recorded as "Authentication
method: application token" and "Authentication method:
Password based application token". EXPOSED and AT RISK verdicts
from the checker carry the hunt note in full.

## Usage

Single-instance mode — facts from flags:

```bash
python3 gt13_checkpoint_check.py --product sms --version R81.20 --jumbo-take 100 --internet-reachable true --trusted-clients-restricted false --name hq-sms-01
python3 gt13_checkpoint_check.py --product sms --version R82 --jumbo-take 118
python3 gt13_checkpoint_check.py --product smart1-cloud
```

Flags: `--product` (`sms` / `mds` / `smart1-cloud` / `other` /
`unknown`; full product names also parse), `--version` (Check
Point version, for example `R81.20`), `--jumbo-take` (installed
Jumbo Hotfix Accumulator take, or `unknown`), 
`--internet-reachable` (`true` / `false` / `unknown`),
`--trusted-clients-restricted` (`true` / `false` / `unknown` —
whether Trusted Clients are restricted to named addresses),
`--name` (instance label), `--json` (machine-readable output).

Inventory mode — a JSON or CSV file the operator supplies:

```bash
python3 gt13_checkpoint_check.py --inventory samples/exposed-inventory.json
python3 gt13_checkpoint_check.py --inventory samples/exposed-inventory.csv
python3 gt13_checkpoint_check.py --inventory samples/patched-restricted-inventory.json
```

JSON form is a list of instance objects, or an object with an
`instances` list. CSV form takes a header row. Recognised keys:
`name`, `product`, `version`, `jumbo_take` (alias `take`),
`internet_reachable` (alias `internet`),
`trusted_clients_restricted` (alias `trusted_clients`).
Tri-state values accept booleans and the usual spellings
(`true/yes/enabled`, `false/no/disabled`, `unknown`); anything
unrecognized counts as unknown, never as false.

Exit codes: `1` when any checked instance returns EXPOSED, `0`
when none does, `2` on a usage or input error.

Sample output, single-instance mode on an exposed instance:

```text
Instance: hq-sms-01
CVE: CVE-2026-16232 (Check Point SmartConsole authentication bypass)
VERDICT: EXPOSED
HUNT: patching does not remove an actor already inside. Before
treating the server as clean, open SmartConsole Logs & Monitor >
Audit Logs and search for logins recorded as "Authentication
method: application token" ...
```

## Verdicts

Version classes encoded in the checker:

- **Supported** — R81.20, R82, R82.10, the lines with a fixed
  Jumbo take on record. Patch state turns on the take for the
  exact line: takes compare per line, never globally (Take 118
  patches R82 and sits far below the R81.20 fix at Take 158).
- **End of support** — R81.10 and older, inside the affected
  range with no fix.
- **Above range** — past R82.10. No verdict gets guessed for
  later versions; the result is UNKNOWN-NEEDS-MANUAL-CHECK.
- **Unknown** — unparseable or missing versions, and version
  lines the sources never named.

| Product / version state | Conditions | Verdict |
|---|---|---|
| Supported line, take at or past the fixed take | any | PATCHED |
| Supported line, take below the fixed take, or take unknown | internet reachable true AND Trusted Clients restricted false | EXPOSED, with HUNT note and GT13 campaign context |
| Supported line, take below the fixed take, or take unknown | internet reachable false OR Trusted Clients restricted true | AT RISK — VENDOR CONDITIONS NOT BOTH MET |
| Supported line, take below the fixed take, or take unknown | either condition unknown, no condition definitively unmet | AT RISK — NEEDS CONFIRMATION, naming the missing fact |
| R81.10, R81, R80.x, R77.30 or older | any | END OF SUPPORT — UPGRADE REQUIRED |
| Smart-1 Cloud | any | NOT AFFECTED (protected per vendor) |
| Product other | any | NOT AFFECTED (outside the affected product classes) |
| Product unknown, version missing or unparseable, version past R82.10 | any | UNKNOWN-NEEDS-MANUAL-CHECK |

Rules the matrix rests on:

- A take supplied as unknown counts as unpatched. The patch
  state cannot be settled, and an unpatched affected server
  never counts as clean.
- An unknown condition fact never settles a verdict either.
  When one condition is definitively unmet, the verdict is
  AT RISK — VENDOR CONDITIONS NOT BOTH MET and the output still
  names the unknown fact; when no condition is definitively
  unmet and at least one is unknown, the verdict is AT RISK —
  NEEDS CONFIRMATION.
- An end-of-support server with both conditions met keeps the
  END OF SUPPORT verdict and gains the HUNT note and campaign
  context, with reasons directing treatment as exposed in
  practice until the upgrade lands.

Remediation attached to each verdict:

- **EXPOSED** — install the fixed Jumbo take for the version
  line at once (the exact take is named in the reasons);
  restrict Trusted Clients to named administrator addresses,
  never Any; restrict management access with firewall rules so
  the server is not reachable from the internet; run the
  audit-log hunt before treating the server as clean.
- **AT RISK (both variants)** — patching is still required on
  the same terms; keep Trusted Clients restricted and
  management access firewalled; confirm any missing fact and
  re-run; run the audit-log hunt as a precaution.
- **PATCHED** — no action for the flaw; stay on the normal
  Jumbo cycle; run the audit-log hunt once as a precaution,
  because patching does not remove an actor already inside.
- **END OF SUPPORT — UPGRADE REQUIRED** — upgrade to a
  supported line and install the fixed take for the new line;
  restrict Trusted Clients and firewall management access
  until the upgrade lands; run the audit-log hunt.
- **NOT AFFECTED** — no action on the supplied facts; keep the
  product and version record on file and re-run if the
  instance takes on a management role.
- **UNKNOWN-NEEDS-MANUAL-CHECK** — confirm product class,
  exact version, installed take, internet reachability, and
  Trusted Clients restriction by hand, then re-run; restrict
  Trusted Clients and firewall management access as a
  precaution until the facts settle.

## Limits

- **Supplied facts only.** The checker never probes a running
  management server. A verdict is exactly as good as the
  product, version, take, and condition facts supplied; a wrong
  fact produces a wrong verdict with no way for the checker to
  catch the error.
- **Conditions are a point in time.** The vendor exploitation
  conditions describe the supplied facts at check time. A
  server firewalled today and exposed tomorrow changes state
  without any change to the flaw; AT RISK verdicts say so.
- **Take comparison is per line and floor-only.** A take at or
  past the fixed take for the exact version line counts as
  patched. Takes on one line say nothing about another line,
  and no statement is encoded about regression or take quality
  beyond the vendor fix floor.
- **Versions past R82.10 get no guessed verdict.** Later
  versions return UNKNOWN-NEEDS-MANUAL-CHECK until vendor
  guidance for those versions is encoded from a source.
- **Smart-1 Cloud rests on the vendor statement.** The
  NOT AFFECTED verdict for Smart-1 Cloud encodes the Check
  Point statement that the service is already protected; the
  checker cannot verify a cloud tenant from supplied facts.
- **The GT13 belief stays a belief.** Campaign reporting from
  GreyNoise includes a stated belief about LLM and agentic
  tooling use by the actor. No output from the checker upgrades
  the belief to a fact.

## Tests

Offline unit tests cover the full verdict matrix (patched at
and above the fixed take on each line; one take below the fix
on each line; per-line take comparison; exposed with take known
and unknown; AT RISK on each blocked condition; NEEDS
CONFIRMATION for each unknown-fact combination; end-of-support
lines including the both-conditions-met case; Smart-1 Cloud,
other, and unknown products; above-range and unnamed versions),
version and take parsing, product and tri-state normalization,
inventory mode in JSON and CSV against both sample files, CLI
exit codes, and a guard test confirming no network or subprocess
module appears in the checker source:

```bash
python3 -m unittest test_gt13_checkpoint_check -v
```

## Sources

- Check Point support — sk185169 (CVE-2026-16232): https://support.checkpoint.com/results/sk/sk185169
- Check Point — security advisory blog, July 22, 2026: https://blog.checkpoint.com/security/security-advisory-action-required-active-exploitation-of-check-point-smartconsole-authentication-bypass-cve-2026-16232/
- NVD — CVE-2026-16232: https://nvd.nist.gov/vuln/detail/CVE-2026-16232
- CISA — Known Exploited Vulnerabilities catalog (CVE-2026-16232, added July 22, 2026): https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- GreyNoise — GT13 investigation (Check Point Security Management Server intrusion campaign), November 23, 2026: https://www.greynoise.io/blog/check-point-security-management-servers-intrusion-campaign

Got questions?

## The checker fleet

Twelve single-purpose checkers, each one free to run and read, each one the front door of a managed OVIA review:

- [agent-skill-vet](https://github.com/Oviainc/agent-skill-vet-ovia-inc): vet an agent skill before install, without running it.
- [java4shell-check](https://github.com/Oviainc/java4shell-check-ovia-inc): find Log4Shell exposure in Java estates.
- [sam-mcp-check](https://github.com/Oviainc/sam-mcp-check-ovia-inc): check an MCP server configuration before it is trusted.
- [fuxa-check](https://github.com/Oviainc/fuxa-check-ovia-inc): check a FUXA SCADA deployment for exposed surfaces.
- [gt13-checkpoint-check](https://github.com/Oviainc/gt13-checkpoint-check-ovia-inc): check Check Point gateway posture.
- [nfs2root-check](https://github.com/Oviainc/nfs2root-check-ovia-inc): find NFS exports that hand out root.
- [checkout-skimmer-scan](https://github.com/Oviainc/checkout-skimmer-scan-ovia-inc): scan a checkout page for skimmer injections.
- [cicd-posture-check](https://github.com/Oviainc/cicd-posture-check-ovia-inc): check CI/CD pipeline posture.
- [pqc-inventory-check](https://github.com/Oviainc/pqc-inventory-check-ovia-inc): inventory cryptography for the post-quantum move.
- [router-exposure-check](https://github.com/Oviainc/router-exposure-check-ovia-inc): check router exposure from the outside.
- [netscaler-check](https://github.com/Oviainc/netscaler-check-ovia-inc): check NetScaler posture against current advisories.
- [estate-posture-check](https://github.com/Oviainc/estate-posture-check-ovia-inc): score a whole estate security posture from an operator-supplied inventory.

Licensing: Free to run and read. Anyone may download, run and read this checker, including inside a company, at no charge. Redistribution, resale, hosting as a service, and embedding in a paid product need a written OVIA licence. Licensed estate coverage, updated builds and triage across a full estate are paid. Copyright OVIA. All other rights reserved.

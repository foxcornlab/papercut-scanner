#!/usr/bin/env python3
"""Detection-only triage for the PaperCut NG/MF December 2026 bulletins.

Grades the seven CVEs fixed in 26.0.8 / 25.0.15 (28 Dec 2026, targeted
exploitation confirmed by the vendor) per CVE and per product, plus the
distinct 10 Dec flaw CVE-2026-94182, which needs config changes on top of
its fixed version. Never requests a Release Station token, never enumerates
users, never touches a chain endpoint: operator version plus posture, an
optional single plain GET of the exact URL given, and a local log hunt.
"""
import argparse
import json
import re
import sys
import urllib.error
import urllib.request

# cve, products, cvss4, summary, precondition key (or None)
CVES = [
    ("CVE-2026-160619", ("mf",), 9.2,
     "MF device integration deserializes untrusted Java data (CWE-502), "
     "code execution as the Application Server; no login, but a crafted "
     "file must be placed in a sensitive location", "device_integration"),
    ("CVE-2026-160620", ("ng", "mf"), 9.2,
     "access rights taken from a normalized username (CWE-176), a "
     "registered name that normalizes to an administrator's grants admin",
     None),
    ("CVE-2026-160621", ("mf",), 7.5,
     "legacy card-number conversion scripts on installs upgraded from "
     "before 22.1.1 could run without explicit allowlisting (CWE-453)",
     "legacy_card_scripts"),
    ("CVE-2026-160616", ("ng", "mf"), 7.1,
     "external API let an authenticated non-privileged user modify "
     "restricted config and remove security controls (CWE-1220)", None),
    ("CVE-2026-160617", ("mf",), 7.1,
     "incomplete external API deny list could expose sensitive config "
     "values to an authenticated user on an allowed address (CWE-184)",
     None),
    ("CVE-2026-150054", ("ng", "mf"), 6.3,
     "weak Release Station token generation (CWE-341), unauthenticated "
     "token obtainable; distinct from CVE-2026-94182, graded separately",
     "release_station"),
    ("CVE-2026-160618", ("mf",), 5.9,
     "scan-to-folder destination validation (CWE-73), privileged "
     "attacker file write", "scan_to_folder"),
]
COMPANION = ("CVE-2026-94182", ("ng", "mf"), 9.3,
             "10 Dec bulletin: unauthenticated Release Station XML-RPC "
             "token theft where auth.release-station.allowed-addresses "
             "is still the default * (CWE-1390); no exploitation known "
             "to PaperCut, public PoC reported")
UNAFFECTED = ("hive", "pocket", "mobility-print", "print-deploy")
LOG_MARKERS = [
    'created a new scan action: "Scan to Archive"',
    'server "pcsite" (pcsite.local)',
    "New internal user account created via card self-registration",
    "89.124.117.240",
]
FIXED_DEC28 = {26: (26, 0, 8), 25: (25, 0, 15)}
FIXED_DEC10 = {26: (26, 0, 7), 25: (25, 0, 14)}


def parse_version(text):
    if not text:
        return None
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", str(text))
    if not m:
        return None
    return tuple(int(g) if g else 0 for g in m.groups())


def version_state(version, fixed_map):
    """Return 'fixed', 'vulnerable' or 'no-fix' for a branch map."""
    major = version[0]
    if major >= 26:
        return "fixed" if version >= fixed_map[26] else "vulnerable"
    if major == 25:
        return "fixed" if version >= fixed_map[25] else "vulnerable"
    return "no-fix"


def grade_one(cve, products, precondition, product, state, posture):
    if product in UNAFFECTED:
        return "NOT_AFFECTED", "product not affected by this bulletin"
    if product != "unknown" and product not in products:
        return "NOT_AFFECTED", f"{cve} is {'/'.join(p.upper() for p in products)} only"
    if state == "fixed":
        return "PATCHED", "fixed version installed"
    # vulnerable or no-fix branch
    if product == "unknown" and products == ("mf",):
        return "POSSIBLE", "MF-only flaw; product not stated, confirm NG vs MF"
    if precondition:
        val = posture.get(precondition, "unknown")
        if val == "no":
            return "NOT_EXPOSED", f"precondition absent ({precondition}=no); not patched"
        if val == "unknown":
            return "POSSIBLE", f"affected version; precondition unconfirmed ({precondition})"
    note = "affected version"
    if state == "no-fix":
        note = "24.x or earlier gets no backport; move to 26.0.8"
    return "VULNERABLE", note


def grade_companion(product, version, posture):
    cve, products, _cvss, _summary = COMPANION
    if product in UNAFFECTED:
        return "NOT_AFFECTED", "product not affected by this bulletin"
    state = version_state(version, FIXED_DEC10)
    addresses = posture.get("release_station_addresses", "unknown")
    legacy = posture.get("legacy_auth", "unknown")
    if state != "fixed":
        if addresses == "restricted":
            return "MITIGATED", ("address restriction is the interim mitigation; "
                                 "upgrade to 26.0.7+/25.0.14+ still required")
        if addresses == "wildcard":
            return "VULNERABLE", "allowed-addresses still * on an affected version"
        return "POSSIBLE", ("affected version; allowed-addresses unconfirmed "
                            "(default is *, and no Release Stations still counts)")
    # fixed version: the two config changes are still required
    if addresses == "wildcard" or legacy == "enabled":
        return "REVIEW_REQUIRED", ("fixed version but Release Station config "
                                   "changes not applied (restrict "
                                   "allowed-addresses, legacy-authentication=N)")
    if addresses == "restricted" and legacy == "disabled":
        return "PATCHED", "fixed version plus both config changes applied"
    return "REVIEW_REQUIRED", ("fixed version; Release Station config "
                               "unconfirmed, never grade clean on version alone")


def assess(version_text, product="unknown", posture=None):
    posture = posture or {}
    product = (product or "unknown").lower()
    version = parse_version(version_text)
    if version is None:
        return {"verdict": "UNKNOWN", "version": version_text,
                "product": product, "findings": [],
                "notes": ["could not parse version; read it from About > Version info"]}
    if product in UNAFFECTED:
        return {"verdict": "NOT_AFFECTED", "version": version_text,
                "product": product, "findings": [],
                "notes": ["Hive, Pocket, Mobility Print and Print Deploy are "
                          "not affected by the Dec 2026 NG/MF bulletins"]}
    state28 = version_state(version, FIXED_DEC28)
    findings = []
    for cve, products, cvss, summary, pre in CVES:
        verdict, note = grade_one(cve, products, pre, product, state28, posture)
        findings.append({"cve": cve, "cvss": cvss, "verdict": verdict,
                         "summary": summary, "note": note})
    cverdict, cnote = grade_companion(product, version, posture)
    findings.append({"cve": COMPANION[0], "cvss": COMPANION[2],
                     "verdict": cverdict, "summary": COMPANION[3],
                     "note": cnote})
    notes = []
    if version in ((26, 0, 7), (25, 0, 14)):
        notes.append("26.0.7 / 25.0.14 is the 10 Dec build and does NOT "
                     "contain the 28 Dec fixes")
    if version[0] <= 24:
        notes.append("24.x and earlier: no backport, move to 26.0.8 and "
                     "keep the server off the internet until then")
    # 25.0.15 Linux/macOS Print Provider trap
    print_provider_gap = (
        version[0] == 25 and state28 == "fixed"
        and posture.get("os") in ("linux", "macos")
        and posture.get("print_provider", "unknown") != "no")
    if print_provider_gap:
        notes.append("25.0.15 does not include the Linux/macOS Print "
                     "Provider fixes from the 10 Dec bulletin; PaperCut "
                     "recommends 26.0.8 there")
    verdicts = [f["verdict"] for f in findings]
    if "VULNERABLE" in verdicts:
        verdict = "MITIGATED" if posture.get("blocked") == "yes" else "VULNERABLE"
        if verdict == "MITIGATED":
            notes.append("inbound internet blocked is mitigation, never a "
                         "patch; internal reach still counts")
        if posture.get("internet") == "yes":
            notes.append("internet-reachable (direct, reverse proxy, load "
                         "balancer or port forward all count): targeted "
                         "exploitation confirmed, patch first, check IoCs")
    elif "POSSIBLE" in verdicts:
        verdict = "POSSIBLE"
    elif print_provider_gap or "REVIEW_REQUIRED" in verdicts:
        verdict = "REVIEW_REQUIRED"
    elif "MITIGATED" in verdicts and state28 != "fixed":
        verdict = "MITIGATED"
    elif state28 == "fixed":
        if posture.get("review") == "done":
            verdict = "PATCHED"
        else:
            verdict = "PATCHED_REVIEW_REQUIRED"
            notes.append("patched version without an IoC check: upgrading "
                         "does not remove an attacker, check every server "
                         "including upgraded ones")
    else:
        verdict = "UNKNOWN"
    return {"verdict": verdict, "version": version_text, "product": product,
            "findings": findings, "notes": notes}


def hunt_logs(path):
    hits = []
    with open(path, "r", errors="replace") as fh:
        for lineno, line in enumerate(fh, 1):
            for marker in LOG_MARKERS:
                if marker in line:
                    hits.append({"line": lineno, "marker": marker,
                                 "text": line.strip()[:200]})
    return hits


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def probe(url):
    """One plain GET of the exact URL given. No token, no login, no chain."""
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, method="GET",
                                 headers={"User-Agent": "papercut-scanner"})
    try:
        with opener.open(req, timeout=10) as resp:
            body = resp.read(65536).decode("utf-8", "replace")
            status, server = resp.status, resp.headers.get("Server", "")
    except urllib.error.HTTPError as exc:
        body = exc.read(65536).decode("utf-8", "replace")
        status, server = exc.code, exc.headers.get("Server", "") if exc.headers else ""
    return {"url": url, "status": status, "server": server,
            "papercut_marker": "papercut" in body.lower(),
            "note": "presence only; grade from the version in About > "
                    "Version info, not from this probe"}


EXIT = {"PATCHED": 0, "NOT_AFFECTED": 0, "VULNERABLE": 1}


def exit_code(verdict):
    return EXIT.get(verdict, 2)


def render(result):
    lines = [f"verdict: {result['verdict']}  version: {result['version']}  "
             f"product: {result['product']}"]
    for f in result["findings"]:
        lines.append(f"  {f['cve']}  CVSS4 {f['cvss']}  {f['verdict']}  {f['note']}")
    for note in result["notes"]:
        lines.append(f"  note: {note}")
    return "\n".join(lines)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--version")
    p.add_argument("--product", default="unknown",
                   choices=["ng", "mf", "unknown"] + list(UNAFFECTED))
    p.add_argument("--os", default="unknown",
                   choices=["windows", "linux", "macos", "unknown"])
    p.add_argument("--internet", default="unknown", choices=["yes", "no", "unknown"])
    p.add_argument("--blocked", default="unknown", choices=["yes", "no", "unknown"])
    p.add_argument("--print-provider", default="unknown", choices=["yes", "no", "unknown"])
    p.add_argument("--device-integration", default="unknown", choices=["yes", "no", "unknown"])
    p.add_argument("--legacy-card-scripts", default="unknown", choices=["yes", "no", "unknown"])
    p.add_argument("--release-station", default="unknown", choices=["yes", "no", "unknown"])
    p.add_argument("--scan-to-folder", default="unknown", choices=["yes", "no", "unknown"])
    p.add_argument("--release-station-addresses", default="unknown",
                   choices=["wildcard", "restricted", "unknown"])
    p.add_argument("--legacy-auth", default="unknown",
                   choices=["enabled", "disabled", "unknown"])
    p.add_argument("--review", default="unknown", choices=["done", "not-done", "unknown"])
    p.add_argument("--url")
    p.add_argument("--logs")
    p.add_argument("--inventory-json")
    p.add_argument("--list", action="store_true")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    if args.list:
        for cve, products, cvss, summary, _pre in CVES:
            print(f"{cve}  CVSS4 {cvss}  {'/'.join(x.upper() for x in products)}  {summary}")
        print(f"{COMPANION[0]}  CVSS4 {COMPANION[2]}  NG/MF  {COMPANION[3]}")
        print("fixed: 26.0.8 / 25.0.15 (28 Dec seven); 26.0.7 / 25.0.14 "
              "plus config (10 Dec companion); 24.x and earlier no fix")
        return 0

    if args.inventory_json:
        with open(args.inventory_json) as fh:
            fleet = json.load(fh)
        results = []
        worst = 0
        for host in fleet:
            posture = {k: host[k] for k in
                       ("os", "internet", "blocked", "print_provider",
                        "device_integration", "legacy_card_scripts",
                        "release_station", "scan_to_folder",
                        "release_station_addresses", "legacy_auth", "review")
                       if k in host}
            r = assess(host.get("version"), host.get("product", "unknown"), posture)
            r["name"] = host.get("name", "?")
            results.append(r)
            worst = max(worst, exit_code(r["verdict"]) if r["verdict"] != "VULNERABLE" else 1)
            if r["verdict"] == "VULNERABLE":
                worst = 1
        if args.json:
            print(json.dumps(results, indent=2))
        else:
            for r in results:
                print(f"[{r['name']}]")
                print(render(r))
        return 1 if any(r["verdict"] == "VULNERABLE" for r in results) else worst

    if args.url and not args.version:
        result = probe(args.url)
        print(json.dumps(result, indent=2) if args.json else
              f"{result['status']} {result['url']} papercut_marker="
              f"{result['papercut_marker']} server={result['server']!r}\n"
              f"note: {result['note']}")
        return 2

    if not args.version and not args.logs:
        p.print_usage(sys.stderr)
        return 3

    posture = {"os": args.os, "internet": args.internet,
               "blocked": args.blocked, "print_provider": args.print_provider,
               "device_integration": args.device_integration,
               "legacy_card_scripts": args.legacy_card_scripts,
               "release_station": args.release_station,
               "scan_to_folder": args.scan_to_folder,
               "release_station_addresses": args.release_station_addresses,
               "legacy_auth": args.legacy_auth, "review": args.review}
    code = 0
    if args.version:
        result = assess(args.version, args.product, posture)
        if args.url:
            result["probe"] = probe(args.url)
        print(json.dumps(result, indent=2) if args.json else render(result))
        code = exit_code(result["verdict"])
    if args.logs:
        hits = hunt_logs(args.logs)
        if args.json and not args.version:
            print(json.dumps({"log_hits": hits}, indent=2))
        elif hits:
            for h in hits:
                print(f"log hit line {h['line']}: {h['marker']}")
        else:
            print("log hunt: no PaperCut IoC markers found "
                  "(absence is not proof of no compromise)")
        if hits:
            code = 1
    return code


if __name__ == "__main__":
    sys.exit(main())

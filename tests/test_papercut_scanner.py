import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import papercut_scanner as ps

CLEAN = {"release_station_addresses": "restricted", "legacy_auth": "disabled",
         "review": "done", "os": "windows", "internet": "no"}


def verdicts(result):
    return {f["cve"]: f["verdict"] for f in result["findings"]}


class Grading(unittest.TestCase):
    def test_mf_2607_vulnerable_dec10_trap(self):
        r = ps.assess("26.0.7", "mf", {"internet": "yes",
                                       "device_integration": "yes",
                                       "legacy_card_scripts": "yes",
                                       "release_station": "yes",
                                       "scan_to_folder": "yes"})
        self.assertEqual(r["verdict"], "VULNERABLE")
        self.assertTrue(any("does NOT" in n for n in r["notes"]))
        v = verdicts(r)
        self.assertEqual(v["CVE-2026-160619"], "VULNERABLE")
        self.assertEqual(v["CVE-2026-160620"], "VULNERABLE")

    def test_ng_mf_only_not_affected(self):
        r = ps.assess("26.0.7", "ng", {"release_station": "yes"})
        v = verdicts(r)
        self.assertEqual(v["CVE-2026-160619"], "NOT_AFFECTED")
        self.assertEqual(v["CVE-2026-160617"], "NOT_AFFECTED")
        self.assertEqual(v["CVE-2026-160620"], "VULNERABLE")
        self.assertEqual(r["verdict"], "VULNERABLE")

    def test_24_no_fix_never_patched(self):
        r = ps.assess("24.1.10", "mf", {"device_integration": "yes"})
        self.assertEqual(r["verdict"], "VULNERABLE")
        self.assertTrue(any("no backport" in n for n in r["notes"]))

    def test_2515_windows_clean(self):
        r = ps.assess("25.0.15", "mf", dict(CLEAN))
        self.assertEqual(r["verdict"], "PATCHED")
        self.assertEqual(ps.exit_code(r["verdict"]), 0)

    def test_2515_linux_print_provider_review(self):
        r = ps.assess("25.0.15", "mf", dict(CLEAN, os="linux",
                                            print_provider="yes"))
        self.assertEqual(r["verdict"], "REVIEW_REQUIRED")

    def test_2515_linux_no_print_provider_clean(self):
        r = ps.assess("25.0.15", "ng", dict(CLEAN, os="macos",
                                            print_provider="no"))
        self.assertEqual(r["verdict"], "PATCHED")

    def test_2608_without_review(self):
        r = ps.assess("26.0.8", "mf",
                      {"release_station_addresses": "restricted",
                       "legacy_auth": "disabled"})
        self.assertEqual(r["verdict"], "PATCHED_REVIEW_REQUIRED")

    def test_2608_wildcard_config_review(self):
        r = ps.assess("26.0.8", "mf", dict(CLEAN,
                                           release_station_addresses="wildcard"))
        self.assertEqual(verdicts(r)["CVE-2026-94182"], "REVIEW_REQUIRED")
        self.assertEqual(r["verdict"], "REVIEW_REQUIRED")

    def test_2608_unknown_config_never_clean(self):
        r = ps.assess("26.0.8", "mf", {"review": "done"})
        self.assertEqual(r["verdict"], "REVIEW_REQUIRED")

    def test_companion_old_wildcard_vulnerable(self):
        r = ps.assess("25.0.13", "ng",
                      {"release_station_addresses": "wildcard",
                       "release_station": "no"})
        self.assertEqual(verdicts(r)["CVE-2026-94182"], "VULNERABLE")

    def test_companion_old_restricted_mitigated_not_patched(self):
        # Dec28 flaws still vulnerable on 25.0.13, companion mitigated
        r = ps.assess("25.0.13", "ng",
                      {"release_station_addresses": "restricted",
                       "release_station": "no"})
        self.assertEqual(verdicts(r)["CVE-2026-94182"], "MITIGATED")
        self.assertEqual(r["verdict"], "VULNERABLE")

    def test_missing_precondition_not_exposed(self):
        r = ps.assess("26.0.7", "mf", {"device_integration": "no",
                                       "legacy_card_scripts": "no",
                                       "release_station": "no",
                                       "scan_to_folder": "no"})
        v = verdicts(r)
        self.assertEqual(v["CVE-2026-160619"], "NOT_EXPOSED")
        self.assertEqual(v["CVE-2026-150054"], "NOT_EXPOSED")
        self.assertEqual(v["CVE-2026-160620"], "VULNERABLE")

    def test_unknown_precondition_possible(self):
        r = ps.assess("26.0.8", "mf", dict(CLEAN))  # sanity patched
        self.assertEqual(r["verdict"], "PATCHED")
        r = ps.assess("26.0.7", "mf", {})
        self.assertEqual(verdicts(r)["CVE-2026-160619"], "POSSIBLE")

    def test_unknown_product_mf_only_possible(self):
        r = ps.assess("26.0.7", "unknown", {"release_station": "yes"})
        self.assertEqual(verdicts(r)["CVE-2026-160619"], "POSSIBLE")
        self.assertEqual(verdicts(r)["CVE-2026-160620"], "VULNERABLE")

    def test_unaffected_products(self):
        for prod in ("hive", "pocket", "mobility-print", "print-deploy"):
            self.assertEqual(ps.assess("1.0.0", prod)["verdict"],
                             "NOT_AFFECTED")

    def test_blocked_is_mitigated_never_patched(self):
        r = ps.assess("26.0.7", "ng", {"blocked": "yes",
                                       "release_station": "yes"})
        self.assertEqual(r["verdict"], "MITIGATED")
        self.assertEqual(ps.exit_code(r["verdict"]), 2)

    def test_bad_version_unknown(self):
        self.assertEqual(ps.assess("banana", "mf")["verdict"], "UNKNOWN")

    def test_release_station_flaws_distinct(self):
        # 150054 fixed only in 26.0.8; 94182 fixed in 26.0.7 plus config
        r = ps.assess("26.0.7", "ng", dict(CLEAN, release_station="yes"))
        v = verdicts(r)
        self.assertEqual(v["CVE-2026-150054"], "VULNERABLE")
        self.assertEqual(v["CVE-2026-94182"], "PATCHED")


class LogsAndProbe(unittest.TestCase):
    def test_log_hunt(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as fh:
            fh.write("normal line\n")
            fh.write('x created a new scan action: "Scan to Archive" y\n')
            fh.write("outbound 89.124.117.240\n")
            path = fh.name
        hits = ps.hunt_logs(path)
        os.unlink(path)
        self.assertEqual(len(hits), 2)

    def test_probe_single_plain_get(self):
        seen = []

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.path)
                body = b"<html>PaperCut NG login</html>"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        srv = HTTPServer(("127.0.0.1", 0), H)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            out = ps.probe(f"http://127.0.0.1:{srv.server_port}/app")
        finally:
            srv.shutdown()
        self.assertEqual(seen, ["/app"])
        self.assertTrue(out["papercut_marker"])
        self.assertEqual(out["status"], 200)


class Cli(unittest.TestCase):
    def test_cli_vulnerable_exit_1(self):
        self.assertEqual(ps.main(["--version", "26.0.7", "--product", "ng",
                                  "--release-station", "yes"]), 1)

    def test_cli_patched_exit_0(self):
        self.assertEqual(ps.main(["--version", "26.0.8", "--product", "mf",
                                  "--os", "windows", "--internet", "no",
                                  "--release-station-addresses", "restricted",
                                  "--legacy-auth", "disabled",
                                  "--review", "done"]), 0)

    def test_cli_list(self):
        self.assertEqual(ps.main(["--list"]), 0)

    def test_cli_usage_error(self):
        self.assertEqual(ps.main([]), 3)

    def test_inventory(self):
        fleet = [{"name": "a", "version": "26.0.8", "product": "mf",
                  "os": "windows", "internet": "no",
                  "release_station_addresses": "restricted",
                  "legacy_auth": "disabled", "review": "done"},
                 {"name": "b", "version": "24.0.1", "product": "ng",
                  "release_station": "yes"}]
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as fh:
            json.dump(fleet, fh)
            path = fh.name
        try:
            self.assertEqual(ps.main(["--inventory-json", path, "--json"]), 1)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()

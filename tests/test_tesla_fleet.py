#!/usr/bin/env python3
"""Unit tests for tesla_fleet. All HTTP is mocked; no network calls are made."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import tesla_fleet as tf  # noqa: E402

VIN = "5YJ3E1EA7KF000316"
FAKE_ACCESS = "fake-access-token-value-0123456789"
FAKE_PARTNER = "fake-partner-token-value-9876543210"
FAKE_SECRET = "fake-client-secret-abcdef"

NA = "https://fleet-api.prd.na.vn.cloud.tesla.com"
EU = "https://fleet-api.prd.eu.vn.cloud.tesla.com"
CN = "https://fleet-api.prd.cn.vn.cloud.tesla.cn"


class FakeTransport:
    def __init__(self, status=200, payload=None, raw=None):
        self.status = status
        self.payload = {} if payload is None else payload
        self.raw = raw
        self.calls = []

    def __call__(self, method, url, headers, body):
        self.calls.append({"method": method, "url": url, "headers": dict(headers), "body": body})
        if self.raw is not None:
            return self.status, self.raw
        return self.status, json.dumps(self.payload).encode("utf-8")


def run_cli(argv, transport=None, env=None):
    """Run the CLI in-process. Returns (exit_code, stdout, stderr)."""
    base_env = {k: v for k, v in os.environ.items()
                if not k.startswith("TESLA_")}
    if env:
        base_env.update(env)
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.dict(os.environ, base_env, clear=True), \
            mock.patch.object(tf, "urllib_transport", transport or FakeTransport(599)), \
            contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = tf.main(argv)
        except SystemExit as e:
            code = e.code if isinstance(e.code, int) else 2
    return code, out.getvalue(), err.getvalue()


class KeygenTests(unittest.TestCase):
    def test_keygen_creates_prime256v1_pair_with_private_mode_600(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "keys"
            code, stdout, stderr = run_cli(["keygen", "--out-dir", str(out)])
            self.assertEqual(code, 0, stderr)
            priv, pub = out / "private-key.pem", out / "public-key.pem"
            self.assertTrue(priv.is_file())
            self.assertTrue(pub.is_file())
            self.assertEqual(stat.S_IMODE(priv.stat().st_mode), 0o600)
            text = subprocess.run(["openssl", "ec", "-in", str(priv), "-noout", "-text"],
                                  capture_output=True, text=True, check=True).stdout
            self.assertTrue("prime256v1" in text or "P-256" in text, text)
            pub_text = pub.read_text()
            self.assertIn("BEGIN PUBLIC KEY", pub_text)
            self.assertNotIn("PRIVATE", pub_text)
            self.assertNotIn("PRIVATE KEY", stdout)
            info = json.loads(stdout)
            self.assertEqual(info["private_key_mode"], "0600")
            self.assertEqual(info["host_public_key_at"], "/.well-known/appspecific/com.tesla.3p.public-key.pem")

    def test_keygen_refuses_overwrite_without_force(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(run_cli(["keygen", "--out-dir", d])[0], 0)
            before = (Path(d) / "private-key.pem").read_bytes()
            code, _, stderr = run_cli(["keygen", "--out-dir", d])
            self.assertEqual(code, 2)
            self.assertIn("refusing to overwrite", stderr)
            self.assertEqual((Path(d) / "private-key.pem").read_bytes(), before)
            code, _, stderr = run_cli(["keygen", "--out-dir", d, "--force"])
            self.assertEqual(code, 0, stderr)
            self.assertNotEqual((Path(d) / "private-key.pem").read_bytes(), before)
            self.assertEqual(stat.S_IMODE((Path(d) / "private-key.pem").stat().st_mode), 0o600)


class PairUrlTests(unittest.TestCase):
    def test_pair_url_exact(self):
        code, stdout, _ = run_cli(["pair-url", "--domain", "tesla-keys.example.com"])
        self.assertEqual(code, 0)
        data = json.loads(stdout)
        self.assertEqual(data["pairing_url"], "https://www.tesla.com/_ak/tesla-keys.example.com")
        self.assertEqual(
            data["public_key_url"],
            "https://tesla-keys.example.com/.well-known/appspecific/com.tesla.3p.public-key.pem",
        )

    def test_pair_url_rejects_bad_domains(self):
        for bad in [
            "https://example.com",
            "example.com/path",
            "example.com:443",
            "localhost",
            "-bad.example.com",
            "bad-.example.com",
            "exa mple.com",
            "user@example.com",
            "192.168.0.1",
            "example.com.",
            "",
            "example.c",
        ]:
            with self.subTest(domain=bad):
                code, stdout, stderr = run_cli(["pair-url", "--domain=" + bad])
                self.assertEqual(code, 2)
                self.assertEqual(stdout, "")
                self.assertIn("invalid domain", stderr)


class RegisterTests(unittest.TestCase):
    def test_register_defaults_to_dry_run_and_sends_nothing(self):
        t = FakeTransport()
        code, stdout, _ = run_cli(["register", "--domain", "example.com"], t,
                                  env={"TESLA_PARTNER_TOKEN": FAKE_PARTNER})
        self.assertEqual(code, 0)
        self.assertEqual(t.calls, [])
        data = json.loads(stdout)
        self.assertTrue(data["dry_run"])
        self.assertEqual(data["request"]["method"], "POST")
        self.assertEqual(data["request"]["url"], NA + "/api/1/partner_accounts")
        self.assertEqual(data["request"]["body"], {"domain": "example.com"})
        self.assertNotIn(FAKE_PARTNER, stdout)

    def test_register_explicit_dry_run_flag(self):
        t = FakeTransport()
        code, stdout, _ = run_cli(["register", "--domain", "example.com", "--dry-run"], t)
        self.assertEqual(code, 0)
        self.assertEqual(t.calls, [])
        self.assertTrue(json.loads(stdout)["dry_run"])

    def test_register_execute_posts_with_partner_token(self):
        t = FakeTransport(200, {"response": {"domain": "example.com"}})
        code, stdout, _ = run_cli(["register", "--domain", "example.com", "--execute", "--region", "eu"], t,
                                  env={"TESLA_PARTNER_TOKEN": FAKE_PARTNER})
        self.assertEqual(code, 0)
        self.assertEqual(len(t.calls), 1)
        call = t.calls[0]
        self.assertEqual(call["method"], "POST")
        self.assertEqual(call["url"], EU + "/api/1/partner_accounts")
        self.assertEqual(json.loads(call["body"]), {"domain": "example.com"})
        self.assertEqual(call["headers"]["Authorization"], "Bearer " + FAKE_PARTNER)
        self.assertNotIn(FAKE_PARTNER, stdout)

    def test_register_execute_without_partner_token_fails_closed(self):
        t = FakeTransport()
        code, _, stderr = run_cli(["register", "--domain", "example.com", "--execute"], t,
                                  env={"TESLA_ACCESS_TOKEN": FAKE_ACCESS})
        self.assertEqual(code, 2)
        self.assertEqual(t.calls, [])
        self.assertIn("TESLA_PARTNER_TOKEN is not set", stderr)

    def test_register_and_execute_dry_run_conflict(self):
        code, _, stderr = run_cli(["register", "--domain", "example.com", "--execute", "--dry-run"])
        self.assertEqual(code, 2)
        self.assertIn("not allowed with", stderr)


class RegionTests(unittest.TestCase):
    def test_region_base_urls(self):
        self.assertEqual(tf.REGION_BASE_URLS, {"na": NA, "eu": EU, "cn": CN})

    def test_region_routing_for_reads(self):
        for region, base in [("na", NA), ("eu", EU), ("cn", CN)]:
            with self.subTest(region=region):
                t = FakeTransport(200, {"response": []})
                code, stdout, _ = run_cli(["vehicles", "--region", region], t,
                                          env={"TESLA_ACCESS_TOKEN": FAKE_ACCESS})
                self.assertEqual(code, 0)
                self.assertEqual(t.calls[0]["url"], base + "/api/1/vehicles")
                self.assertEqual(json.loads(stdout)["region"], region)

    def test_region_from_env_and_flag_override(self):
        t = FakeTransport(200, {"response": []})
        run_cli(["vehicles"], t, env={"TESLA_ACCESS_TOKEN": FAKE_ACCESS, "TESLA_REGION": "cn"})
        self.assertEqual(t.calls[0]["url"], CN + "/api/1/vehicles")
        t = FakeTransport(200, {"response": []})
        run_cli(["vehicles", "--region", "eu"], t, env={"TESLA_ACCESS_TOKEN": FAKE_ACCESS, "TESLA_REGION": "cn"})
        self.assertEqual(t.calls[0]["url"], EU + "/api/1/vehicles")

    def test_invalid_region_env_rejected(self):
        t = FakeTransport()
        code, _, stderr = run_cli(["vehicles"], t, env={"TESLA_ACCESS_TOKEN": FAKE_ACCESS, "TESLA_REGION": "mars"})
        self.assertEqual(code, 2)
        self.assertIn("invalid region", stderr)
        self.assertEqual(t.calls, [])

    def test_invalid_region_flag_rejected(self):
        code, _, _ = run_cli(["vehicles", "--region", "us"])
        self.assertEqual(code, 2)


class ReadTests(unittest.TestCase):
    def test_vehicles_lists_clean_fields(self):
        payload = {"response": [
            {"vin": VIN, "id_s": "1234567890123456", "display_name": "Roadster", "state": "online", "tokens": ["x"]},
        ], "count": 1}
        t = FakeTransport(200, payload)
        code, stdout, _ = run_cli(["vehicles"], t, env={"TESLA_ACCESS_TOKEN": FAKE_ACCESS})
        self.assertEqual(code, 0)
        self.assertEqual(t.calls[0]["method"], "GET")
        self.assertEqual(t.calls[0]["headers"]["Authorization"], "Bearer " + FAKE_ACCESS)
        data = json.loads(stdout)
        self.assertEqual(data["count"], 1)
        self.assertEqual(data["vehicles"][0], {"vin": VIN, "id": "1234567890123456",
                                               "display_name": "Roadster", "state": "online"})
        self.assertNotIn(FAKE_ACCESS, stdout)

    def test_vehicles_requires_access_token(self):
        t = FakeTransport()
        code, _, stderr = run_cli(["vehicles"], t)
        self.assertEqual(code, 2)
        self.assertIn("TESLA_ACCESS_TOKEN is not set", stderr)
        self.assertEqual(t.calls, [])

    def test_status_summary_by_vin(self):
        payload = {"response": {
            "vin": VIN, "display_name": "Blue", "state": "online",
            "charge_state": {"battery_level": 77, "battery_range": 201.5, "charging_state": "Charging",
                             "charge_limit_soc": 80},
            "climate_state": {"inside_temp": 21.0, "outside_temp": 4.5, "is_climate_on": False},
            "vehicle_state": {"locked": True, "sentry_mode": False, "car_version": "2026.44.25 abc"},
        }}
        t = FakeTransport(200, payload)
        code, stdout, _ = run_cli(["status", "--vin", VIN.lower()], t, env={"TESLA_ACCESS_TOKEN": FAKE_ACCESS})
        self.assertEqual(code, 0)
        self.assertEqual(t.calls[0]["url"], NA + f"/api/1/vehicles/{VIN}/vehicle_data")
        s = json.loads(stdout)["summary"]
        self.assertEqual(s["battery_percent"], 77)
        self.assertEqual(s["battery_range_miles"], 201.5)
        self.assertEqual(s["charging_state"], "Charging")
        self.assertEqual(s["charge_limit_percent"], 80)
        self.assertEqual(s["inside_temp_c"], 21.0)
        self.assertEqual(s["outside_temp_c"], 4.5)
        self.assertIs(s["locked"], True)
        self.assertIs(s["sentry_mode"], False)
        self.assertEqual(s["software_version"], "2026.44.25 abc")
        self.assertNotIn("raw", json.loads(stdout))

    def test_status_by_id_with_raw(self):
        t = FakeTransport(200, {"response": {"vin": VIN}})
        code, stdout, _ = run_cli(["status", "--id", "987654321", "--raw"], t,
                                  env={"TESLA_ACCESS_TOKEN": FAKE_ACCESS})
        self.assertEqual(code, 0)
        self.assertEqual(t.calls[0]["url"], NA + "/api/1/vehicles/987654321/vehicle_data")
        self.assertIn("raw", json.loads(stdout))

    def test_status_asleep_reports_408(self):
        t = FakeTransport(408, {"error": "vehicle unavailable"})
        code, stdout, _ = run_cli(["status", "--vin", VIN], t, env={"TESLA_ACCESS_TOKEN": FAKE_ACCESS})
        self.assertEqual(code, 1)
        data = json.loads(stdout)
        self.assertFalse(data["ok"])
        self.assertIn("asleep", data["error"])

    def test_status_requires_exactly_one_identifier(self):
        for argv in (["status"], ["status", "--vin", VIN, "--id", "123"]):
            with self.subTest(argv=argv):
                t = FakeTransport()
                code, _, stderr = run_cli(argv, t, env={"TESLA_ACCESS_TOKEN": FAKE_ACCESS})
                self.assertEqual(code, 2)
                self.assertIn("exactly one", stderr)
                self.assertEqual(t.calls, [])


class ValidationTests(unittest.TestCase):
    def test_invalid_vins(self):
        for bad in ["SHORT", VIN + "X", "5YJ3E1EA7KF00031I", "5YJ3E1EA7KF00031O", "5YJ3E1EA7KF00031Q",
                    "5YJ3E1EA7KF0003-6", "../../etc/passwd"]:
            with self.subTest(vin=bad):
                code, _, stderr = run_cli(["unlock", "--vin", bad])
                self.assertEqual(code, 2)
                self.assertIn("invalid VIN", stderr)

    def test_invalid_ids(self):
        for bad in ["abc", "12a", "-1", "1" * 21]:
            with self.subTest(vid=bad):
                code, _, stderr = run_cli(["lock", "--id", bad])
                self.assertEqual(code, 2)
                self.assertIn("invalid vehicle id", stderr)

    def test_charge_limit_bounds(self):
        for good in ["50", "80", "100"]:
            code, stdout, _ = run_cli(["set-charge-limit", "--vin", VIN, "--percent", good])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(stdout)["request"]["body"], {"percent": int(good)})
        for bad in ["49", "101", "0", "-5", "80.5", "eighty", ""]:
            with self.subTest(percent=bad):
                code, _, stderr = run_cli(["set-charge-limit", "--vin", VIN, "--percent", bad])
                self.assertEqual(code, 2)
                self.assertIn("invalid charge limit", stderr)

    def test_temperature_bounds(self):
        code, stdout, _ = run_cli(["set-temp", "--vin", VIN, "--driver-c", "21.5", "--passenger-c", "20"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(stdout)["request"]["body"], {"driver_temp": 21.5, "passenger_temp": 20.0})
        for bad in ["14.9", "28.1", "nan", "inf", "-inf", "warm"]:
            with self.subTest(temp=bad):
                code, _, stderr = run_cli(["set-temp", "--vin", VIN, "--driver-c=" + bad, "--passenger-c=21"])
                self.assertEqual(code, 2)
                self.assertIn("invalid --driver-c", stderr)
                code, _, stderr = run_cli(["set-temp", "--vin", VIN, "--driver-c=21", "--passenger-c=" + bad])
                self.assertEqual(code, 2)
                self.assertIn("invalid --passenger-c", stderr)


EXPECTED_PATHS = {
    "wake": "wake_up",
    "climate-on": "command/auto_conditioning_start",
    "climate-off": "command/auto_conditioning_stop",
    "set-temp": "command/set_temps",
    "lock": "command/door_lock",
    "unlock": "command/door_unlock",
    "charge-start": "command/charge_start",
    "charge-stop": "command/charge_stop",
    "set-charge-limit": "command/set_charge_limit",
    "honk": "command/honk_horn",
    "flash": "command/flash_lights",
}


def control_argv(name, execute=False):
    argv = [name, "--vin", VIN]
    if name == "set-temp":
        argv += ["--driver-c", "21", "--passenger-c", "21"]
    if name == "set-charge-limit":
        argv += ["--percent", "80"]
    if execute:
        argv.append("--execute")
    return argv


class ControlGateTests(unittest.TestCase):
    def test_every_control_command_is_dry_run_by_default(self):
        for name, suffix in EXPECTED_PATHS.items():
            with self.subTest(command=name):
                t = FakeTransport()
                code, stdout, stderr = run_cli(control_argv(name), t, env={"TESLA_ACCESS_TOKEN": FAKE_ACCESS})
                self.assertEqual(code, 0, stderr)
                self.assertEqual(t.calls, [], f"{name} sent a request without --execute")
                data = json.loads(stdout)
                self.assertTrue(data["dry_run"])
                self.assertEqual(data["request"]["method"], "POST")
                self.assertEqual(data["request"]["url"], f"{NA}/api/1/vehicles/{VIN}/{suffix}")

    def test_explicit_dry_run_flag_sends_nothing(self):
        t = FakeTransport()
        code, stdout, _ = run_cli(["unlock", "--vin", VIN, "--dry-run"], t, env={"TESLA_ACCESS_TOKEN": FAKE_ACCESS})
        self.assertEqual(code, 0)
        self.assertEqual(t.calls, [])
        self.assertTrue(json.loads(stdout)["dry_run"])

    def test_execute_sends_exactly_one_post(self):
        for name, suffix in EXPECTED_PATHS.items():
            with self.subTest(command=name):
                t = FakeTransport(200, {"response": {"result": True, "reason": ""}})
                code, stdout, stderr = run_cli(control_argv(name, execute=True), t,
                                              env={"TESLA_ACCESS_TOKEN": FAKE_ACCESS})
                self.assertEqual(code, 0, stderr + stdout)
                self.assertEqual(len(t.calls), 1)
                self.assertEqual(t.calls[0]["method"], "POST")
                self.assertEqual(t.calls[0]["url"], f"{NA}/api/1/vehicles/{VIN}/{suffix}")
                self.assertEqual(t.calls[0]["headers"]["Authorization"], "Bearer " + FAKE_ACCESS)
                self.assertNotIn(FAKE_ACCESS, stdout)

    def test_execute_sends_bodies(self):
        t = FakeTransport(200, {"response": {"result": True}})
        run_cli(["set-temp", "--vin", VIN, "--driver-c", "22", "--passenger-c", "19.5", "--execute"], t,
                env={"TESLA_ACCESS_TOKEN": FAKE_ACCESS})
        self.assertEqual(json.loads(t.calls[0]["body"]), {"driver_temp": 22.0, "passenger_temp": 19.5})
        t = FakeTransport(200, {"response": {"result": True}})
        run_cli(["set-charge-limit", "--id", "42", "--percent", "90", "--execute"], t,
                env={"TESLA_ACCESS_TOKEN": FAKE_ACCESS})
        self.assertEqual(json.loads(t.calls[0]["body"]), {"percent": 90})
        self.assertTrue(t.calls[0]["url"].endswith("/api/1/vehicles/42/command/set_charge_limit"))

    def test_execute_without_token_fails_closed(self):
        t = FakeTransport()
        code, _, stderr = run_cli(["unlock", "--vin", VIN, "--execute"], t)
        self.assertEqual(code, 2)
        self.assertEqual(t.calls, [])
        self.assertIn("TESLA_ACCESS_TOKEN is not set", stderr)

    def test_execute_and_dry_run_together_rejected(self):
        t = FakeTransport()
        code, _, _ = run_cli(["lock", "--vin", VIN, "--execute", "--dry-run"], t,
                             env={"TESLA_ACCESS_TOKEN": FAKE_ACCESS})
        self.assertEqual(code, 2)
        self.assertEqual(t.calls, [])

    def test_vehicle_result_false_is_failure(self):
        t = FakeTransport(200, {"response": {"result": False, "reason": "could_not_wake_buses"}})
        code, stdout, _ = run_cli(["climate-on", "--vin", VIN, "--execute"], t,
                                  env={"TESLA_ACCESS_TOKEN": FAKE_ACCESS})
        self.assertEqual(code, 1)
        self.assertFalse(json.loads(stdout)["ok"])

    def test_http_error_is_failure_with_explanation(self):
        t = FakeTransport(422, {"error": "unsigned command"})
        code, stdout, _ = run_cli(["lock", "--vin", VIN, "--execute"], t, env={"TESLA_ACCESS_TOKEN": FAKE_ACCESS})
        self.assertEqual(code, 1)
        self.assertIn("signing", json.loads(stdout)["error"])

    def test_command_proxy_routes_commands_but_not_wake(self):
        env = {"TESLA_ACCESS_TOKEN": FAKE_ACCESS, "TESLA_COMMAND_PROXY": "https://localhost:4443"}
        t = FakeTransport()
        code, stdout, _ = run_cli(["unlock", "--vin", VIN], t, env=env)
        self.assertEqual(code, 0)
        data = json.loads(stdout)
        self.assertEqual(data["routed_via"], "TESLA_COMMAND_PROXY")
        self.assertEqual(data["request"]["url"], f"https://localhost:4443/api/1/vehicles/{VIN}/command/door_unlock")
        self.assertNotIn("signing_note", data)
        code, stdout, _ = run_cli(["wake", "--vin", VIN], t, env=env)
        self.assertEqual(json.loads(stdout)["request"]["url"], f"{NA}/api/1/vehicles/{VIN}/wake_up")

    def test_command_proxy_validation(self):
        for bad in ["http://example.com", "ftp://localhost", "https://user:pw@localhost:4443",
                    "https://localhost:4443/api", "localhost:4443"]:
            with self.subTest(proxy=bad):
                code, _, stderr = run_cli(["unlock", "--vin", VIN], env={"TESLA_COMMAND_PROXY": bad})
                self.assertEqual(code, 2)
                self.assertIn("TESLA_COMMAND_PROXY", stderr)
        code, _, _ = run_cli(["unlock", "--vin", VIN], env={"TESLA_COMMAND_PROXY": "http://127.0.0.1:4443"})
        self.assertEqual(code, 0)


class RedactionTests(unittest.TestCase):
    def test_env_secret_values_redacted(self):
        env = {"TESLA_ACCESS_TOKEN": FAKE_ACCESS, "TESLA_PARTNER_TOKEN": FAKE_PARTNER,
               "TESLA_CLIENT_SECRET": FAKE_SECRET}
        text = f"a {FAKE_ACCESS} b {FAKE_PARTNER} c {FAKE_SECRET}"
        red = tf.redact(text, env)
        for v in (FAKE_ACCESS, FAKE_PARTNER, FAKE_SECRET):
            self.assertNotIn(v, red)
        self.assertEqual(red.count("[REDACTED]"), 3)

    def test_authorization_headers_and_jwts_redacted(self):
        self.assertNotIn("abc123xyz", tf.redact("Authorization: Bearer abc123xyz", {}))
        self.assertNotIn("abc123xyz", tf.redact('{"authorization":"Bearer abc123xyz"}', {}))
        jwt = ".".join(["eyJ" + "hbGciOiJIUzI1NiJ9", "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0", "dozjgNryP4J3jVmNHl0w5N"])
        self.assertNotIn(jwt, tf.redact("token " + jwt, {}))

    def test_placeholder_kept_readable(self):
        self.assertIn("$TESLA_ACCESS_TOKEN", tf.redact('"Authorization": "Bearer $TESLA_ACCESS_TOKEN"', {}))

    def test_error_response_echoing_token_is_redacted(self):
        t = FakeTransport(401, {"error": f"bad token {FAKE_ACCESS}", "hdr": "Authorization: Bearer " + FAKE_ACCESS})
        code, stdout, stderr = run_cli(["vehicles"], t, env={"TESLA_ACCESS_TOKEN": FAKE_ACCESS})
        self.assertEqual(code, 1)
        self.assertNotIn(FAKE_ACCESS, stdout + stderr)
        self.assertIn("[REDACTED]", stdout)

    def test_non_json_error_body_echoing_token_is_redacted(self):
        t = FakeTransport(500, raw=("upstream said Bearer " + FAKE_ACCESS).encode())
        code, stdout, stderr = run_cli(["status", "--vin", VIN], t, env={"TESLA_ACCESS_TOKEN": FAKE_ACCESS})
        self.assertEqual(code, 1)
        self.assertNotIn(FAKE_ACCESS, stdout + stderr)

    def test_malformed_token_error_does_not_echo_it(self):
        bad = "secret part with spaces"
        code, stdout, stderr = run_cli(["vehicles"], FakeTransport(), env={"TESLA_ACCESS_TOKEN": bad})
        self.assertEqual(code, 2)
        self.assertNotIn("secret part", stdout + stderr)

    def test_argparse_error_redacts_token_pasted_as_argument(self):
        code, stdout, stderr = run_cli(["vehicles", "--token", FAKE_ACCESS], env={"TESLA_ACCESS_TOKEN": FAKE_ACCESS})
        self.assertEqual(code, 2)
        self.assertNotIn(FAKE_ACCESS, stdout + stderr)

    def test_network_error_redacted(self):
        def boom(method, url, headers, body):
            raise tf.CliError("network error: " + FAKE_ACCESS, 3)
        code, stdout, stderr = run_cli(["vehicles"], boom, env={"TESLA_ACCESS_TOKEN": FAKE_ACCESS})
        self.assertEqual(code, 3)
        self.assertNotIn(FAKE_ACCESS, stdout + stderr)

    def test_no_token_cli_flags_exist(self):
        help_text = subprocess.run([sys.executable, str(ROOT / "scripts" / "tesla_fleet.py"), "--help"],
                                   capture_output=True, text=True).stdout
        self.assertNotIn("--token", help_text)
        self.assertNotIn("--access-token", help_text)


class PackagingTests(unittest.TestCase):
    def test_plugin_manifest_matches_marketplace_shape(self):
        m = json.loads((ROOT / ".grok-plugin" / "plugin.json").read_text())
        self.assertEqual(m["name"], "tesla-fleet")
        self.assertEqual(m["license"], "MIT")
        self.assertEqual(m["author"]["name"], "Benjamin Frohman")
        self.assertRegex(m["version"], r"^\d+\.\d+\.\d+$")
        self.assertTrue(m["description"])
        for entry in m["skills"]:
            self.assertTrue((ROOT / entry / "SKILL.md").is_file(), entry)
        self.assertIn("skills/tesla-fleet", [s.lstrip("./") for s in m["skills"]])

    def test_skill_frontmatter_and_confirmation_rule(self):
        text = (ROOT / "skills" / "tesla-fleet" / "SKILL.md").read_text()
        self.assertTrue(text.startswith("---\n"))
        self.assertIn("\nname: tesla-fleet\n", text)
        self.assertIn("\ndescription:", text)
        self.assertEqual(text, (ROOT / "skill" / "SKILL.md").read_text())
        lowered = text.lower()
        self.assertIn("explicit confirmation", lowered)
        for word in ["unlock", "climate", "charging", "--execute", "dry-run"]:
            self.assertIn(word, lowered)

    def test_gitignore_covers_keys_and_env(self):
        gi = (ROOT / ".gitignore").read_text().splitlines()
        for pat in ["*.pem", ".env", ".env.*", "private-key*"]:
            self.assertIn(pat, gi)

    def test_no_pem_or_env_files_tracked_or_present(self):
        for p in ROOT.rglob("*"):
            if ".git" in p.parts or not p.is_file():
                continue
            self.assertFalse(p.suffix == ".pem", str(p))
            self.assertFalse(p.name.startswith(".env"), str(p))

    def test_well_known_host_scaffold(self):
        host = ROOT / "well-known-host"
        self.assertTrue((host / "vercel.json").is_file())
        json.loads((host / "vercel.json").read_text())
        self.assertTrue((host / "public" / ".well-known" / "appspecific" / ".gitkeep").is_file())
        self.assertIn("com.tesla.3p.public-key.pem", (host / "README.md").read_text())

    def test_launcher_runs(self):
        r = subprocess.run([sys.executable, str(ROOT / "scripts" / "tesla_fleet.py"), "pair-url",
                            "--domain", "example.com"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["pairing_url"], "https://www.tesla.com/_ak/example.com")

    def test_examples_dry_run_script(self):
        bash = shutil.which("bash")
        with tempfile.TemporaryDirectory() as d:
            env = {k: v for k, v in os.environ.items() if not k.startswith("TESLA_")}
            env["TMPDIR"] = d
            r = subprocess.run([bash, str(ROOT / "examples" / "dry_run.sh")], capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("https://www.tesla.com/_ak/", r.stdout)
        self.assertNotIn("PRIVATE KEY", r.stdout)


if __name__ == "__main__":
    unittest.main()

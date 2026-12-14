#!/usr/bin/env python3
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from target_profile import ServiceEndpoint, TargetProfile


def finding(**overrides):
    row = {
        "key": "example.com:443:web:sqli",
        "host": "example.com",
        "port": 443,
        "category": "web",
        "name": "sqli",
        "severity": "Critical",
        "status": "Confirmed",
        "capability": "sqli",
        "effects": ["data_read", "db_access"],
        "evidence": {},
        "description": "SQL injection on the login API",
    }
    row.update(overrides)
    return row


class TargetProfileTests(unittest.TestCase):
    def test_infer_services_technologies_and_auth_surfaces(self):
        rows = [
            finding(
                key="example.com:443:service:open-port",
                category="service",
                name="open-port",
                capability="network",
                effects=["service_exposure"],
                evidence={
                    "service": "https",
                    "version": "nginx/1.24",
                    "protocol": "tcp",
                },
                description="https exposed",
            ),
            finding(
                key="example.com:443:web:wp-login",
                category="web",
                name="wp-login",
                evidence={"tech": ["WordPress", "PHP/8.2"]},
                description="WordPress login and API endpoint",
            ),
        ]

        profile = TargetProfile.infer(
            "https://example.com:443",
            rows,
            live_hosts=["https://example.com [200] [Home] [nginx,React]"],
        )

        self.assertEqual(profile.host, "example.com")
        self.assertEqual(profile.scheme, "https")
        self.assertEqual(profile.port, 443)
        self.assertTrue(profile.is_web)
        self.assertEqual(
            [item.service for item in profile.services],
            ["https"],
        )
        self.assertTrue(profile.has_technology("wordpress"))
        self.assertTrue(profile.has_technology("php"))
        self.assertTrue(profile.has_technology("nginx"))
        self.assertTrue(profile.has_technology("react"))
        self.assertIn("login", profile.auth_surfaces)
        self.assertIn("api", profile.auth_surfaces)
        self.assertTrue(profile.has_capability("sqli"))
        self.assertIn("data_read", profile.capabilities)
        self.assertIn("example.com", profile.live_hosts)
        self.assertEqual(profile.finding_count, 2)

    def test_detects_waf_and_cdn_from_headers(self):
        profile = TargetProfile.infer(
            "https://example.com",
            [],
            headers={
                "Server": "cloudflare",
                "CF-Ray": "8c1",
                "X-Cache": "Hit from cloudfront",
                "X-Powered-By": "Express",
            },
        )

        self.assertIn("cloudflare", profile.technologies)
        self.assertIn("cloudfront", profile.technologies)
        self.assertIn("nodejs", profile.technologies)
        self.assertIn("cloudflare", profile.waf)
        self.assertIn("cloudfront", profile.cdn)
        self.assertEqual(profile.headers["server"], "cloudflare")

    def test_scope_context_is_preserved(self):
        profile = TargetProfile.infer(
            "https://example.com",
            [],
            scope_context={
                "scope": ["example.com", "api.example.com"],
                "excluded": ["old.example.com"],
                "ports": [80, 443, 8443],
                "quarantined": ["outside.test"],
            },
        )

        self.assertEqual(profile.scope, ["example.com", "api.example.com"])
        self.assertEqual(profile.excluded, ["old.example.com"])
        self.assertEqual(profile.ports, [80, 443, 8443])
        self.assertTrue(any("quarantined" in note for note in profile.notes))

    def test_round_trip_and_save(self):
        profile = TargetProfile.infer(
            "https://example.com",
            [finding()],
            headers={"Server": "nginx"},
        )
        profile.services.append(
            ServiceEndpoint("example.com", 443, service="https", tls=True)
        )

        with tempfile.TemporaryDirectory() as tempdir:
            path = Path(tempdir) / "profile.json"
            profile.save(path)
            raw = json.loads(path.read_text())
            loaded = TargetProfile.load(path)

        self.assertEqual(raw["version"], 1)
        self.assertEqual(loaded.host, "example.com")
        self.assertEqual(loaded.services[-1].port, 443)
        self.assertEqual(loaded.technologies, profile.technologies)
        self.assertEqual(loaded.capabilities, profile.capabilities)
        self.assertFalse((path.parent / "profile.json.tmp").exists())

    def test_empty_profile_keeps_target_defaults(self):
        profile = TargetProfile.infer("example.com")

        self.assertEqual(profile.host, "example.com")
        self.assertEqual(profile.scheme, "http")
        self.assertTrue(profile.is_web)
        self.assertEqual(profile.ports, [80, 443])
        self.assertEqual(profile.technologies, [])
        self.assertEqual(profile.finding_count, 0)


if __name__ == "__main__":
    unittest.main()

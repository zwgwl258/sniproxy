from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy"))
import panel
from test_dns_health import health

CONFIG = r"""# keep this header
resolver {
    mode ipv4_only
}
listener 0.0.0.0:443 {
    proto tls
}
table {
    .*example\.com$ *
    ^sub-[0-9]+[.]example[.]org$ *

    .*other[.]net$ *
}
resolver {
    client fallback
    nameserver 192.0.2.2
    mode ipv4_only
}
"""


class GroupDnsTests(unittest.TestCase):
    def test_set_clear_and_reorder_without_proxy_restart(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(panel, "ROOT", Path(tmp)), \
                patch.object(panel, "atomic_write", side_effect=lambda p, b, **kw: p.write_bytes(b)), \
                patch.object(panel, "restart") as restart:
            group = panel.rule_groups(CONFIG)[0]
            panel.set_group_dns(CONFIG, panel.rule_revision(CONFIG), group["id"], "192.0.2.9")
            settings = panel.load_group_dns()
            self.assertEqual(len(settings), 2)
            self.assertEqual(panel.group_primary(group, settings), "192.0.2.9")
            self.assertNotIn("192.0.2.9", CONFIG)
            added = CONFIG.replace("    ^sub-", "    .*new[.]com$ *\n    ^sub-")
            remapped = panel.remap_group_dns(added, settings)
            self.assertEqual(remapped[".*new[.]com$"], "192.0.2.9")
            self.assertEqual(len(remapped), 3)
            with self.assertRaises(ValueError):
                panel.set_group_dns(CONFIG, "stale", group["id"], "192.0.2.10")
            panel.set_group_dns(CONFIG, panel.rule_revision(CONFIG), group["id"], "")
            self.assertEqual(panel.load_group_dns(), {})
            restart.assert_not_called()

    def test_merge_conflict_rejected_before_changing_config(self):
        groups = panel.rule_groups(CONFIG)
        settings = {g["patterns"][0]: f"192.0.2.{i + 1}" for i, g in enumerate(groups)}
        merged = CONFIG.replace("\n\n    .*other", "\n    .*other")
        with self.assertRaises(ValueError):
            panel.remap_group_dns(merged, settings)

    def test_migration_preserves_default_fallback_domains_and_ports(self):
        legacy = """resolver {
    client HK
    nameserver 192.0.2.8
    mode ipv4_only
}
resolver {
    client 198.51.100.0/24
    nameserver 192.0.2.9
    mode ipv4_only
}
"""
        self.assertEqual(panel.remove_legacy_client_dns(CONFIG + legacy), CONFIG)
        self.assertEqual(panel.remove_legacy_client_dns(CONFIG), CONFIG)
        self.assertEqual(panel.remove_legacy_client_dns((CONFIG + legacy).replace("\n", "\r\n")),
                         CONFIG.replace("\n", "\r\n"))

    def test_complex_rules_generate_exact_native_routes(self):
        group = panel.rule_groups(CONFIG)[0]
        group["preferred"] = "192.0.2.9"
        text = health.route_text({group["key"]: group}, 1).decode()
        for pattern in group["patterns"]:
            self.assertIn("@" + pattern.encode().hex() + " 192.0.2.9 !\n", text)

    def test_primary_failure_fallback_and_three_successes_restore(self):
        good = {"192.0.2.2"}
        def probe(ip, domains):
            return dict(proxy=[1 if ip in good else None for _ in domains])
        policy = health.Policy(probe)
        group = dict(primary="192.0.2.9", preferred="192.0.2.9", members=["example.com"],
                     standby=["192.0.2.2"])
        quiet = dict(connected=0, failed=0, pending=0, reset=0)
        self.assertFalse(policy.maintain("example.com", group, quiet, [], ["192.0.2.2"], 0))
        self.assertTrue(policy.maintain("example.com", group, quiet, [], ["192.0.2.2"], 60))
        self.assertEqual(group["preferred"], "192.0.2.2")
        good.add("192.0.2.9")
        for now in (120, 180):
            self.assertFalse(policy.maintain("example.com", group, quiet, [], ["192.0.2.2"], now))
            self.assertEqual(group["preferred"], "192.0.2.2")
        self.assertTrue(policy.maintain("example.com", group, quiet, [], ["192.0.2.2"], 240))
        self.assertEqual(group["preferred"], "192.0.2.9")

    def test_healthy_primary_is_never_replaced_and_flapping_resets_recovery(self):
        good = True
        def probe(ip, domains):
            return dict(proxy=[1 if good else None for _ in domains])
        policy = health.Policy(probe)
        group = dict(primary="192.0.2.9", preferred="192.0.2.9", members=["example.com"])
        quiet = dict(connected=0, failed=0, pending=0, reset=0)
        for now in (0, 60, 120):
            self.assertFalse(policy.maintain("example.com", group, quiet, [], ["192.0.2.2"], now))
        group["preferred"] = "192.0.2.2"
        policy.maintain("example.com", group, quiet, [], ["192.0.2.2"], 180)
        self.assertEqual(group["recovery"], 1)
        good = False
        policy.maintain("example.com", group, quiet, [], ["192.0.2.2"], 240)
        self.assertEqual(group["recovery"], 0)


if __name__ == "__main__":
    unittest.main()

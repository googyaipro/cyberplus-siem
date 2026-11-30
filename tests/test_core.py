#!/usr/bin/env python3
"""
CyberPulse SIEM: Automated Unit Tests (stdlib unittest)
Covers i18n key parity, correlation engine, RFC1918 TI filtering,
pfSense filterlog parser, SQL base64 safe encoding, and RBAC logic.
"""

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT_DIR = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT_DIR / "scripts"
LOCALES_DIR = ROOT_DIR / "locales"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from abuseipdb_lookup import lookup_abuseipdb
from bot_security import is_admin, is_allowed_viewer, markdown_to_telegram_html
from correlation_engine import compute_siem_correlation
from db_helper import sql_b64
from enrich_threat_intel import lookup_blocklist_de
from i18n import SUPPORTED_LANGS, detect_lang, load_locale, t
from pfsense_collector import parse_filterlog_line
from spamhaus_lookup import lookup_spamhaus_zen


class TestLocalization(unittest.TestCase):
    def test_all_locales_have_identical_keys(self):
        base_keys = set(load_locale("en").keys())
        self.assertGreater(len(base_keys), 40)
        for lang in SUPPORTED_LANGS:
            keys = set(load_locale(lang).keys())
            self.assertEqual(base_keys, keys, f"Locale '{lang}' key mismatch")

    def test_detect_lang(self):
        self.assertEqual(detect_lang("fi-FI"), "fi")
        self.assertEqual(detect_lang("ka"), "ka")
        self.assertEqual(detect_lang("ru_RU"), "ru")
        self.assertEqual(detect_lang("en-US"), "en")

    def test_translate_format_substitution(self):
        for lang in SUPPORTED_LANGS:
            rendered = t(lang, "menu_header", brand="CyberPulse SIEM")
            self.assertIn("CyberPulse SIEM", rendered)


class TestCorrelationEngine(unittest.TestCase):
    def test_correlation_all_languages(self):
        sample = [
            {
                "ip": "185.220.101.5",
                "target_service": "SSH",
                "incident_type": "SSH-Patator",
                "spamhaus_verdict": "XBL",
                "abuseipdb_verdict": "AbuseScore: 100%",
                "attempts": 1400,
            },
            {
                "ip": "185.220.101.7",
                "target_service": "HTTP/HTTPS",
                "incident_type": "Web Attack",
                "spamhaus_verdict": "XBL",
                "abuseipdb_verdict": "AbuseScore: 100%",
                "attempts": 1100,
            },
        ]
        for lang in SUPPORTED_LANGS:
            verdict = compute_siem_correlation(sample, lang=lang)
            self.assertIn("185.220.101.0/24", verdict)
            self.assertTrue(len(verdict) > 15)


class TestPrivateIPProtection(unittest.TestCase):
    def test_private_ips_never_hit_external_apis(self):
        private_ips = ["10.0.0.5", "172.16.5.10", "192.168.10.50", "127.0.0.1"]
        with patch("socket.getaddrinfo") as mock_dns, patch("urllib.request.urlopen") as mock_http:
            for ip in private_ips:
                sh = lookup_spamhaus_zen(ip, dqs_key="fake_key")
                ab = lookup_abuseipdb(ip, api_key="fake_key")
                bl = lookup_blocklist_de(ip)
                self.assertEqual(sh["status"], "PRIVATE_IP")
                self.assertEqual(ab["status"], "PRIVATE_IP")
                self.assertIn("RFC1918", bl["verdict"])
            mock_dns.assert_not_called()
            mock_http.assert_not_called()


class TestSqlSafety(unittest.TestCase):
    def test_sql_b64_handles_quotes_newlines_and_unicode(self):
        payload = "O'Reilly'; DROP TABLE security_incidents; -- \n ქართული • Suomi • Русский"
        expr = sql_b64(payload)
        self.assertTrue(expr.startswith("convert_from(decode('"))
        self.assertTrue(expr.endswith("', 'base64'), 'UTF8')"))
        self.assertNotIn("DROP TABLE", expr)


class TestPfSenseParser(unittest.TestCase):
    def test_valid_inbound_block(self):
        line = "<134>Nov 15 19:40:00 pfsense filterlog[41951]: 4,,,1000000103,igb0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,185.220.101.5,192.168.1.1,54321,22,0,S,123456789,,65535,,mss;sackOK"
        parsed = parse_filterlog_line(line)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["source_ip"], "185.220.101.5")
        self.assertEqual(parsed["destination_port"], 22)
        self.assertEqual(parsed["attack_label"], "SSH-Patator")

    def test_outbound_pass_ignored(self):
        line = "<134>Nov 15 19:40:00 pfsense filterlog[41951]: 4,,,1000000103,igb0,match,pass,out,4,0x0,,64,0,0,DF,6,tcp,60,192.168.1.10,8.8.8.8,54321,443,0,S,123456789,,65535,,mss"
        self.assertIsNone(parse_filterlog_line(line))


class TestBotRBACAndMarkdown(unittest.TestCase):
    def test_is_admin_fail_closed(self):
        self.assertFalse(is_admin(12345, admin_ids_raw=""))
        self.assertFalse(is_admin(None, admin_ids_raw="12345"))
        self.assertTrue(is_admin(12345, admin_ids_raw="12345, 67890"))
        self.assertTrue(is_admin("67890", admin_ids_raw="12345,67890"))
        self.assertFalse(is_admin(99999, admin_ids_raw="12345,67890"))

    def test_guest_read_only_mode(self):
        # Demo guest mode ON: any viewer allowed, but not admin
        self.assertTrue(is_allowed_viewer(99999, admin_ids_raw="12345", demo_guest_mode=True, guest_ids_raw=""))
        self.assertFalse(is_admin(99999, admin_ids_raw="12345"))

        # Demo guest mode OFF: only admins and explicit guest IDs allowed
        self.assertFalse(is_allowed_viewer(99999, admin_ids_raw="12345", demo_guest_mode=False, guest_ids_raw="777"))
        self.assertTrue(is_allowed_viewer(777, admin_ids_raw="12345", demo_guest_mode=False, guest_ids_raw="777"))
        self.assertTrue(is_allowed_viewer(12345, admin_ids_raw="12345", demo_guest_mode=False, guest_ids_raw=""))

    def test_markdown_to_telegram_html(self):
        md = "# Heading\n**Bold** and `code` with <tag> & ampersand\n- item 1"
        html = markdown_to_telegram_html(md, lang="en")
        self.assertIn("<b>Heading</b>", html)
        self.assertIn("<b>Bold</b>", html)
        self.assertIn("<code>code</code>", html)
        self.assertIn("&lt;tag&gt; &amp; ampersand", html)
        self.assertIn("• item 1", html)


if __name__ == "__main__":
    unittest.main()

"""Tests for SSRF protection and panel URL validation in ValhallaBot."""
from __future__ import annotations

import os
import sys
import unittest
from unittest.mock import MagicMock, patch

if "qrcode" not in sys.modules:
    sys.modules["qrcode"] = MagicMock()
if "telegram" not in sys.modules:
    sys.modules["telegram"] = MagicMock()
if "telegram.ext" not in sys.modules:
    sys.modules["telegram.ext"] = MagicMock()

import requests
from requests.adapters import HTTPAdapter

import services
services.init_mysql_pool = MagicMock()

from services.ssrf import SSRFError, SafeSession, validate_panel_url
from api.admin import PanelCreate, PanelUpdate


class TestSSRFProtection(unittest.TestCase):
    def test_disallowed_schemes(self):
        disallowed = [
            "ftp://panel.example.com",
            "file:///etc/passwd",
            "gopher://127.0.0.1:6379/_",
            "javascript:alert(1)",
            "data:text/html,evil",
            "ssh://panel.example.com",
            "",
            "   ",
        ]
        for url in disallowed:
            with self.subTest(url=url):
                with self.assertRaises(SSRFError):
                    validate_panel_url(url)

    def test_disallowed_loopback_and_localhost(self):
        loopback_urls = [
            "http://127.0.0.1:8000",
            "https://127.0.0.2:8443",
            "http://localhost:8000",
            "http://[::1]:8000",
            "http://[::ffff:127.0.0.1]:8000",
            "http://2130706433:8000",
            "http://0x7f000001:8000",
            "http://0.0.0.0:8000",
        ]
        for url in loopback_urls:
            with self.subTest(url=url):
                with self.assertRaises(SSRFError):
                    validate_panel_url(url)

    def test_disallowed_cloud_metadata(self):
        metadata_urls = [
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.169.253/",
            "http://[fd00:ec2::254]/",
            "http://100.100.100.200/",
            "http://metadata.google.internal/",
            "http://instance-data/",
        ]
        for url in metadata_urls:
            with self.subTest(url=url):
                with self.assertRaises(SSRFError):
                    validate_panel_url(url)

    def test_disallowed_private_networks_by_default(self):
        private_urls = [
            "http://10.0.0.1:8000",
            "http://172.16.0.1:8000",
            "http://192.168.1.1:8000",
            "http://100.64.0.1:8000",
            "http://[fc00::1]:8000",
        ]
        for url in private_urls:
            with self.subTest(url=url):
                with self.assertRaises(SSRFError):
                    validate_panel_url(url)

    def test_legitimate_public_panel_urls(self):
        # Public IP literal
        valid_ip = "https://93.184.216.34:8443/api"
        self.assertEqual(validate_panel_url(valid_ip), valid_ip)

        # Public domain resolved to a public IP
        fake_addr = [(2, 1, 6, "", ("93.184.216.34", 443))]
        with patch("socket.getaddrinfo", return_value=fake_addr):
            valid_domain = "https://panel.example.com/api"
            self.assertEqual(validate_panel_url(valid_domain), valid_domain)

    def test_preserves_explicitly_trusted_private_panels(self):
        # Trusted host name via TRUSTED_PANEL_HOSTS
        with patch.dict(os.environ, {"TRUSTED_PANEL_HOSTS": "panel.internal,192.168.1.100,10.20.0.0/16"}):
            self.assertEqual(validate_panel_url("http://panel.internal:8000"), "http://panel.internal:8000")
            self.assertEqual(validate_panel_url("http://192.168.1.100:8000"), "http://192.168.1.100:8000")
            self.assertEqual(validate_panel_url("http://10.20.30.40:8000"), "http://10.20.30.40:8000")
            # Untrusted private host is still blocked
            with self.assertRaises(SSRFError):
                validate_panel_url("http://192.168.1.200:8000")

        # ALLOW_PRIVATE_PANELS allows RFC1918 but still blocks metadata and loopback
        with patch.dict(os.environ, {"ALLOW_PRIVATE_PANELS": "true"}):
            self.assertEqual(validate_panel_url("http://10.0.0.5:8000"), "http://10.0.0.5:8000")
            self.assertEqual(validate_panel_url("http://192.168.1.50:8000"), "http://192.168.1.50:8000")
            # Loopback still blocked
            with self.assertRaises(SSRFError):
                validate_panel_url("http://127.0.0.1:8000")
            # Metadata still blocked
            with self.assertRaises(SSRFError):
                validate_panel_url("http://169.254.169.254/latest/meta-data/")

    def test_redirect_cannot_bypass_validation(self):
        class MockRedirectAdapter(HTTPAdapter):
            def __init__(self, redirect_to: str):
                super().__init__()
                self.redirect_to = redirect_to

            def send(self, request, **kwargs):
                resp = requests.Response()
                resp.status_code = 302
                resp.headers["location"] = self.redirect_to
                resp.url = request.url
                return resp

        # Redirect to cloud metadata
        session = SafeSession()
        session.mount("https://trusted.panel/", MockRedirectAdapter("http://169.254.169.254/latest/meta-data"))
        with patch.dict(os.environ, {"TRUSTED_PANEL_HOSTS": "trusted.panel"}):
            with self.assertRaises(SSRFError):
                session.get("https://trusted.panel/api")

        # Redirect to localhost
        session = SafeSession()
        session.mount("https://trusted.panel/", MockRedirectAdapter("http://127.0.0.1:8000/admin"))
        with patch.dict(os.environ, {"TRUSTED_PANEL_HOSTS": "trusted.panel"}):
            with self.assertRaises(SSRFError):
                session.get("https://trusted.panel/api")

    def test_api_panel_models_validate_urls(self):
        # PanelCreate rejects loopback
        with self.assertRaises(ValueError):
            PanelCreate(
                panel_url="http://127.0.0.1:8000",
                name="Evil Panel",
                panel_type="marzneshin",
                admin_username="admin",
                access_token="tok",
            )

        # PanelCreate rejects metadata
        with self.assertRaises(ValueError):
            PanelCreate(
                panel_url="http://169.254.169.254/latest/meta-data",
                name="Evil Panel",
                panel_type="marzneshin",
                admin_username="admin",
                access_token="tok",
            )

        # PanelUpdate rejects invalid sub_url
        with self.assertRaises(ValueError):
            PanelUpdate(sub_url="file:///etc/passwd")

        # PanelUpdate rejects loopback panel_url
        with self.assertRaises(ValueError):
            PanelUpdate(panel_url="http://localhost:8080")

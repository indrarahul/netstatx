"""Tests for _is_public_ip and _resolve_port."""

import pytest
from app import _is_public_ip, _resolve_port


class TestIsPublicIp:
    def test_public_ip(self):
        assert _is_public_ip("8.8.8.8") is True
        assert _is_public_ip("142.250.80.46") is True

    def test_private_rfc1918(self):
        assert _is_public_ip("10.0.0.1") is False
        assert _is_public_ip("172.16.0.1") is False
        assert _is_public_ip("192.168.1.1") is False

    def test_loopback(self):
        assert _is_public_ip("127.0.0.1") is False

    def test_wildcard(self):
        assert _is_public_ip("*") is False

    def test_empty(self):
        assert _is_public_ip("") is False

    def test_ipv6_public(self):
        assert _is_public_ip("2001:4860:4860::8888") is True

    def test_ipv6_loopback(self):
        assert _is_public_ip("::1") is False

    def test_link_local(self):
        assert _is_public_ip("169.254.1.1") is False
        assert _is_public_ip("fe80::1") is False


class TestResolvePort:
    def test_known_ports(self):
        assert _resolve_port("80") == "HTTP"
        assert _resolve_port("443") == "HTTPS"
        assert _resolve_port("22") == "SSH"
        assert _resolve_port("53") == "DNS"

    def test_unknown_high_port(self):
        # High ephemeral ports typically have no service name
        result = _resolve_port("59999")
        # May or may not resolve depending on system — just ensure no crash
        assert isinstance(result, str)

    def test_empty(self):
        assert _resolve_port("") == ""

    def test_wildcard(self):
        assert _resolve_port("*") == ""

    def test_non_numeric(self):
        assert _resolve_port("abc") == ""

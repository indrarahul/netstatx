"""Tests for _parse_lsof, _split_addr_port, _connection_key."""

import pytest
from app import _split_addr_port, _parse_lsof, _connection_key


class TestSplitAddrPort:
    def test_ipv4(self):
        assert _split_addr_port("192.168.1.1:443") == ("192.168.1.1", "443")

    def test_ipv6(self):
        assert _split_addr_port("[::1]:8080") == ("::1", "8080")

    def test_wildcard(self):
        assert _split_addr_port("*:80") == ("*", "80")

    def test_empty(self):
        assert _split_addr_port("") == ("", "")

    def test_no_port(self):
        assert _split_addr_port("192.168.1.1") == ("192.168.1.1", "")

    def test_ipv6_full(self):
        assert _split_addr_port("[2001:db8::1]:443") == ("2001:db8::1", "443")


class TestParseLsof:
    HEADER = "COMMAND     PID   USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n"

    def test_established(self):
        raw = (
            self.HEADER
            + "chrome    1234   user  10u  IPv4 0x1234      0t0  TCP 192.168.1.2:54321->142.250.80.46:443 (ESTABLISHED)\n"
        )
        result = _parse_lsof(raw)
        assert len(result) == 1
        c = result[0]
        assert c["process"] == "chrome"
        assert c["pid"] == 1234
        assert c["local_addr"] == "192.168.1.2"
        assert c["local_port"] == "54321"
        assert c["remote_addr"] == "142.250.80.46"
        assert c["remote_port"] == "443"
        assert c["state"] == "ESTABLISHED"
        assert c["protocol"] == "TCP"
        assert c["remote_service"] == "HTTPS"

    def test_listen(self):
        raw = (
            self.HEADER
            + "python3   5678   root   5u  IPv4 0xabcd      0t0  TCP *:8080 (LISTEN)\n"
        )
        result = _parse_lsof(raw)
        assert len(result) == 1
        c = result[0]
        assert c["state"] == "LISTEN"
        assert c["local_addr"] == "*"
        assert c["local_port"] == "8080"
        assert c["remote_addr"] == ""

    def test_empty_input(self):
        assert _parse_lsof("") == []

    def test_header_only(self):
        assert _parse_lsof(self.HEADER) == []

    def test_service_resolution(self):
        raw = (
            self.HEADER
            + "curl      9999   user   3u  IPv4 0xbeef      0t0  TCP 10.0.0.1:55555->8.8.8.8:53 (ESTABLISHED)\n"
        )
        result = _parse_lsof(raw)
        assert result[0]["remote_service"] == "DNS"

    def test_default_bytes(self):
        raw = (
            self.HEADER
            + "node      1111   user   8u  IPv4 0xdead      0t0  TCP 127.0.0.1:3000->127.0.0.1:5432 (ESTABLISHED)\n"
        )
        result = _parse_lsof(raw)
        assert result[0]["bytes_in"] == 0
        assert result[0]["bytes_out"] == 0


class TestConnectionKey:
    def test_format(self):
        c = {
            "pid": 100,
            "protocol": "TCP",
            "local_addr": "127.0.0.1",
            "local_port": "3000",
            "remote_addr": "10.0.0.1",
            "remote_port": "443",
        }
        key = _connection_key(c)
        assert key == "100|TCP|127.0.0.1:3000|10.0.0.1:443"

    def test_uniqueness(self):
        c1 = {
            "pid": 100, "protocol": "TCP",
            "local_addr": "127.0.0.1", "local_port": "3000",
            "remote_addr": "10.0.0.1", "remote_port": "443",
        }
        c2 = {
            "pid": 100, "protocol": "TCP",
            "local_addr": "127.0.0.1", "local_port": "3001",
            "remote_addr": "10.0.0.1", "remote_port": "443",
        }
        assert _connection_key(c1) != _connection_key(c2)

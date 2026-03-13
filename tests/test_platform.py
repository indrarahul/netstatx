"""Tests for _try_nettop, _parse_ss, and platform gating."""

import pytest
from unittest.mock import patch, MagicMock
from app import _try_nettop, _parse_ss


class TestTryNettop:
    def test_parse_output(self):
        mock_stdout = (
            ",bytes_in,bytes_out,\n"
            "chrome.1234,1000,2000\n"
            "chrome.1234,500,300\n"
            "node.5678,100,200\n"
        )
        mock_result = MagicMock()
        mock_result.returncode = 0
        mock_result.stdout = mock_stdout

        with patch("app.subprocess.run", return_value=mock_result):
            data = _try_nettop()

        assert data is not None
        # PID 1234 should aggregate: 1000+500=1500 in, 2000+300=2300 out
        assert data[1234]["bytes_in"] == 1500
        assert data[1234]["bytes_out"] == 2300
        assert data[5678]["bytes_in"] == 100
        assert data[5678]["bytes_out"] == 200

    def test_pid_aggregation(self):
        mock_stdout = (
            ",bytes_in,bytes_out,\n"
            "app.100,10,20\n"
            "app.100,30,40\n"
            "app.100,50,60\n"
        )
        mock_result = MagicMock()
        mock_result.returncode = 0
        mock_result.stdout = mock_stdout

        with patch("app.subprocess.run", return_value=mock_result):
            data = _try_nettop()

        assert data[100]["bytes_in"] == 90
        assert data[100]["bytes_out"] == 120

    def test_missing_binary(self):
        with patch("app.subprocess.run", side_effect=FileNotFoundError):
            assert _try_nettop() is None

    def test_nonzero_exit(self):
        mock_result = MagicMock()
        mock_result.returncode = 1
        mock_result.stdout = ""

        with patch("app.subprocess.run", return_value=mock_result):
            assert _try_nettop() is None

    def test_empty_output(self):
        mock_result = MagicMock()
        mock_result.returncode = 0
        mock_result.stdout = ""

        with patch("app.subprocess.run", return_value=mock_result):
            assert _try_nettop() is None


class TestParseSs:
    def test_basic_parsing(self):
        raw = (
            "State      Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
            'ESTAB      0      0      192.168.1.2:54321  142.250.80.46:443  users:(("chrome",pid=1234,fd=10))\n'
        )
        result = _parse_ss(raw)
        assert len(result) == 1
        c = result[0]
        assert c["local_addr"] == "192.168.1.2"
        assert c["local_port"] == "54321"
        assert c["remote_addr"] == "142.250.80.46"
        assert c["remote_port"] == "443"
        assert c["pid"] == 1234
        assert c["process"] == "chrome"
        assert c["state"] == "ESTABLISHED"

    def test_state_normalization(self):
        cases = [
            ("ESTAB", "ESTABLISHED"),
            ("TIME-WAIT", "TIME_WAIT"),
            ("CLOSE-WAIT", "CLOSE_WAIT"),
            ("FIN-WAIT-1", "FIN_WAIT1"),
            ("FIN-WAIT-2", "FIN_WAIT2"),
            ("SYN-SENT", "SYN_SENT"),
            ("SYN-RECV", "SYN_RECV"),
            ("LAST-ACK", "LAST_ACK"),
            ("LISTEN", "LISTEN"),
        ]
        for ss_state, expected in cases:
            raw = (
                "State      Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
                f'{ss_state}      0      0      10.0.0.1:80  10.0.0.2:50000  users:(("nginx",pid=99,fd=5))\n'
            )
            result = _parse_ss(raw)
            assert len(result) == 1, f"Failed for state {ss_state}"
            assert result[0]["state"] == expected, f"Expected {expected} for {ss_state}, got {result[0]['state']}"

    def test_empty_input(self):
        assert _parse_ss("") == []

    def test_header_only(self):
        raw = "State      Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
        assert _parse_ss(raw) == []


class TestPlatformDetection:
    def test_nettop_not_called_on_linux(self):
        """When _PLATFORM is Linux, _try_nettop should not be called in _sample."""
        with patch("app._PLATFORM", "Linux"), \
             patch("app._run_ss", return_value="") as mock_ss, \
             patch("app._run_lsof", return_value="") as mock_lsof, \
             patch("app._try_nettop") as mock_nettop, \
             patch("app._enrich_with_psutil", side_effect=lambda x: x), \
             patch("app._compute_rates", side_effect=lambda c, n: c), \
             patch("app._compute_system_rates", return_value={
                 "total_rx": 0, "total_tx": 0, "rx_rate": 0, "tx_rate": 0
             }), \
             patch("app._sse_broadcast"), \
             patch("app._user_location", {"lat": 0, "lon": 0}):
            from app import _sample
            _sample()
            mock_nettop.assert_not_called()

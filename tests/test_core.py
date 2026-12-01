import errno
import os
import socket
import tempfile
import unittest
from unittest import mock

from portpeek import core
from portpeek.local import _proc_start_ticks


class CheckPortTests(unittest.TestCase):
    def setUp(self):
        self.addresses = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", 0))
        ]
        self.sock = mock.MagicMock()
        self.sock.__enter__.return_value = self.sock

    def test_service_name_handles_invalid_system_database_encoding(self):
        error = UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")
        with mock.patch.object(core.socket, "getservbyport", side_effect=error):
            self.assertEqual(core.service_name(443), "-")

    def test_refused_connection_is_closed(self):
        self.sock.connect_ex.return_value = errno.ECONNREFUSED
        with (
            mock.patch.object(core.socket, "getaddrinfo", return_value=self.addresses),
            mock.patch.object(core.socket, "socket", return_value=self.sock),
        ):
            result = core.check_port("localhost", 80)

        self.assertEqual(result["status"], "closed")
        self.assertNotIn("error", result)

    def test_timed_out_connection_is_not_reported_as_closed(self):
        self.sock.connect_ex.return_value = errno.ETIMEDOUT
        with (
            mock.patch.object(core.socket, "getaddrinfo", return_value=self.addresses),
            mock.patch.object(core.socket, "socket", return_value=self.sock),
        ):
            result = core.check_port("localhost", 80)

        self.assertEqual(result["status"], "timeout")
        self.assertIn("error", result)

    def test_scan_resolves_host_once_for_all_ports(self):
        self.sock.connect_ex.return_value = errno.ECONNREFUSED
        with (
            mock.patch.object(core.socket, "getaddrinfo", return_value=self.addresses) as resolve,
            mock.patch.object(core.socket, "socket", return_value=self.sock),
        ):
            results = core.scan_target("localhost", [80, 443])

        resolve.assert_called_once_with("localhost", None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        self.assertEqual([row["status"] for row in results], ["closed", "closed"])

    def test_scan_caps_worker_count(self):
        ports = list(range(1, 101))
        futures = []
        for port in ports:
            future = mock.MagicMock()
            future.result.return_value = {"port": port, "status": "closed"}
            futures.append(future)
        pool = mock.MagicMock()
        pool.submit.side_effect = futures
        executor = mock.MagicMock()
        executor.__enter__.return_value = pool

        with (
            mock.patch.object(core.socket, "getaddrinfo", return_value=self.addresses),
            mock.patch.object(core, "ThreadPoolExecutor", return_value=executor) as make_pool,
            mock.patch.object(core, "as_completed", return_value=futures),
        ):
            results = core.scan_target("localhost", ports, workers=10000)

        make_pool.assert_called_once_with(max_workers=core.MAX_SCAN_WORKERS)
        self.assertEqual(len(results), len(ports))

    def test_resolution_failure_is_reported_for_each_port(self):
        with mock.patch.object(
            core.socket, "getaddrinfo", side_effect=socket.gaierror("name resolution failed")
        ):
            results = core.scan_target("missing.example", [80, 443])

        self.assertEqual([row["status"] for row in results], ["error", "error"])
        self.assertTrue(all(row["error"] for row in results))

    def test_free_block_ignores_unresolved_ports(self):
        ports = [3000, 3001, 3002]
        results = [
            {"port": 3000, "status": "closed"},
            {"port": 3001, "status": "timeout"},
            {"port": 3002, "status": "closed"},
        ]

        self.assertIsNone(core.find_free_block(ports, results, 2))
        self.assertEqual(core.find_free_block(ports, results, 1), [3000])

    def test_proc_stat_start_time_handles_spaces_and_parentheses_in_name(self):
        fields = ["S", *(str(i) for i in range(4, 23))]
        self.assertEqual(_proc_start_ticks(f"123 (worker ) with spaces) {' '.join(fields)}"), 22)

    def test_markdown_export_escapes_table_delimiters_and_line_breaks(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "report.md")
            core.export_results(
                path,
                [{"host": "dev|box\nsecondary", "port": 3000, "status": "open"}],
            )

            with open(path, encoding="utf-8") as report:
                content = report.read()

        self.assertIn("dev\\|box<br>secondary", content)


if __name__ == "__main__":
    unittest.main()

import contextlib
import io
import unittest
from unittest import mock

from portpeek import cli


class ScanExitCodeTests(unittest.TestCase):
    def test_timeout_returns_nonzero_exit_code(self):
        args = cli.build_parser().parse_args(["127.0.0.1:80", "--json"])
        result = {
            "host": "127.0.0.1",
            "port": 80,
            "status": "timeout",
            "service": "http",
            "error": "connection timed out",
        }

        with (
            mock.patch.object(cli, "scan_hosts", return_value=[result]),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            exit_code = cli.cmd_scan(args)

        self.assertEqual(exit_code, 1)


if __name__ == "__main__":
    unittest.main()

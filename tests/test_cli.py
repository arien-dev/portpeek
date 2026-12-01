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


class ArgumentValidationTests(unittest.TestCase):
    def test_rejects_invalid_numeric_options(self):
        invalid_options = (
            ["--timeout", "0"],
            ["--timeout", "nan"],
            ["--workers", "0"],
            ["--block", "-1"],
            ["--watch", "inf"],
            ["--max-latency", "-1"],
            ["-c", "0"],
            ["--interval", "0"],
        )
        for option in invalid_options:
            with self.subTest(option=option), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as exc:
                    cli.build_parser().parse_args(["3000", *option])
                self.assertEqual(exc.exception.code, 2)

    def test_accepts_valid_numeric_options(self):
        args = cli.build_parser().parse_args(
            ["3000", "--timeout", "0.5", "--workers", "4", "--block", "0", "--interval", "1.5"]
        )

        self.assertEqual(args.timeout, 0.5)
        self.assertEqual(args.workers, 4)
        self.assertEqual(args.block, 0)
        self.assertEqual(args.interval, 1.5)


if __name__ == "__main__":
    unittest.main()

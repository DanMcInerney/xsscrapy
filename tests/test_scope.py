import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from urllib.parse import parse_qs, urlsplit

from xsscrapy.pipelines import XSSCharFinder
from xsscrapy.scope import validate_http_url

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "xsscrapy.py"
SCRIPT_SPEC = importlib.util.spec_from_file_location("xsscrapy_cli", SCRIPT_PATH)
xsscrapy_cli = importlib.util.module_from_spec(SCRIPT_SPEC)
SCRIPT_SPEC.loader.exec_module(xsscrapy_cli)


class TargetURLTests(unittest.TestCase):
    def test_accepts_domains_ipv4_ipv6_and_loopback_urls(self):
        validate_http_url("https://example.com/")
        validate_http_url("http://192.168.1.20:8080/")
        validate_http_url("http://127.0.0.1:8080/")
        validate_http_url("https://[::1]/")
        validate_http_url("https://subdomain.example.com/path?q=1")

    def test_rejects_non_http_urls_and_invalid_ports(self):
        for url in (
            "file:///etc/passwd",
            "ftp://example.com/",
            "https://example.com:invalid/",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                validate_http_url(url)

    def test_report_filename_is_valid_for_ipv6_loopback(self):
        self.assertEqual(
            XSSCharFinder().get_filename("http://[::1]:8080/"),
            "ipv6-loopback.txt",
        )

    def test_report_filename_is_valid_for_other_ipv6_addresses(self):
        self.assertEqual(
            XSSCharFinder().get_filename("https://[2001:db8::1]/"),
            "ipv6-2001-db8--1.txt",
        )

    def test_target_file_supports_bare_hosts_and_deduplicates(self):
        with tempfile.TemporaryDirectory() as directory:
            target_file = Path(directory) / "targets.txt"
            target_file.write_text(
                "# authorized targets\n"
                "example.com\n"
                "https://example.com/\n"
                "http://192.168.1.20:8080/\n",
                encoding="utf-8",
            )
            self.assertEqual(
                xsscrapy_cli.load_targets(target_file),
                [
                    "https://example.com/",
                    "http://192.168.1.20:8080/",
                ],
            )


class LocalScanIntegrationTests(unittest.TestCase):
    def test_scanner_reports_a_local_reflection_without_spider_errors(self):
        repository = Path(__file__).resolve().parents[1]

        class ReflectionHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                values = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                reflected = next(iter(values.values()), [""])[0]
                body = f"<html><body><p>{reflected}</p></body></html>".encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), ReflectionHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        try:
            thread.start()
            environment = os.environ.copy()
            environment["SCRAPY_SETTINGS_MODULE"] = "xsscrapy.settings"
            environment["PYTHONPATH"] = str(repository)

            with tempfile.TemporaryDirectory(prefix="xsscrapy-test-") as directory:
                result = subprocess.run(
                    [
                        sys.executable,
                        str(repository / "xsscrapy.py"),
                        "-u",
                        f"http://127.0.0.1:{server.server_address[1]}/?q=seed",
                        "-r",
                        "0",
                    ],
                    cwd=directory,
                    env=environment,
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                output = result.stdout + result.stderr
                report = Path(directory) / "127.0.0.1.txt"

                self.assertEqual(result.returncode, 0, output)
                self.assertIn("Spider closed (finished)", output)
                self.assertIn("Vulnerabilities found: Yes.", output)
                self.assertIn(str(report.resolve()), output)
                self.assertNotIn("spider_exceptions/count", output)
                self.assertTrue(report.is_file())
                self.assertIn("Unfiltered:", report.read_text(encoding="utf-8"))
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_batch_file_scans_all_targets_and_only_writes_finding_reports(self):
        repository = Path(__file__).resolve().parents[1]

        class HostAwareHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                host = self.headers.get("Host", "")
                values = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                reflected = next(iter(values.values()), [""])[0]
                content = reflected if host.startswith("127.0.0.1") else "clean"
                body = f"<html><body><p>{content}</p></body></html>".encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), HostAwareHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        try:
            thread.start()
            environment = os.environ.copy()
            environment["SCRAPY_SETTINGS_MODULE"] = "xsscrapy.settings"
            environment["PYTHONPATH"] = str(repository)

            with tempfile.TemporaryDirectory(prefix="xsscrapy-batch-test-") as directory:
                target_file = Path(directory) / "targets.txt"
                port = server.server_address[1]
                target_file.write_text(
                    f"http://127.0.0.1:{port}/?q=seed\n"
                    f"http://localhost:{port}/?q=seed\n",
                    encoding="utf-8",
                )
                result = subprocess.run(
                    [
                        sys.executable,
                        str(repository / "xsscrapy.py"),
                        "-i",
                        str(target_file),
                        "-r",
                        "0",
                    ],
                    cwd=directory,
                    env=environment,
                    capture_output=True,
                    text=True,
                    timeout=90,
                )
                output = result.stdout + result.stderr
                report = Path(directory) / "127.0.0.1.txt"

                self.assertEqual(result.returncode, 0, output)
                self.assertIn("Completed batch: 2 target(s) scanned.", output)
                self.assertIn("Vulnerabilities found: Yes.", output)
                self.assertIn("Vulnerabilities found: No.", output)
                self.assertIn(str(report.resolve()), output)
                self.assertTrue(report.is_file())
                self.assertFalse((Path(directory) / "localhost.txt").exists())
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()

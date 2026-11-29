"""Verify enrollment and strict report acknowledgment handling with mocked HTTP."""

import json
import sys
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import Mock, patch

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from policy_client import PolicyClient


API = "https://approved.example.test/api"
ENROLLMENT_KEY = "synthetic-enrollment-key"
REDIRECT_URL = "https://other.example.test/enroll?key=" + ENROLLMENT_KEY


def enrollment_response(status, location=None):
    response = requests.Response()
    response.url = f"{API}/agent_register.php"
    response.status_code = status
    if location is not None:
        response.headers["Location"] = location
    response._content = b'{"api_token":"synthetic-issued-token","device_id":7}'
    response._content_consumed = True
    response.json = Mock(wraps=response.json)
    return response


def mock_http_adapter(response):
    def send(request, **options):
        response.request = request
        return response

    return patch.object(requests.adapters.HTTPAdapter, "send", side_effect=send)


class EnrollmentClientTests(unittest.TestCase):
    def test_redirects_are_rejected_without_sending_a_second_request(self):
        for status, location in [(301, REDIRECT_URL), (302, REDIRECT_URL), (303, REDIRECT_URL),
                                 (307, REDIRECT_URL), (308, REDIRECT_URL), (307, None)]:
            with self.subTest(status=status, location=location):
                client = PolicyClient(API, "LAB")
                response = enrollment_response(status, location)
                with mock_http_adapter(response) as send, redirect_stdout(StringIO()) as output:
                    self.assertIsNone(client.register(ENROLLMENT_KEY))
                send.assert_called_once()
                self.assertEqual(send.call_args.args[0].url, f"{API}/agent_register.php")
                response.json.assert_not_called()
                self.assertEqual(client.api_token, "")
                self.assertIn("Dung dia chi API truc tiep", output.getvalue())
                self.assertNotIn(ENROLLMENT_KEY, output.getvalue())
                self.assertNotIn("other.example.test", output.getvalue())

    def test_malformed_redirect_location_fails_without_printing_server_details(self):
        client = PolicyClient(API, "LAB")
        response = enrollment_response(307, REDIRECT_URL + "\xff")
        with mock_http_adapter(response) as send, redirect_stdout(StringIO()) as output:
            self.assertIsNone(client.register(ENROLLMENT_KEY))
        send.assert_called_once()
        response.json.assert_not_called()
        self.assertEqual(client.api_token, "")
        self.assertIn("Loi register", output.getvalue())
        self.assertNotIn(ENROLLMENT_KEY, output.getvalue())

    def test_direct_enrollment_installs_the_issued_token(self):
        client = PolicyClient(API + "/", "LAB")
        response = enrollment_response(201)
        with mock_http_adapter(response) as send:
            result = client.register(ENROLLMENT_KEY, os_info="Windows", username="lab-user")
        send.assert_called_once()
        request = send.call_args.args[0]
        self.assertEqual((request.method, request.url), ("POST", f"{API}/agent_register.php"))
        self.assertEqual(json.loads(request.body), {
            "hostname": "LAB", "enrollment_key": ENROLLMENT_KEY,
            "os_info": "Windows", "username": "lab-user", "agent_version": "1.0.0",
        })
        self.assertEqual(result["device_id"], 7)
        self.assertEqual(client.api_token, "synthetic-issued-token")

    def test_http_failures_preserve_diagnostics_and_suppress_server_details(self):
        for status, diagnostic in [(409, "Hostname da dang ky roi"), (403, "HTTP 403")]:
            with self.subTest(status=status):
                client = PolicyClient(API, "LAB")
                response = enrollment_response(status)
                response.reason = ENROLLMENT_KEY
                with mock_http_adapter(response), redirect_stdout(StringIO()) as output:
                    self.assertIsNone(client.register(ENROLLMENT_KEY))
                response.json.assert_not_called()
                self.assertEqual(client.api_token, "")
                self.assertIn(diagnostic, output.getvalue())
                self.assertNotIn(ENROLLMENT_KEY, output.getvalue())


class ReportAcknowledgmentTests(unittest.TestCase):
    def test_strict_ack_requires_http_201_and_positive_integer_id(self):
        client = PolicyClient(API, "LAB", "synthetic-token")
        event = {"hostname": "LAB", "exit_point_type": "USB", "action_taken": "ALLOWED"}
        valid = b'{"status":"ok","id":42}'
        for status, content, expected in (
            (201, valid, 42),
            (200, valid, None),
            (202, valid, None),
            (403, valid, None),
            (503, valid, None),
            (201, b"invalid JSON", None),
            (201, b'["ok",42]', None),
            (201, b'{"status":"error","id":42}', None),
            (201, b'{"status":"ok"}', None),
            (201, b'{"status":"ok","id":true}', None),
            (201, b'{"status":"ok","id":"42"}', None),
            (201, b'{"status":"ok","id":42.0}', None),
            (201, b'{"status":"ok","id":0}', None),
            (201, b'{"status":"ok","id":-1}', None),
        ):
            with self.subTest(status=status, content=content):
                response = requests.Response()
                response.url = f"{API}/agent_report.php"
                response.status_code = status
                response._content = content
                response._content_consumed = True
                with mock_http_adapter(response) as send:
                    self.assertEqual(client.send_report(event, require_ack=True), expected)
                send.assert_called_once()
                request = send.call_args.args[0]
                self.assertEqual((request.method, request.url), ("POST", response.url))
                self.assertEqual(json.loads(request.body), event)

    def test_strict_ack_with_redirects_disabled_submits_once(self):
        client = PolicyClient(API, "LAB", "synthetic-token")
        for status in (301, 302, 303, 307, 308):
            with self.subTest(status=status):
                response = requests.Response()
                response.url = f"{API}/agent_report.php"
                response.status_code = status
                response.headers["Location"] = f"{API}/other"
                response._content = b'{"status":"ok","id":42}'
                response._content_consumed = True
                with mock_http_adapter(response) as send:
                    self.assertIsNone(client.send_report(
                        {"hostname": "LAB"}, require_ack=True, allow_redirects=False,
                    ))
                send.assert_called_once()
                self.assertEqual(send.call_args.args[0].url, response.url)

    def test_strict_ack_timeout_emits_no_request_details_or_retry(self):
        client = PolicyClient(API, "LAB", "synthetic-token")
        with (patch.object(requests.adapters.HTTPAdapter, "send",
                           side_effect=requests.ReadTimeout("synthetic-token")) as send,
              redirect_stdout(StringIO()) as output):
            self.assertIsNone(client.send_report({"hostname": "LAB"}, require_ack=True))
        send.assert_called_once()
        self.assertEqual(output.getvalue(), "")

    def test_legacy_report_still_accepts_http_200_without_a_log_id(self):
        client = PolicyClient(API, "LAB", "synthetic-token")
        response = Mock(status_code=200)
        with patch("policy_client.requests.post", return_value=response) as post:
            self.assertIs(client.send_report({"hostname": "LAB"}), True)
        self.assertTrue(post.call_args.kwargs["allow_redirects"])
        response.json.assert_not_called()


class PolicyFetchDiagnosticsTests(unittest.TestCase):
    def test_fetch_error_omits_url_and_response_details(self):
        client = PolicyClient(API, "LAB", "synthetic-token")
        with (patch("policy_client.requests.get", side_effect=requests.ConnectionError(
                    f"{API}/agent_policy.php?token=synthetic-token")), redirect_stdout(StringIO()) as output):
            self.assertIsNone(client.get_policy())
        self.assertNotIn("synthetic-token", output.getvalue())
        self.assertNotIn(API, output.getvalue())
        self.assertEqual(output.getvalue().strip(), "[policy_client] Loi lay policy.")


if __name__ == "__main__":
    unittest.main()

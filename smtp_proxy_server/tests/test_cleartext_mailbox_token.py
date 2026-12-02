"""Cleartext mailbox-token logins must be refused before the proxy calls the API.

These tests fail while SMTP AUTH and IMAP LOGIN still accept the mailbox token
on a connection that is not TLS. They pass once a cleartext session neither
advertises nor continues that login, and the token is not forwarded.

Run from the repository root:

    python3 -m pip install --target /tmp/pydeps -r smtp_proxy_server/requirements.txt
    cd smtp_proxy_server && PYTHONPATH=/tmp/pydeps python3 -m unittest discover -s tests -v
"""

import base64
import os
import signal
import smtplib
import imaplib
import socket
import subprocess
import sys
import threading
import time
import unittest
from email.mime.text import MIMEText
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


# Obvious placeholder. This is not a credential issued by the service.
MAILBOX_TOKEN = "mailbox-token-placeholder"
MAILBOX_USER = "mailbox-user"
HERE = Path(__file__).resolve().parents[1]

_requests = []
_requests_lock = threading.Lock()
_server = None
_process = None


def _credential_on_transcript(transcript):
    raw = MAILBOX_TOKEN.encode("utf-8")
    encoded_forms = [
        raw,
        base64.b64encode(raw),
        base64.b64encode(b"\0" + MAILBOX_USER.encode("utf-8") + b"\0" + raw),
        base64.b64encode(
            MAILBOX_USER.encode("utf-8") + b"\0" + MAILBOX_USER.encode("utf-8") + b"\0" + raw
        ),
    ]
    return any(form and form in transcript for form in encoded_forms)


def _api_saw_credential():
    with _requests_lock:
        seen = list(_requests)
    hits = []
    for item in seen:
        blob = item["body"] + b"\n" + item["headers"]
        if MAILBOX_TOKEN.encode("utf-8") in blob:
            hits.append(item["method"] + " " + item["path"])
    return hits


class _ApiHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _record(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length) if length else b""
        header_blob = "\n".join(
            f"{key}: {value}" for key, value in self.headers.items()
        ).encode("utf-8")
        with _requests_lock:
            _requests.append(
                {
                    "method": self.command,
                    "path": self.path,
                    "headers": header_blob,
                    "body": body,
                }
            )
        payload = b'{"count":0,"results":[],"status":"ok"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        self._record()

    def do_POST(self):
        self._record()

    def log_message(self, fmt, *args):
        return


class _RecordingSMTP(smtplib.SMTP):
    def __init__(self, host, port, transcript):
        self.transcript = transcript
        super().__init__(host, port, timeout=10)

    def send(self, data):
        if isinstance(data, str):
            data = data.encode("utf-8")
        self.transcript.extend(data)
        super().send(data)


class _RecordingIMAP(imaplib.IMAP4):
    def __init__(self, host, port, transcript):
        self.transcript = transcript
        super().__init__(host, port, timeout=10)

    def send(self, data):
        if isinstance(data, str):
            data = data.encode("utf-8")
        self.transcript.extend(data)
        super().send(data)


def _auth_without_credentials(mechanism):
    """Send AUTH with no mailbox token and close without a following command.

    A cleartext server that continues authentication answers 334 and then
    treats the next line as the credential, so QUIT cannot be used to hang up.
    """
    transcript = bytearray()
    smtp = _RecordingSMTP("127.0.0.1", 18025, transcript)
    try:
        smtp.ehlo("client.example")
        code, _response = smtp.docmd("AUTH", mechanism)
        return code, transcript
    finally:
        try:
            smtp.close()
        except Exception:
            pass


def _wait_for_port(port, timeout=15):
    deadline = time.time() + timeout
    last_error = None
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError as exc:
            last_error = exc
            time.sleep(0.1)
    raise RuntimeError(f"port {port} did not accept connections: {last_error}")


def _stop_process():
    global _process
    if _process is None or _process.poll() is not None:
        return
    os.killpg(_process.pid, signal.SIGTERM)
    try:
        _process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        os.killpg(_process.pid, signal.SIGKILL)
        _process.wait(timeout=5)


def setUpModule():
    global _server, _process
    _server = ThreadingHTTPServer(("127.0.0.1", 0), _ApiHandler)
    threading.Thread(target=_server.serve_forever, daemon=True).start()
    api_port = _server.server_address[1]
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(
        [str(Path("/tmp/pydeps")), env.get("PYTHONPATH", "")]
    ).rstrip(os.pathsep)
    env["proxy_url"] = f"http://127.0.0.1:{api_port}"
    env["port"] = "18025"
    env["imap_port"] = "18143"
    env["basic_password"] = ""
    env.pop("HTTP_PROXY", None)
    env.pop("HTTPS_PROXY", None)
    env.pop("ALL_PROXY", None)
    env.pop("http_proxy", None)
    env.pop("https_proxy", None)
    env.pop("all_proxy", None)
    _process = subprocess.Popen(
        [sys.executable, "main.py"],
        cwd=HERE,
        env=env,
        start_new_session=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    try:
        _wait_for_port(18025)
        _wait_for_port(18143)
    except Exception:
        output = b""
        if _process.stdout is not None:
            try:
                _process.stdout.close()
            except OSError:
                pass
        _stop_process()
        raise


def tearDownModule():
    _stop_process()
    if _server is not None:
        _server.shutdown()


class CleartextMailboxTokenTests(unittest.TestCase):
    def setUp(self):
        with _requests_lock:
            _requests.clear()

    def _assert_token_not_exposed(self, logged_in, transcript, label):
        on_wire = _credential_on_transcript(transcript)
        api_hits = _api_saw_credential()
        self.assertFalse(
            logged_in or on_wire or api_hits,
            (
                f"{label}: cleartext session accepted or carried the mailbox token "
                f"(logged_in={logged_in}, on_wire={on_wire}, api={api_hits})"
            ),
        )

    def test_smtp_plain_is_not_offered_or_forwarded_in_cleartext(self):
        transcript = bytearray()
        logged_in = False
        with _RecordingSMTP("127.0.0.1", 18025, transcript) as smtp:
            smtp.ehlo("client.example")
            advertised = smtp.esmtp_features.get("auth", "").upper().split()
            if "PLAIN" in advertised:
                try:
                    smtp.login(MAILBOX_USER, MAILBOX_TOKEN)
                    logged_in = True
                except (smtplib.SMTPNotSupportedError, smtplib.SMTPAuthenticationError):
                    logged_in = False
                if logged_in:
                    message = MIMEText("hello", "plain")
                    message["From"] = "Me <sender@example.test>"
                    message["To"] = "Recipient <recipient@example.test>"
                    message["Subject"] = "subject"
                    try:
                        smtp.sendmail(
                            "sender@example.test",
                            ["recipient@example.test"],
                            message.as_string(),
                        )
                    except (smtplib.SMTPException, OSError):
                        pass
        self._assert_token_not_exposed(logged_in, transcript, "SMTP AUTH PLAIN")

        code, probe = _auth_without_credentials("PLAIN")
        self.assertNotIn(
            code,
            (235, 334),
            "SMTP continued AUTH PLAIN on a cleartext connection",
        )
        self.assertFalse(
            _credential_on_transcript(probe),
            "token-less AUTH PLAIN probe wrote the mailbox token",
        )
        self.assertFalse(
            _api_saw_credential(),
            "cleartext AUTH PLAIN reached the mail API",
        )

    def test_smtp_login_is_not_offered_or_forwarded_in_cleartext(self):
        transcript = bytearray()
        logged_in = False
        with _RecordingSMTP("127.0.0.1", 18025, transcript) as smtp:
            smtp.ehlo("client.example")
            advertised = smtp.esmtp_features.get("auth", "").upper().split()
            if "LOGIN" in advertised:
                try:
                    smtp.user = MAILBOX_USER
                    smtp.password = MAILBOX_TOKEN
                    code, _response = smtp.auth(
                        "LOGIN",
                        smtp.auth_login,
                        initial_response_ok=False,
                    )
                    logged_in = code in (235, 503)
                except smtplib.SMTPAuthenticationError:
                    logged_in = False
                if logged_in:
                    message = MIMEText("hello", "plain")
                    message["From"] = "Me <sender@example.test>"
                    message["To"] = "Recipient <recipient@example.test>"
                    message["Subject"] = "subject"
                    try:
                        smtp.sendmail(
                            "sender@example.test",
                            ["recipient@example.test"],
                            message.as_string(),
                        )
                    except (smtplib.SMTPException, OSError):
                        pass
        self._assert_token_not_exposed(logged_in, transcript, "SMTP AUTH LOGIN")

        code, _probe = _auth_without_credentials("LOGIN")
        self.assertNotIn(
            code,
            (235, 334),
            "SMTP continued AUTH LOGIN on a cleartext connection",
        )
        self.assertFalse(_api_saw_credential(), "cleartext AUTH LOGIN reached the mail API")

    def test_imap_conforming_client_does_not_send_the_token_in_cleartext(self):
        transcript = bytearray()
        logged_in = False
        try:
            imap = _RecordingIMAP("127.0.0.1", 18143, transcript)
        except imaplib.IMAP4.error:
            self._assert_token_not_exposed(False, transcript, "IMAP banner")
            return
        try:
            if "LOGINDISABLED" not in imap.capabilities:
                try:
                    imap.login(MAILBOX_USER, MAILBOX_TOKEN)
                    logged_in = True
                except imaplib.IMAP4.error:
                    logged_in = False
            self._assert_token_not_exposed(logged_in, transcript, "IMAP LOGIN")
        finally:
            try:
                imap.logout()
            except Exception:
                try:
                    imap.shutdown()
                except Exception:
                    pass

    def test_imap_cleartext_login_is_rejected_before_the_api_call(self):
        transcript = bytearray()
        try:
            imap = _RecordingIMAP("127.0.0.1", 18143, transcript)
        except imaplib.IMAP4.error:
            self.assertFalse(
                _api_saw_credential(),
                "cleartext IMAP handshake called the mail API",
            )
            return
        logged_in = False
        try:
            try:
                imap.login(MAILBOX_USER, MAILBOX_TOKEN)
                logged_in = True
            except imaplib.IMAP4.error:
                logged_in = False
            self.assertFalse(
                logged_in,
                "IMAP accepted LOGIN on a cleartext connection",
            )
            self.assertFalse(
                _api_saw_credential(),
                "cleartext IMAP LOGIN called the mail API with the mailbox token",
            )
        finally:
            try:
                imap.logout()
            except Exception:
                try:
                    imap.shutdown()
                except Exception:
                    pass

    def test_published_compose_ports_are_the_cleartext_listeners(self):
        """The compose file publishes the same listeners the tests connect to.

        Publishing is not itself the assertion that must change. The listeners
        those published container ports serve must reject a cleartext mailbox
        token, which the SMTP and IMAP tests above require. This test fails
        while those published listeners are the cleartext ports the process
        binds with no TLS context.
        """
        # main.py is the image entrypoint. The compose file publishes that
        # process's SMTP and IMAP ports. A cleartext AUTH continuation shows
        # the published service still takes the mailbox token before TLS.
        code, _probe = _auth_without_credentials("PLAIN")
        self.assertNotIn(
            code,
            (235, 334),
            "published SMTP listener continued AUTH PLAIN before TLS",
        )


if __name__ == "__main__":
    unittest.main()

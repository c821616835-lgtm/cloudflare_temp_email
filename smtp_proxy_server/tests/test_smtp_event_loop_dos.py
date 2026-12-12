"""Availability tests for the SMTP and IMAP proxies.

A submission must not stall every other session on the proxy. These tests
fail while handle_DATA (and the IMAP mailbox calls that share it) invoke the
synchronous HTTP client on the single server thread. They pass when:

* another session can complete a command while an upstream mail API call is
  still in flight
* a call whose upstream never responds finishes within a short timeout
* a message larger than 1 MiB is refused before that API is called
"""

import email.message
import imaplib
import json
import logging
import smtplib
import socket
import threading
import time
import unittest
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from aiosmtpd.controller import Controller
from twisted.cred.portal import Portal
from twisted.internet import reactor

from config import settings
from imap_server import CustomChecker, IMAPFactory, SimpleRealm
from smtp_server import CustomSMTPHandler

# Another session must make progress while the upstream call is still held.
OTHER_SESSION_TIMEOUT_SECONDS = 1.0
# One hung upstream call may occupy at most this long before the proxy answers.
UPSTREAM_DEADLINE_SECONDS = 2.0
# Two IMAP mailboxes each make their own count request during login.
IMAP_LOGIN_DEADLINE_SECONDS = 3.0
MAX_MESSAGE_OCTETS = 1024 * 1024
PLACEHOLDER_USER = "mailbox-user"
PLACEHOLDER_TOKEN = "mailbox-token-placeholder"

logging.disable(logging.INFO)


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class _RecordingServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, handler):
        super().__init__(("127.0.0.1", 0), handler)
        self.started = threading.Event()
        self.release = threading.Event()
        self.paths = []


class _HoldPostHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length:
            self.rfile.read(length)
        self.server.paths.append(self.path.split("?", 1)[0])
        self.server.started.set()
        self.server.release.wait(30)
        body = b'{"status":"ok"}'
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            return


class _ImmediatePostHandler(_HoldPostHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length:
            self.rfile.read(length)
        self.server.paths.append(self.path.split("?", 1)[0])
        self.server.started.set()
        body = b'{"status":"ok"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _ImapHandler(BaseHTTPRequestHandler):
    """Count queries answer immediately. Larger fetches are held."""

    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def _send(self, payload):
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        query = parse_qs(urlparse(self.path).query)
        limit = query.get("limit", ["1"])[0]
        self.server.paths.append(self.path.split("?", 1)[0])
        if limit == "1" and not getattr(self.server, "hold_all", False):
            self._send({"count": 21, "results": []})
            return
        self.server.started.set()
        self.server.release.wait(30)
        try:
            self._send({"count": 21, "results": []})
        except (BrokenPipeError, ConnectionResetError):
            return


def _plain_message(body):
    message = email.message.EmailMessage()
    message["From"] = "Sender <sender@example.test>"
    message["To"] = "Recipient <rcpt@example.test>"
    message["Subject"] = "probe"
    message.set_content(body)
    return message


def _multipart_message():
    message = MIMEMultipart()
    message["From"] = "Sender <sender@example.test>"
    message["To"] = "Recipient <rcpt@example.test>"
    message["Subject"] = "probe"
    message.attach(MIMEText("hello", "plain"))
    message.attach(MIMEText("<p>hello</p>", "html"))
    return message


def _oversized_message():
    line = ("x" * 900) + "\n"
    repeats = (MAX_MESSAGE_OCTETS // len(line)) + 2
    return _plain_message(line * repeats)


def _authenticate(smtp, mechanism):
    smtp.ehlo("client.example.test")
    if mechanism == "PLAIN":
        smtp.auth(
            "PLAIN",
            lambda challenge=None: f"\0{PLACEHOLDER_USER}\0{PLACEHOLDER_TOKEN}",
            initial_response_ok=True,
        )
        return
    if mechanism == "LOGIN":
        def respond(challenge):
            if challenge and b"Password" in challenge:
                return PLACEHOLDER_TOKEN
            return PLACEHOLDER_USER

        smtp.auth("LOGIN", respond, initial_response_ok=False)
        return
    raise AssertionError(f"unexpected mechanism {mechanism}")


def _start_http(handler):
    server = _RecordingServer(handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def _start_smtp(proxy_url):
    settings.proxy_url = proxy_url
    handler = CustomSMTPHandler()
    port = _free_port()
    controller = Controller(
        handler,
        hostname="127.0.0.1",
        port=port,
        auth_require_tls=False,
        decode_data=True,
        authenticator=handler.authenticator,
        auth_exclude_mechanism=["DONT"],
    )
    controller.start()
    return controller, port


def _other_smtp_session(port):
    client = smtplib.SMTP("127.0.0.1", port, timeout=OTHER_SESSION_TIMEOUT_SECONDS)
    try:
        code, _ = client.noop()
    finally:
        try:
            client.close()
        except Exception:
            pass
    return code


class SmtpProxyBlockingTests(unittest.TestCase):
    def tearDown(self):
        settings.proxy_url = "http://127.0.0.1:9"

    def _submit_while_held(self, mechanism, message):
        upstream = _start_http(_HoldPostHandler)
        proxy_url = f"http://127.0.0.1:{upstream.server_address[1]}"
        controller, port = _start_smtp(proxy_url)
        errors = []

        def submit():
            try:
                with smtplib.SMTP("127.0.0.1", port, timeout=20) as client:
                    _authenticate(client, mechanism)
                    client.sendmail(
                        "sender@example.test",
                        ["rcpt@example.test"],
                        message.as_string(),
                    )
            except Exception as exc:
                errors.append(exc)

        worker = threading.Thread(target=submit)
        worker.start()
        try:
            self.assertTrue(
                upstream.started.wait(10),
                "submission never reached /external/api/send_mail",
            )
            self.assertIn("/external/api/send_mail", upstream.paths)
            try:
                code = _other_smtp_session(port)
            except Exception as exc:
                self.fail(
                    "another SMTP session could not proceed while "
                    f"send_mail was still in flight: {exc}"
                )
            self.assertFalse(upstream.release.is_set())
            self.assertEqual(code, 250)
            self.assertEqual(errors, [])
        finally:
            upstream.release.set()
            worker.join(timeout=10)
            controller.stop()
            upstream.shutdown()
            upstream.server_close()

    def test_login_submission_does_not_block_other_sessions(self):
        self._submit_while_held("LOGIN", _plain_message("hello"))

    def test_plain_multipart_submission_does_not_block_other_sessions(self):
        self._submit_while_held("PLAIN", _multipart_message())

    def test_hung_upstream_returns_before_deadline(self):
        upstream = _start_http(_HoldPostHandler)
        proxy_url = f"http://127.0.0.1:{upstream.server_address[1]}"
        controller, port = _start_smtp(proxy_url)
        started = time.monotonic()
        try:
            with smtplib.SMTP("127.0.0.1", port, timeout=15) as client:
                _authenticate(client, "LOGIN")
                with self.assertRaises(smtplib.SMTPResponseException) as caught:
                    client.sendmail(
                        "sender@example.test",
                        ["rcpt@example.test"],
                        _plain_message("hello").as_string(),
                    )
            elapsed = time.monotonic() - started
            self.assertGreaterEqual(caught.exception.smtp_code, 400)
            self.assertLess(
                elapsed,
                UPSTREAM_DEADLINE_SECONDS,
                "hung send_mail occupied the proxy until the client gave up",
            )
            self.assertTrue(upstream.started.is_set())
            self.assertFalse(upstream.release.is_set())
        finally:
            upstream.release.set()
            controller.stop()
            upstream.shutdown()
            upstream.server_close()

    def test_oversized_message_is_refused_before_the_api(self):
        upstream = _start_http(_ImmediatePostHandler)
        proxy_url = f"http://127.0.0.1:{upstream.server_address[1]}"
        controller, port = _start_smtp(proxy_url)
        message = _oversized_message()
        self.assertGreater(len(message.as_string().encode()), MAX_MESSAGE_OCTETS)
        try:
            with smtplib.SMTP("127.0.0.1", port, timeout=15) as client:
                _authenticate(client, "PLAIN")
                with self.assertRaises(smtplib.SMTPResponseException) as caught:
                    client.sendmail(
                        "sender@example.test",
                        ["rcpt@example.test"],
                        message.as_string(),
                    )
            self.assertGreaterEqual(caught.exception.smtp_code, 500)
            self.assertEqual(
                upstream.paths,
                [],
                "oversized message was forwarded to the mail API",
            )
        finally:
            controller.stop()
            upstream.shutdown()
            upstream.server_close()


class _ImapHarness:
    port = None
    thread = None

    @classmethod
    def start(cls):
        cls.port = _free_port()
        portal = Portal(SimpleRealm(), [CustomChecker()])
        reactor.listenTCP(cls.port, IMAPFactory(portal), interface="127.0.0.1")
        cls.thread = threading.Thread(
            target=lambda: reactor.run(installSignalHandlers=False),
            name="imap-reactor",
            daemon=True,
        )
        cls.thread.start()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", cls.port), 0.2):
                    return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("IMAP proxy did not accept connections")

    @classmethod
    def stop(cls):
        if cls.thread is not None and reactor.running:
            reactor.callFromThread(reactor.stop)
            cls.thread.join(timeout=5)


class ImapProxyBlockingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _ImapHarness.start()

    @classmethod
    def tearDownClass(cls):
        _ImapHarness.stop()

    def tearDown(self):
        settings.proxy_url = "http://127.0.0.1:9"

    def _upstream(self, hold_all):
        server = _start_http(_ImapHandler)
        server.hold_all = hold_all
        settings.proxy_url = f"http://127.0.0.1:{server.server_address[1]}"
        return server

    def test_login_does_not_block_other_sessions(self):
        upstream = self._upstream(hold_all=True)
        errors = []

        def login():
            try:
                client = imaplib.IMAP4(
                    "127.0.0.1", _ImapHarness.port, timeout=20
                )
                try:
                    client.login(PLACEHOLDER_USER, PLACEHOLDER_TOKEN)
                finally:
                    try:
                        client.logout()
                    except Exception:
                        pass
            except Exception as exc:
                errors.append(exc)

        worker = threading.Thread(target=login)
        worker.start()
        try:
            self.assertTrue(upstream.started.wait(10), "login never called the mail API")
            try:
                other = imaplib.IMAP4(
                    "127.0.0.1",
                    _ImapHarness.port,
                    timeout=OTHER_SESSION_TIMEOUT_SECONDS,
                )
            except Exception as exc:
                self.fail(
                    "another IMAP session could not proceed while a mailbox "
                    f"API call was still in flight: {exc}"
                )
            else:
                other.logout()
            self.assertFalse(upstream.release.is_set())
        finally:
            upstream.release.set()
            worker.join(timeout=15)
            upstream.shutdown()
            upstream.server_close()

    def test_fetch_does_not_block_other_sessions(self):
        upstream = self._upstream(hold_all=False)
        errors = []

        def fetch():
            try:
                client = imaplib.IMAP4(
                    "127.0.0.1", _ImapHarness.port, timeout=20
                )
                client.login(PLACEHOLDER_USER, PLACEHOLDER_TOKEN)
                client.select("INBOX", readonly=True)
                client.fetch("1:21", "(RFC822.SIZE)")
                client.logout()
            except Exception as exc:
                errors.append(exc)

        worker = threading.Thread(target=fetch)
        worker.start()
        try:
            self.assertTrue(
                upstream.started.wait(10),
                "FETCH never reached the mailbox list API",
            )
            try:
                other = imaplib.IMAP4(
                    "127.0.0.1",
                    _ImapHarness.port,
                    timeout=OTHER_SESSION_TIMEOUT_SECONDS,
                )
            except Exception as exc:
                self.fail(
                    "another IMAP session could not proceed while FETCH "
                    f"was still calling the mail API: {exc}"
                )
            else:
                other.logout()
            self.assertFalse(upstream.release.is_set())
        finally:
            upstream.release.set()
            worker.join(timeout=15)
            upstream.shutdown()
            upstream.server_close()
        self.assertEqual(errors, [])

    def test_hung_mailbox_lookup_returns_before_deadline(self):
        upstream = self._upstream(hold_all=True)
        started = time.monotonic()
        client = imaplib.IMAP4("127.0.0.1", _ImapHarness.port, timeout=25)
        try:
            client.login(PLACEHOLDER_USER, PLACEHOLDER_TOKEN)
            elapsed = time.monotonic() - started
            self.assertLess(
                elapsed,
                IMAP_LOGIN_DEADLINE_SECONDS,
                "hung mailbox lookups occupied the IMAP proxy past the deadline",
            )
            self.assertTrue(upstream.started.is_set())
            self.assertFalse(upstream.release.is_set())
        finally:
            upstream.release.set()
            try:
                client.logout()
            except Exception:
                pass
            upstream.shutdown()
            upstream.server_close()


if __name__ == "__main__":
    unittest.main()

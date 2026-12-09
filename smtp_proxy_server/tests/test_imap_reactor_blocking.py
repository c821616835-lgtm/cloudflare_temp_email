"""IMAP sessions must stay responsive while a mailbox HTTP call is in flight.

The proxy serves every connection from one Twisted reactor thread. Logging in,
selecting or examining a folder, asking for STATUS, and fetching or copying
messages all call the mail HTTP API through a synchronous client. These tests
fail while that call occupies the reactor: a second, already logged-in session
cannot list its mailboxes, and a new connection cannot read the greeting,
until the API responds.

They pass once those API calls no longer run on the reactor thread. The mail
API is still contacted (the held request must arrive), and the other session
must finish while that request is unanswered.
"""

import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from config import settings  # noqa: E402
from imap_server import CustomChecker, IMAPFactory, Portal, SimpleRealm  # noqa: E402
from twisted.internet import reactor  # noqa: E402

MAILBOX_USER = "mailbox-user"
# Not a real credential. The proxy treats whatever the client sends as the
# mailbox bearer token and this suite's API does not check it.
MAILBOX_TOKEN = "placeholder-token"
LOGIN = f"LOGIN {MAILBOX_USER} {MAILBOX_TOKEN}"

# Victim must finish well inside the time a held API call keeps the reactor.
OTHER_SESSION_DEADLINE = 0.75


class _HoldGate:
    def __init__(self):
        self.lock = threading.Lock()
        self.armed = False
        self.holding = threading.Event()
        self.release = threading.Event()
        self.held_path = None
        self.paths = []

    def arm(self):
        with self.lock:
            self.release.clear()
            self.holding.clear()
            self.held_path = None
            self.armed = True


class _ApiHandler(BaseHTTPRequestHandler):
    gate = None

    def do_GET(self):
        hold = False
        with self.gate.lock:
            self.gate.paths.append(self.path)
            if self.gate.armed:
                self.gate.armed = False
                self.gate.held_path = self.path
                hold = True
        if hold:
            self.gate.holding.set()
            self.gate.release.wait(timeout=8)
        body = b'{"count":0,"results":[]}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        return


class _Imap:
    def __init__(self, host, port, timeout=5):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.buf = b""
        self.n = 0
        self.greeting = self._readline(timeout)

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def _readline(self, timeout):
        self.sock.settimeout(timeout)
        while b"\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                break
            self.buf += chunk
        if b"\n" not in self.buf:
            raise TimeoutError("IMAP connection closed before a full line")
        line, self.buf = self.buf.split(b"\n", 1)
        return line + b"\n"

    def command(self, text, timeout=5):
        self.n += 1
        tag = f"c{self.n}".encode("ascii")
        self.sock.sendall(tag + b" " + text.encode("ascii") + b"\r\n")
        lines = []
        while True:
            line = self._readline(timeout)
            lines.append(line)
            if line.startswith(tag + b" "):
                return tag, lines


def _ok(tag, lines):
    return lines[-1].startswith(tag + b" OK")


@pytest.fixture(scope="module")
def imap_service():
    gate = _HoldGate()
    _ApiHandler.gate = gate
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _ApiHandler)
    http_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    http_thread.start()

    settings.proxy_url = f"http://127.0.0.1:{httpd.server_address[1]}"
    portal = Portal(SimpleRealm(), [CustomChecker()])
    listening = reactor.listenTCP(0, IMAPFactory(portal), interface="127.0.0.1")
    reactor_thread = threading.Thread(
        target=lambda: reactor.run(installSignalHandlers=False),
        daemon=True,
    )
    reactor_thread.start()

    host = "127.0.0.1"
    port = listening.getHost().port
    # listenTCP binds before the reactor thread polls it. Wait for a greeting.
    probe = None
    last_error = None
    for _ in range(50):
        try:
            probe = _Imap(host, port)
            break
        except OSError as exc:
            last_error = exc
            time.sleep(0.05)
    if probe is None:
        raise RuntimeError(f"IMAP server did not accept a connection: {last_error}")
    probe.close()

    yield {
        "host": host,
        "port": port,
        "gate": gate,
    }

    gate.release.set()
    httpd.shutdown()
    reactor.callFromThread(reactor.stop)
    reactor_thread.join(timeout=5)


def _logged_in(service):
    client = _Imap(service["host"], service["port"])
    assert client.greeting.startswith(b"* OK"), client.greeting
    tag, lines = client.command(LOGIN)
    assert _ok(tag, lines), lines
    return client


def _run_blocking(service, setup, command, path_fragment):
    """Send `command` and require another session to list mail during its API call."""
    gate = service["gate"]
    victim = _logged_in(service)
    attacker = _Imap(service["host"], service["port"])
    try:
        assert attacker.greeting.startswith(b"* OK"), attacker.greeting
        for step in setup:
            tag, lines = attacker.command(step)
            assert _ok(tag, lines), lines

        gate.arm()
        result = {}

        def issue():
            try:
                result["response"] = attacker.command(command, timeout=8)
            except Exception as exc:  # noqa: BLE001 - reported through the assertion
                result["error"] = exc

        worker = threading.Thread(target=issue)
        worker.start()
        reached = gate.holding.wait(timeout=3)
        try:
            assert reached, (
                f"{command!r} never reached the mail API; "
                f"paths seen: {gate.paths}"
            )
            assert path_fragment in (gate.held_path or ""), gate.held_path
            try:
                tag, lines = victim.command('LIST "" "*"', timeout=OTHER_SESSION_DEADLINE)
            except TimeoutError:
                pytest.fail(
                    f"another logged-in IMAP session could not list mailboxes "
                    f"within {OTHER_SESSION_DEADLINE}s while {command!r} was "
                    f"still waiting on {gate.held_path}"
                )
            assert gate.holding.is_set(), (
                "the mail API request finished before the other session was served"
            )
            assert _ok(tag, lines), lines
        finally:
            gate.release.set()
        worker.join(timeout=8)
        assert "error" not in result, result.get("error")
        tag, lines = result["response"]
        assert _ok(tag, lines), lines
    finally:
        gate.release.set()
        victim.close()
        attacker.close()


# Every command that reaches httpx.get on the reactor thread.
# SEARCH and UID SEARCH are omitted: Twisted indexes the object returned by
# fetch() before iterating it, so the generator body that calls the API never
# runs. APPEND is omitted: SimpleMailbox has no addMessage, so the message
# count after a successful append is never reached. STORE does not call the API.
@pytest.mark.parametrize(
    ("name", "setup", "command", "path_fragment"),
    [
        ("login", [], LOGIN, "/api/mails"),
        ("select-inbox", [LOGIN], "SELECT INBOX", "/api/mails"),
        ("select-sent", [LOGIN], "SELECT SENT", "/api/sendbox"),
        ("examine-inbox", [LOGIN], "EXAMINE INBOX", "/api/mails"),
        ("examine-sent", [LOGIN], "EXAMINE SENT", "/api/sendbox"),
        ("status-inbox", [LOGIN], "STATUS INBOX (MESSAGES)", "/api/mails"),
        ("status-sent", [LOGIN], "STATUS SENT (MESSAGES)", "/api/sendbox"),
        (
            "fetch-inbox",
            [LOGIN, "SELECT INBOX"],
            "FETCH 1:* (FLAGS)",
            "/api/mails",
        ),
        (
            "fetch-sent",
            [LOGIN, "SELECT SENT"],
            "FETCH 1:* (FLAGS)",
            "/api/sendbox",
        ),
        (
            "uid-fetch-inbox",
            [LOGIN, "SELECT INBOX"],
            "UID FETCH 1:* (FLAGS)",
            "/api/mails",
        ),
        (
            "uid-fetch-sent",
            [LOGIN, "SELECT SENT"],
            "UID FETCH 1:* (FLAGS)",
            "/api/sendbox",
        ),
        (
            "copy-inbox",
            [LOGIN, "SELECT INBOX"],
            "COPY 1:* SENT",
            "/api/mails",
        ),
        (
            "uid-copy-inbox",
            [LOGIN, "SELECT INBOX"],
            "UID COPY 1:* SENT",
            "/api/mails",
        ),
    ],
    ids=[
        "login",
        "select-inbox",
        "select-sent",
        "examine-inbox",
        "examine-sent",
        "status-inbox",
        "status-sent",
        "fetch-inbox",
        "fetch-sent",
        "uid-fetch-inbox",
        "uid-fetch-sent",
        "copy-inbox",
        "uid-copy-inbox",
    ],
)
def test_other_session_lists_mail_during_api_call(
    imap_service, name, setup, command, path_fragment
):
    _run_blocking(imap_service, setup, command, path_fragment)


def test_new_connection_is_greeted_during_select(imap_service):
    """A connection opened while SELECT waits on the API still receives the greeting."""
    gate = imap_service["gate"]
    attacker = _logged_in(imap_service)
    try:
        gate.arm()
        result = {}

        def issue():
            try:
                result["response"] = attacker.command("SELECT INBOX", timeout=8)
            except Exception as exc:  # noqa: BLE001
                result["error"] = exc

        worker = threading.Thread(target=issue)
        worker.start()
        assert gate.holding.wait(timeout=3), gate.paths
        try:
            try:
                newbie = _Imap(
                    imap_service["host"],
                    imap_service["port"],
                    timeout=OTHER_SESSION_DEADLINE,
                )
            except TimeoutError:
                pytest.fail(
                    "a new IMAP connection received no greeting while SELECT "
                    "was still waiting on the mail API"
                )
            try:
                assert newbie.greeting.startswith(b"* OK"), newbie.greeting
                assert gate.holding.is_set()
            finally:
                newbie.close()
        finally:
            gate.release.set()
        worker.join(timeout=8)
        assert "error" not in result, result.get("error")
        tag, lines = result["response"]
        assert _ok(tag, lines), lines
    finally:
        gate.release.set()
        attacker.close()

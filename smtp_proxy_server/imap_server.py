import json
import logging
import httpx

from io import BytesIO
from twisted.mail import imap4
from zope.interface import implementer
from twisted.cred.portal import Portal, IRealm
from twisted.internet import protocol, reactor, defer, threads
from twisted.cred.checkers import ICredentialsChecker, IUsernamePassword
from twisted.cred.credentials import UsernamePassword
from twisted.cred.error import UnauthorizedLogin
from twisted.python.threadpool import ThreadPool

from config import settings
from parse_email import generate_email_model, parse_email
from models import EmailModel

_logger = logging.getLogger(__name__)
_logger.setLevel(logging.INFO)

MAILBOX_ENDPOINTS = {
    "INBOX": "/api/mails",
    "SENT": "/api/sendbox",
}

_api_pool = None


def _api_get(endpoint, password, limit, offset):
    """Blocking mail API request. Must only run in the API thread pool."""
    return httpx.get(
        f"{settings.proxy_url}{endpoint}?limit={limit}&offset={offset}",
        headers={
            "Authorization": f"Bearer {password}",
            "x-custom-auth": f"{settings.basic_password}",
            "Content-Type": "application/json"
        },
        timeout=settings.api_timeout,
    )


def run_blocking_api(func, *args):
    """Run a blocking mail API call off the reactor thread."""
    global _api_pool
    if _api_pool is None:
        _api_pool = ThreadPool(
            minthreads=0,
            maxthreads=max(1, settings.imap_api_threads),
            name="imap-api",
        )
        _api_pool.start()
        reactor.addSystemEventTrigger("during", "shutdown", _api_pool.stop)
    return threads.deferToThreadPool(reactor, _api_pool, func, *args)


@implementer(imap4.IMessage)
class SimpleMessage:

    def __init__(self, uid=None, email_model: EmailModel = None):
        self.uid = uid
        self.email = email_model
        self.subparts = self.email.subparts

    def getUID(self):
        return self.uid

    def getHeaders(self, negate, *names):
        self.got_headers = negate, names
        return {
            k.lower(): v
            for k, v in self.email.headers.items()
        }

    def isMultipart(self):
        return len(self.subparts) > 0

    def getSubPart(self, part):
        self.got_subpart = part
        return SimpleMessage(email_model=self.subparts[part])

    def getBodyFile(self):
        return BytesIO(self.email.body.encode("utf-8"))

    def getSize(self):
        return self.email.size

    def getFlags(self):
        return ["\\Seen"]

    def getInternalDate(self):
        return self.email.headers.get("Date", "Mon, 1 Jan 1900 00:00:00 +0000")


@implementer(imap4.IMailboxInfo, imap4.IMailbox)
class SimpleMailbox:

    def __init__(self, name, password, api_lock=None):
        self.name = name
        self.password = password
        # Serializes this session's API calls so one connection cannot
        # occupy more than one worker thread.
        self.api_lock = api_lock or defer.DeferredSemaphore(1)
        self.listeners = []
        self.addListener = self.listeners.append
        self.removeListener = self.listeners.remove
        self.message_count = 0

    def _fetch_message_count(self):
        """主动获取邮件总数 (runs in the API thread pool)"""
        endpoint = MAILBOX_ENDPOINTS.get(self.name)
        if endpoint is None:
            return None
        try:
            res = _api_get(endpoint, self.password, 1, 0)
            if res.status_code == 200:
                return res.json()["count"]
        except Exception as e:
            _logger.error(f"Failed to update message count for {self.name}: {e}")
        return None

    def _set_message_count(self, count):
        if count is not None:
            self.message_count = count
        return self.message_count

    def refreshMessageCount(self):
        d = self.api_lock.run(run_blocking_api, self._fetch_message_count)
        d.addCallback(self._set_message_count)
        return d

    def getFlags(self):
        return ["\\Seen"]

    def getUIDValidity(self):
        return 0

    def getMessageCount(self):
        # Called synchronously on the reactor thread; the count is refreshed
        # asynchronously on SELECT/EXAMINE, STATUS and FETCH.
        return self.message_count

    def getRecentCount(self):
        return 0

    def getUnseenCount(self):
        return 0

    def isWriteable(self):
        return 0

    def destroy(self):
        pass

    def getHierarchicalDelimiter(self):
        return "/"

    def requestStatus(self, names):
        # 在状态请求时也更新邮件总数
        def build_status(_):
            r = {}
            if "MESSAGES" in names:
                r["MESSAGES"] = self.getMessageCount()
            if "RECENT" in names:
                r["RECENT"] = self.getRecentCount()
            if "UIDNEXT" in names:
                r["UIDNEXT"] = self.getMessageCount() + 1
            if "UIDVALIDITY" in names:
                r["UIDVALIDITY"] = self.getUIDValidity()
            if "UNSEEN" in names:
                r["UNSEEN"] = self.getUnseenCount()
            return r

        return self.refreshMessageCount().addCallback(build_status)

    def fetch(self, messages, uid):
        """Fetch in the API thread pool; Twisted waits on the Deferred."""
        ranges = list(messages.ranges)

        def fetch_all():
            results = []
            for start, end in ranges:
                _logger.info(f"Fetching messages: {self.name}, range: {start}-{end}")
                results.extend(self.fetchGenerator(start, end))
            return results

        return self.api_lock.run(run_blocking_api, fetch_all)

    def fetchGenerator(self, start, end):
        """通用的邮件获取生成器 (runs in the API thread pool)"""
        start = max(start, 1)

        endpoint = MAILBOX_ENDPOINTS.get(self.name)
        if endpoint is None:
            return

        # 首先获取服务端邮件总数
        count_res = _api_get(endpoint, self.password, 1, 0)
        if count_res.status_code != 200:
            _logger.error(
                f"Failed to get {self.name} email count: "
                f"code=[{count_res.status_code}] text=[{count_res.text}]"
            )
            return

        total_count = count_res.json()["count"]
        self.message_count = total_count

        if total_count == 0 or start > total_count:
            return

        # 分批处理，每次获取一小批就立即返回
        batch_size = 20
        current_start = start
        current_end = min(end or total_count, total_count)

        while current_start <= current_end:
            batch_end = min(current_start + batch_size - 1, current_end)

            # 计算这一批的参数
            limit = batch_end - current_start + 1
            server_offset = total_count - batch_end
            server_offset = max(0, server_offset)

            _logger.info(
                f"Fetching batch: start={current_start}, end={batch_end}, "
                f"total_count={total_count}, limit={limit}, "
                f"server_offset={server_offset}"
            )

            res = _api_get(endpoint, self.password, limit, server_offset)
            if res.status_code != 200:
                _logger.error(
                    f"Failed to fetch {self.name} emails: "
                    f"code=[{res.status_code}] text=[{res.text}]"
                )
                break

            emails = res.json()["results"]
            for i, item in enumerate(reversed(emails)):
                uid = total_count - server_offset - len(emails) + i + 1
                if current_start <= uid <= batch_end:
                    if self.name == "INBOX":
                        email_model = parse_email(item["raw"])
                    elif self.name == "SENT":
                        email_model = generate_email_model(item)

                    # 立即返回这封邮件
                    yield (uid, SimpleMessage(uid, email_model))

            current_start = batch_end + 1

    def getUID(self, message):
        return message.uid

    def store(self, messages, flags, mode, uid):
        # IMailboxIMAP.store
        raise NotImplementedError


class Account(imap4.MemoryAccount):

    def __init__(self, user, password, api_lock=None):
        self.password = password
        self.api_lock = api_lock or defer.DeferredSemaphore(1)
        super().__init__(user)

    def isSubscribed(self, name):
        return name.upper() in ["INBOX", "SENT"]

    def _emptyMailbox(self, name, id):
        _logger.info(f"New mailbox: {name}, {id}")
        if name in MAILBOX_ENDPOINTS:
            return SimpleMailbox(name, self.password, self.api_lock)
        raise imap4.NoSuchMailbox(name.encode("utf-8"))

    def select(self, name, rw=1):
        return imap4.MemoryAccount.select(self, name)


class SimpleIMAPServer(imap4.IMAP4Server):
    def __init__(self, factory):
        imap4.IMAP4Server.__init__(self)
        self.factory = factory
        self.api_lock = defer.DeferredSemaphore(1)

    def authenticateLogin(self, user, passwd):
        if not self.portal:
            raise UnauthorizedLogin()
        return self.api_lock.run(
            self.portal.login,
            UsernamePassword(user, passwd),
            self.api_lock,
            imap4.IAccount,
        )

    def _cbSelectWork(self, mbox, cmdName, tag):
        if mbox is None or not hasattr(mbox, "refreshMessageCount"):
            return imap4.IMAP4Server._cbSelectWork(self, mbox, cmdName, tag)
        d = mbox.refreshMessageCount()
        d.addCallback(
            lambda _: imap4.IMAP4Server._cbSelectWork(self, mbox, cmdName, tag)
        )
        d.addErrback(self._ebSelectWork, cmdName, tag)
        return d

    def lineReceived(self, line):
        # _logger.info(f"Received: {line}")
        super().lineReceived(line)

    def sendLine(self, line):
        # _logger.info(f"Sent: {line}")
        super().sendLine(line)


@implementer(IRealm)
class SimpleRealm:
    def requestAvatar(self, avatarId, mind, *interfaces):
        res = json.loads(avatarId)
        api_lock = mind if isinstance(mind, defer.DeferredSemaphore) else None
        account = Account(res["username"], res["password"], api_lock)
        account.addMailbox("INBOX")
        account.addMailbox("SENT")
        return imap4.IAccount, account, lambda: None


class IMAPFactory(protocol.Factory):
    def __init__(self, portal):
        self.portal = portal

    def buildProtocol(self, addr):
        p = SimpleIMAPServer(self)
        p.portal = self.portal
        return p


@implementer(ICredentialsChecker)
class CustomChecker:
    credentialInterfaces = (IUsernamePassword,)

    def requestAvatarId(self, credentials):
        username = credentials.username.decode()
        password = credentials.password.decode()

        def check_token():
            try:
                res = _api_get(MAILBOX_ENDPOINTS["INBOX"], password, 1, 0)
            except Exception as e:
                _logger.error(f"Failed to verify IMAP login: {e}")
                return False
            return res.status_code == 200

        def on_checked(ok):
            if not ok:
                raise UnauthorizedLogin()
            return json.dumps({
                "username": username,
                "password": password,
            })

        return run_blocking_api(check_token).addCallback(on_checked)


def start_imap_server():
    _logger.info(f"Starting IMAP server on port {settings.imap_port}")
    portal = Portal(SimpleRealm(), [CustomChecker()])
    reactor.listenTCP(settings.imap_port, IMAPFactory(portal))
    reactor.run()


if __name__ == "__main__":
    _logger.info(f"Starting server settings[{settings}]")
    start_imap_server()

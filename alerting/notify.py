"""Alert delivery: Telegram, Slack and email.

Only alerts the pass has just created are delivered, so each alert goes out once;
a re-read that finds an alert already stored sends nothing. Delivery never holds
back storage: a failed send is reported in the pass summary under its channel,
and the alert stays in ti-alerts either way.

The alerter has no route out of its own. Every channel goes through the egress
proxy (HTTPS_PROXY), which allows only the hosts in egress/allowed-hosts.txt:
Telegram and Slack over HTTPS, and email as SMTP inside a CONNECT tunnel.

  Telegram  one message per alert            (Bot API sendMessage)
  Slack     one message per pass             (incoming webhook)
  email     one message per pass, a digest   (SMTP with STARTTLS, or SMTPS on 465)
"""
import base64
import logging
import os
import smtplib
import socket
import ssl
from email.message import EmailMessage
from urllib.parse import urlparse

import requests

log = logging.getLogger("alerting.notify")

SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
DASHBOARD = 'the Kibana "TI Lab · Alerts" dashboard'


class NotifyError(Exception):
    """The channel could not be reached this pass."""


def _on(env, key):
    return str(env.get(key, "false")).lower() in ("1", "true", "yes", "on")


def _mask(text, *secrets):
    text = str(text)
    for s in secrets:
        if s:
            text = text.replace(s, "[REDACTED]")
    return text


# ALERT_LANGUAGE: the words of a delivered alert. Values (domains, URLs, ids) and
# the stored alert itself are never translated.
LANGUAGES = ("en", "ar")
ARABIC = {
    "severity": {"low": "منخفضة", "medium": "متوسطة", "high": "عالية", "critical": "حرجة"},
    "rule": {
        "watchlist": "تهديد من قائمة المراقبة",
        "critical-ioc": "مؤشر حرج",
        "known-indicator": "مؤشر معروف مسبقاً",
        "telegram-ioc": "مؤشر نُشر في تيليجرام",
        "collector-failure": "فشل في دورة جمع",
        "dead-letter": "بيانات رفضها خط المعالجة",
    },
    "type": {"domain": "نطاق", "ipv4": "عنوان IP", "url": "رابط", "email": "بريد إلكتروني",
             "sha256": "بصمة ملف SHA-256", "md5": "بصمة ملف MD5"},
    "label": {"type": "النوع", "value": "القيمة", "source": "المصدر", "detail": "التفاصيل",
              "alert": "المعرّف"},
}


def format_alert(alert, lang="en"):
    if lang != "ar":
        lines = [f"[{str(alert.get('severity', '')).upper()}] {alert.get('rule')}",
                 str(alert.get("message", ""))]
        if alert.get("source"):
            lines.append(f"source: {alert['source']}")
        lines.append(f"alert: {alert.get('alert_id')}")
        return "\n".join(lines)

    words, label = ARABIC, ARABIC["label"]
    severity = words["severity"].get(alert.get("severity"), alert.get("severity"))
    lines = [f"[{severity}] {words['rule'].get(alert.get('rule'), alert.get('rule'))}"]
    if alert.get("matched_ioc"):
        ioc_type = alert.get("ioc_type")
        lines.append(f"{label['type']}: {words['type'].get(ioc_type, ioc_type)}")
        lines.append(f"{label['value']}: {alert['matched_ioc']}")
    else:
        # failures carry their reason in the message; it stays as the system wrote it
        lines.append(f"{label['detail']}: {alert.get('message', '')}")
    if alert.get("source"):
        lines.append(f"{label['source']}: {alert['source']}")
    lines.append(f"{label['alert']}: {alert.get('alert_id')}")
    return "\n".join(lines)


def more_line(count, lang="en"):
    if lang == "ar":
        return f"+{count} تنبيه آخر في هذه الدورة - راجع لوحة التنبيهات في Kibana"
    return f"+{count} more alert(s) this pass - see {DASHBOARD}"


class Notifier:
    """What every channel shares: which alerts qualify, and the per-pass cap."""
    channel = "notifier"

    def __init__(self, *, min_severity="high", max_per_pass=10, lang="en"):
        if min_severity not in SEVERITY_RANK:
            raise ValueError(f"{self.channel}: min_severity must be one of {', '.join(SEVERITY_RANK)}")
        if lang not in LANGUAGES:
            raise ValueError(f"ALERT_LANGUAGE must be one of {', '.join(LANGUAGES)}")
        self.min_rank = SEVERITY_RANK[min_severity]
        self.max_per_pass = max_per_pass
        self.lang = lang

    def select(self, alerts):
        return [a for a in alerts if SEVERITY_RANK.get(a.get("severity"), 0) >= self.min_rank]

    def blocks(self, alerts):
        """(texts for the alerts within the cap, how many were left out)."""
        chosen = self.select(alerts)
        return ([format_alert(a, self.lang) for a in chosen[:self.max_per_pass]],
                max(0, len(chosen) - self.max_per_pass))

    def send(self, alerts):
        """Deliver what qualifies; returns how many alerts were delivered."""
        raise NotImplementedError

    def send_report(self, text):
        """Deliver a report as it is, whatever the severity threshold."""
        raise NotImplementedError


# ------------------------------------------------------------------ Telegram

class TelegramNotifier(Notifier):
    channel = "telegram"
    URL = "https://api.telegram.org/bot{token}/sendMessage"
    MAX_TEXT = 4000          # Telegram refuses more than 4096 characters

    def __init__(self, token, chat_id, *, session=None, timeout=15, **kw):
        super().__init__(**kw)
        self.token, self.chat_id = token, str(chat_id)
        self.session = session or requests.Session()
        self.timeout = timeout

    def _post(self, text):
        try:
            resp = self.session.post(self.URL.format(token=self.token), timeout=self.timeout,
                                     json={"chat_id": self.chat_id, "text": text[:self.MAX_TEXT],
                                           "disable_web_page_preview": True})
            body = resp.json() if resp.content else {}
        except (requests.RequestException, ValueError) as e:
            # the token is part of the URL, and requests quotes the URL in its errors
            raise NotifyError(_mask(e, self.token)) from None
        if resp.status_code != 200 or not body.get("ok"):
            raise NotifyError(_mask(f"sendMessage: HTTP {resp.status_code}: "
                                    f"{body.get('description', '')}", self.token))

    def send(self, alerts):
        texts, more = self.blocks(alerts)
        for text in texts:
            self._post(text)
        if more:
            self._post(more_line(more, self.lang))
        return len(texts)

    def send_report(self, text):
        self._post(text)


# ------------------------------------------------------------------ Slack

class SlackNotifier(Notifier):
    channel = "slack"

    def __init__(self, webhook_url, *, session=None, timeout=15, **kw):
        super().__init__(**kw)
        self.url = webhook_url
        self.session = session or requests.Session()
        self.timeout = timeout

    def send(self, alerts):
        texts, more = self.blocks(alerts)
        if not texts:
            return 0
        body = "\n\n".join(texts)
        if more:
            body += "\n\n" + more_line(more, self.lang)
        try:
            resp = self.session.post(self.url, json={"text": body}, timeout=self.timeout)
        except requests.RequestException as e:
            # the webhook URL is the secret
            raise NotifyError(_mask(e, self.url)) from None
        if resp.status_code != 200:
            raise NotifyError(f"Slack webhook: HTTP {resp.status_code}: {resp.text[:200]}")
        return len(texts)

    def send_report(self, text):
        try:
            resp = self.session.post(self.url, json={"text": text}, timeout=self.timeout)
        except requests.RequestException as e:
            raise NotifyError(_mask(e, self.url)) from None
        if resp.status_code != 200:
            raise NotifyError(f"Slack webhook: HTTP {resp.status_code}: {resp.text[:200]}")


# ------------------------------------------------------------------ email

def tunnel(host, port, proxy_url, timeout):
    """A socket to host:port through an HTTP proxy's CONNECT, or direct with no proxy."""
    if not proxy_url:
        return socket.create_connection((host, port), timeout)
    proxy = urlparse(proxy_url)
    sock = socket.create_connection((proxy.hostname, proxy.port or 3128), timeout)
    request = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n"
    if proxy.username:
        cred = base64.b64encode(f"{proxy.username}:{proxy.password or ''}".encode()).decode()
        request += f"Proxy-Authorization: Basic {cred}\r\n"
    sock.sendall((request + "\r\n").encode())
    reply = b""
    while b"\r\n\r\n" not in reply:
        chunk = sock.recv(4096)
        if not chunk:
            break
        reply += chunk
    status = reply.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    if " 200" not in status:
        sock.close()
        raise OSError(f"egress proxy refused {host}:{port}: {status or 'no answer'}")
    return sock


class _TunnelSMTP(smtplib.SMTP):
    proxy_url = None

    def _get_socket(self, host, port, timeout):
        return tunnel(host, port, self.proxy_url, timeout)


class _TunnelSMTPS(smtplib.SMTP_SSL):
    proxy_url = None

    def _get_socket(self, host, port, timeout):
        raw = tunnel(host, port, self.proxy_url, timeout)
        return self.context.wrap_socket(raw, server_hostname=host)


class EmailNotifier(Notifier):
    channel = "email"

    def __init__(self, host, port, sender, recipients, *, user=None, password=None,
                 proxy_url=None, timeout=30, smtp_classes=None, **kw):
        super().__init__(**kw)
        self.host, self.port = host, int(port)
        self.sender, self.recipients = sender, list(recipients)
        self.user, self.password = user, password
        self.proxy_url, self.timeout = proxy_url, timeout
        self.smtp_classes = smtp_classes or (_TunnelSMTP, _TunnelSMTPS)

    def message(self, alerts):
        texts, more = self.blocks(alerts)
        if not texts:
            return None, 0
        chosen = self.select(alerts)
        top = max(chosen, key=lambda a: SEVERITY_RANK.get(a.get("severity"), 0))
        msg = EmailMessage()
        if self.lang == "ar":
            msg["Subject"] = (f"[TI Lab] {len(chosen)} تنبيه جديد، أعلاها "
                              f"{ARABIC['severity'].get(top.get('severity'), top.get('severity'))}")
        else:
            msg["Subject"] = (f"[TI Lab] {len(chosen)} new alert(s), "
                              f"highest {str(top.get('severity')).upper()}")
        msg["From"], msg["To"] = self.sender, ", ".join(self.recipients)
        body = "\n\n".join(texts)
        if more:
            body += "\n\n" + more_line(more, self.lang)
        msg.set_content(body)
        return msg, len(texts)

    def send(self, alerts):
        msg, count = self.message(alerts)
        if msg is None:
            return 0
        self._deliver(msg)
        return count

    def send_report(self, text):
        msg = EmailMessage()
        msg["Subject"] = text.split("\n", 1)[0]
        msg["From"], msg["To"] = self.sender, ", ".join(self.recipients)
        msg.set_content(text)
        self._deliver(msg)

    def _deliver(self, msg):
        plain, implicit_tls = self.smtp_classes
        cls = implicit_tls if self.port == 465 else plain
        cls.proxy_url = self.proxy_url
        context = ssl.create_default_context()
        try:
            if cls is implicit_tls:
                smtp = cls(self.host, self.port, timeout=self.timeout, context=context)
            else:
                smtp = cls(self.host, self.port, timeout=self.timeout)
            with smtp:
                if cls is plain:
                    smtp.starttls(context=context)      # never send the password in clear
                if self.user:
                    smtp.login(self.user, self.password or "")
                smtp.send_message(msg)
        except (smtplib.SMTPException, OSError) as e:
            raise NotifyError(_mask(f"SMTP {self.host}:{self.port}: {e}", self.password)) from None


# ------------------------------------------------------------------ config

def from_env(env):
    """The channels switched on in the environment; an incomplete one is an error."""
    notifiers = []
    cap = int(env.get("ALERT_NOTIFY_MAX_PER_PASS", "10"))
    lang = (env.get("ALERT_LANGUAGE") or "en").strip().lower()

    if _on(env, "ALERT_TELEGRAM_ENABLED"):
        token = (env.get("TELEGRAM_BOT_TOKEN") or "").strip()
        chat = (env.get("ALERT_TELEGRAM_CHAT_ID") or "").strip()
        if not token or not chat:
            raise ValueError("ALERT_TELEGRAM_ENABLED needs TELEGRAM_BOT_TOKEN and ALERT_TELEGRAM_CHAT_ID")
        notifiers.append(TelegramNotifier(
            token, chat, max_per_pass=cap, lang=lang,
            min_severity=env.get("ALERT_TELEGRAM_MIN_SEVERITY", "high")))

    if _on(env, "ALERT_SLACK_ENABLED"):
        url = (env.get("SLACK_WEBHOOK_URL") or "").strip()
        if not url.startswith("https://"):
            raise ValueError("ALERT_SLACK_ENABLED needs an https:// SLACK_WEBHOOK_URL")
        notifiers.append(SlackNotifier(
            url, max_per_pass=cap, lang=lang, min_severity=env.get("ALERT_SLACK_MIN_SEVERITY", "high")))

    if _on(env, "ALERT_EMAIL_ENABLED"):
        host = (env.get("SMTP_HOST") or "").strip()
        sender = (env.get("ALERT_EMAIL_FROM") or env.get("SMTP_USER") or "").strip()
        to = [a.strip() for a in (env.get("ALERT_EMAIL_TO") or "").split(",") if a.strip()]
        if not host or not sender or not to:
            raise ValueError("ALERT_EMAIL_ENABLED needs SMTP_HOST, ALERT_EMAIL_FROM and ALERT_EMAIL_TO")
        notifiers.append(EmailNotifier(
            host, env.get("SMTP_PORT") or 587, sender, to,
            user=(env.get("SMTP_USER") or "").strip() or None,
            password=env.get("SMTP_PASSWORD") or None,
            proxy_url=env.get("HTTPS_PROXY") or os.environ.get("HTTPS_PROXY"),
            max_per_pass=cap, lang=lang, min_severity=env.get("ALERT_EMAIL_MIN_SEVERITY", "high")))

    return notifiers

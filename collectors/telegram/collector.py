"""Telegram collector - messages from channels the lab's bot has been added to.

Uses the official Bot API only. It cannot read a channel the operator has not
explicitly added the bot to, which is the boundary that keeps this passive
collection rather than scraping: there is no session hijacking, no MTProto
client, no membership scraping.

The offset is kept in MongoDB, so getUpdates resumes where it left off instead
of re-reading (Telegram drops acknowledged updates after ~24h).
"""
import logging

from collectors.framework import Collector, CollectorError, Fetcher, extract_iocs, iso_timestamp

log = logging.getLogger("collector.telegram")

API_HOST = "api.telegram.org"
API_URL = "https://api.telegram.org/bot{token}/getUpdates?offset={offset}&limit={limit}&timeout=0"


def text_shape(text, entity_types=None):
    """What a message looks like, without what it says: for diagnosing extraction."""
    punct = sorted({f"U+{ord(c):04X}" for c in text
                    if not c.isalnum() and not c.isspace()})[:12]
    return {"length": len(text),
            "latin": sum(c.isascii() and c.isalpha() for c in text),
            "arabic": sum("\u0600" <= c <= "\u06ff" for c in text),
            "digits": sum(c.isdigit() for c in text),
            "symbols": punct, "entities": entity_types or []}


class TelegramCollector(Collector):
    name = "telegram"
    data_type = "TELEGRAM_MESSAGE"
    description = "open Telegram channels the lab bot was added to (Bot API)"

    def __init__(self, env=None):
        super().__init__(env)
        self._gateway = None          # injected by the runner for offset storage

    def load_config(self):
        channels = {item.strip().lower().lstrip("@")
                    for item in (self.var("CHANNELS", "") or "").split(",")
                    if item.strip()}
        keep_text = str(self.var("KEEP_MESSAGE_TEXT", "false")).lower() in ("1", "true", "yes", "on")
        return {"token": (self.env.get("TELEGRAM_BOT_TOKEN") or "").strip(),
                "channels": channels,
                "keep_text": keep_text,
                "limit": int(self.var("LIMIT", "100")),
                "min_interval": float(self.var("MIN_REQUEST_INTERVAL", "3"))}

    # offset persistence -----------------------------------------------------

    def _offset_store(self):
        from ingestion import Gateway
        if self._gateway is None:
            self._gateway = Gateway()
        return self._gateway._mongo_coll("collector_state")

    def _load_offset(self):
        store = self._offset_store()
        if store is None:
            return 0
        doc = store.find_one({"collector": self.name}) or {}
        return int(doc.get("offset", 0))

    def _save_offset(self, offset):
        store = self._offset_store()
        if store is not None:
            store.update_one({"collector": self.name},
                             {"$set": {"collector": self.name, "offset": offset}},
                             upsert=True)

    # ------------------------------------------------------------------------

    def fetch(self):
        if not self.config["token"]:
            raise CollectorError("TELEGRAM_BOT_TOKEN is not set")
        if not self.config["channels"]:
            raise CollectorError("COLLECTOR_TELEGRAM_CHANNELS is not set")
        fetcher = Fetcher(allowed_hosts={API_HOST}, min_interval=self.config["min_interval"])
        offset = self._load_offset()
        try:
            payload = fetcher.get_json(API_URL.format(token=self.config["token"],
                                                      offset=offset, limit=self.config["limit"]))
        except Exception as e:                      # noqa: BLE001
            # the token is part of the URL, and requests quotes the URL in its
            # errors - unmasked it would land in collector_runs and the logs
            reason = str(e).replace(self.config["token"], "[REDACTED_TOKEN]")
            raise CollectorError(f"getUpdates failed: {reason}") from None

        if not payload.get("ok"):
            raise CollectorError(f"Telegram API error: {payload.get('description')}")

        updates = payload.get("result", [])
        records, highest = [], offset
        for update in updates:
            highest = max(highest, int(update.get("update_id", 0)) + 1)
            message = (update.get("channel_post") or update.get("message")
                       or update.get("edited_channel_post"))
            if not message:
                continue
            chat = message.get("chat", {})
            channel = chat.get("username") or str(chat.get("id", "unknown"))
            if str(channel).lower().lstrip("@") not in self.config["channels"]:
                continue
            username = chat.get("username")
            message_url = (f"https://t.me/{username}/{message.get('message_id')}"
                           if username else None)
            text = message.get("text") or message.get("caption") or ""
            entities = message.get("entities") or message.get("caption_entities") or []
            # a word made into a link carries its URL here, not in the text
            hidden = [e["url"] for e in entities if e.get("type") == "text_link" and e.get("url")]
            records.append({
                "id": f"{chat.get('id')}:{message.get('message_id')}",
                "channel": channel,
                "channel_title": chat.get("title", ""),
                "content": "\n".join([text] + hidden),
                "entity_types": sorted({e.get("type", "") for e in entities}),
                "date": message.get("date"),
                "source": f"telegram:{channel}",
                "message_url": message_url,
            })
        if highest > offset:
            self._save_offset(highest)
        empty = sum(1 for r in records if not r["content"].strip())
        if empty:
            # counts only: the text itself never reaches a log
            log.info("telegram: %d of %d message(s) had no text or caption (media, stickers, "
                     "service messages); nothing to extract from them", empty, len(records))
        return records

    def derive(self, records):
        iocs = []
        for record in records:
            seen = iso_timestamp(record.get("date"))    # Unix seconds from the Bot API
            found = extract_iocs(record.get("content", ""))
            if not found and record.get("content", "").strip():
                log.info("telegram: message %s has text but no indicator; shape %s",
                         record.get("id"), text_shape(record["content"], record.get("entity_types")))
            for ioc in found:
                iocs.append({**ioc, "source": record["source"],
                             **({"first_seen": seen} if seen else {}),
                             "context_title": record.get("channel_title"),
                             **({"source_ref": record["message_url"]}
                                if record.get("message_url") else {})})
        return [("IOC", iocs)] if iocs else []

    def prepare_for_storage(self, records):
        if self.config["keep_text"]:
            return records
        # Store the channel, timestamp and public message link, while keeping
        # the message text only long enough for derive() to extract indicators.
        return [{k: v for k, v in record.items() if k not in ("content", "text", "caption")}
                for record in records]

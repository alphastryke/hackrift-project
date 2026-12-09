"""Database models and the save_analysis() helper (SQLite via SQLAlchemy).

The database is write-only from the app's point of view: nothing in the API
reads conversations back. Set SUREORNOT_DB to use another database
(e.g. postgresql+psycopg://user:pass@host/db).
"""
from __future__ import annotations

import logging
import os
import re
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

from sqlalchemy import (DateTime, Float, ForeignKey, Integer, String, Text,
                        UniqueConstraint, create_engine, select)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship

from . import privacy
from .detector import DETECTOR_VERSION

log = logging.getLogger("sureornot.db")

_ROOT = Path(__file__).resolve().parent.parent


def database_url(env=os.environ, root: Path = _ROOT) -> str:
    """SUREORNOT_DB, else the older SCAMSHIELD_DB name, else a SQLite file in the project folder.

    A scamshield.db created before the app was renamed keeps being used, so no stored data is left behind.
    """
    url = env.get("SUREORNOT_DB") or env.get("SCAMSHIELD_DB")
    if url:
        return url
    new, old = root / "sureornot.db", root / "scamshield.db"
    return f"sqlite:///{old if old.exists() and not new.exists() else new}"


DATABASE_URL = database_url()
engine = create_engine(DATABASE_URL, future=True)


class Base(DeclarativeBase):
    pass


class Conversation(Base):
    __tablename__ = "conversations"
    id: Mapped[int] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime)           # rounded to the hour
    channel: Mapped[str] = mapped_column(String(10))                 # sms | email | call | message
    source: Mapped[str] = mapped_column(String(20))                  # text_input | live_listen | audio_upload
    sender: Mapped[str | None] = mapped_column(String(64), nullable=True)   # salted hash, or "hidden"
    subject: Mapped[str | None] = mapped_column(Text, nullable=True)        # masked
    content: Mapped[str] = mapped_column(Text)                              # masked
    audio_type: Mapped[str | None] = mapped_column(String(10), nullable=True)  # e.g. ".mp3"; audio is never stored
    risk_score: Mapped[int] = mapped_column(Integer)
    risk_label: Mapped[str] = mapped_column(String(20))
    scam_type: Mapped[str | None] = mapped_column(String(30), nullable=True)
    topics: Mapped[str | None] = mapped_column(String(120), nullable=True)   # comma-separated risky topics
    detector_version: Mapped[str] = mapped_column(String(20))
    flags: Mapped[list["Flag"]] = relationship(back_populates="conversation", cascade="all, delete-orphan")


class Flag(Base):
    __tablename__ = "flags"
    id: Mapped[int] = mapped_column(primary_key=True)
    conversation_id: Mapped[int] = mapped_column(ForeignKey("conversations.id", ondelete="CASCADE"), index=True)
    category: Mapped[str] = mapped_column(String(30))
    weight: Mapped[float] = mapped_column(Float)
    reason: Mapped[str] = mapped_column(Text)
    evidence: Mapped[str] = mapped_column(Text)                      # masked
    conversation: Mapped[Conversation] = relationship(back_populates="flags")


class Indicator(Base):
    __tablename__ = "indicators"
    __table_args__ = (UniqueConstraint("type", "value"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    type: Mapped[str] = mapped_column(String(10))                    # phone | email | domain
    value: Mapped[str] = mapped_column(String(128))                  # hash for phone/email, plain for domain
    times_seen: Mapped[int] = mapped_column(Integer, default=0)
    times_flagged: Mapped[int] = mapped_column(Integer, default=0)


class ConversationIndicator(Base):
    __tablename__ = "conversation_indicators"
    conversation_id: Mapped[int] = mapped_column(ForeignKey("conversations.id", ondelete="CASCADE"), primary_key=True)
    indicator_id: Mapped[int] = mapped_column(ForeignKey("indicators.id"), primary_key=True)


def init_db() -> None:
    Base.metadata.create_all(engine)
    # lightweight migration: add columns introduced after a database was first created
    from sqlalchemy import inspect, text
    cols = {c["name"] for c in inspect(engine).get_columns("conversations")}
    if "topics" not in cols:
        with engine.begin() as conn:
            conn.execute(text("ALTER TABLE conversations ADD COLUMN topics VARCHAR(120)"))


# ---- scam type -----------------------------------------------------------

def classify_scam_type(label: str, flags: list[dict], text: str) -> str | None:
    if label == "low_risk":
        return None
    if label == "spam":
        return "promotional_spam"
    if label == "harmful":
        return "illegal_goods"
    cats = {f["category"] for f in flags}
    if "prize" in cats:
        return "prize_lottery"
    if "delivery" in cats:
        return "delivery_fee"
    if "romance_job" in cats:
        return "job_investment"
    if re.search(r"(?i)remote access|anydesk|teamviewer|tech support|(computer|device) (has been|is) (infected|hacked)", text):
        return "tech_support"
    if cats & {"call_script", "impersonation"}:
        return "impersonation"
    if cats & {"credentials", "link", "action", "sender"}:
        return "phishing"
    if "payment" in cats:
        return "payment_request"
    if "risky_topic" in cats:
        return "risky_content"
    return "other"


# ---- saving --------------------------------------------------------------

def _indicator(session: Session, type_: str, value: str, flagged: bool) -> Indicator:
    ind = session.scalar(select(Indicator).where(Indicator.type == type_, Indicator.value == value))
    if ind is None:
        ind = Indicator(type=type_, value=value, times_seen=0, times_flagged=0)
        session.add(ind)
    ind.times_seen += 1
    if flagged:
        ind.times_flagged += 1
    session.flush()
    return ind


def _domain(url: str) -> str | None:
    u = url if re.match(r"(?i)https?://", url) else "http://" + url
    try:
        return (urlparse(u).hostname or "").lower() or None
    except ValueError:
        return None


def save_analysis(*, result: dict, text: str, sender: str, subject: str, channel: str,
                  source: str, audio_type: str | None = None) -> None:
    """Store an anonymised copy of an analysis. Never raises: failures are logged without content."""
    try:
        flagged = result["label"] != "low_risk"
        topics = result.get("topics", [])
        sensitive = "self_harm" in topics   # never keep text that may come from someone in distress
        with Session(engine) as session, session.begin():
            conv = Conversation(
                created_at=privacy.hour_bucket(),
                channel=channel, source=source,
                sender=privacy.sender_for_storage(sender),
                subject=None if sensitive else (privacy.mask_text(subject) or None),
                content="[withheld: sensitive content]" if sensitive else privacy.mask_text(text),
                topics=",".join(topics) or None,
                audio_type=audio_type,
                risk_score=result["score"], risk_label=result["label"],
                scam_type=classify_scam_type(result["label"], result["flags"], text),
                # AI-scored results are marked so they aren't mistaken for rules output
                detector_version=("ai+" if result.get("engine") == "ai" else "") + DETECTOR_VERSION,
            )
            for f in result["flags"]:
                conv.flags.append(Flag(category=f["category"], weight=f["weight"], reason=f["reason"],
                                       evidence="[withheld]" if sensitive else privacy.mask_text(f["evidence"])))
            session.add(conv)
            session.flush()

            seen: set[tuple[str, str]] = set()
            def link(type_: str, value: str):
                if (type_, value) in seen:
                    return
                seen.add((type_, value))
                ind = _indicator(session, type_, value, flagged)
                session.add(ConversationIndicator(conversation_id=conv.id, indicator_id=ind.id))

            s = sender.strip()
            if s and s.lower() not in privacy.HIDDEN_SENDERS:
                link("email" if "@" in s else "phone", privacy.hash_identifier(s))
            for p in result.get("phones", []):
                link("phone", privacy.hash_identifier(p))
            for u in result.get("urls", []):
                d = _domain(u)
                if d:
                    link("domain", d)
    except Exception as e:  # storage must never break the analysis
        log.error("Could not save analysis (%s)", type(e).__name__)

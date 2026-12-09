"""Remove demo (sample) messages that were saved before samples stopped being stored.

    python -m app.purge_samples            # dry run: shows how many rows would be removed
    python -m app.purge_samples --delete   # actually delete them

Only rows whose stored content equals a masked sample message are removed. Indicator
counters are recalculated afterwards.
"""
from __future__ import annotations

import sys

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from . import db, privacy
from .samples import SAMPLES


def main(argv: list[str]) -> int:
    really = "--delete" in argv
    db.init_db()
    masked = {privacy.mask_text(s["text"]) for s in SAMPLES}
    with Session(db.engine) as session, session.begin():
        ids = list(session.scalars(select(db.Conversation.id).where(db.Conversation.content.in_(masked))))
        print(f"{len(ids)} sample conversation(s) found.")
        if not ids or not really:
            if ids:
                print("Dry run. Re-run with --delete to remove them.")
            return 0
        session.execute(delete(db.Flag).where(db.Flag.conversation_id.in_(ids)))
        session.execute(delete(db.ConversationIndicator).where(db.ConversationIndicator.conversation_id.in_(ids)))
        session.execute(delete(db.Conversation).where(db.Conversation.id.in_(ids)))
        session.flush()
        # recalculate indicator counters from what is left
        for ind in session.scalars(select(db.Indicator)):
            seen = session.scalar(select(func.count()).select_from(db.ConversationIndicator)
                                  .where(db.ConversationIndicator.indicator_id == ind.id))
            flagged = session.scalar(select(func.count()).select_from(db.ConversationIndicator)
                                     .join(db.Conversation, db.Conversation.id == db.ConversationIndicator.conversation_id)
                                     .where(db.ConversationIndicator.indicator_id == ind.id,
                                            db.Conversation.risk_label != "low_risk"))
            if seen == 0:
                session.delete(ind)
            else:
                ind.times_seen, ind.times_flagged = seen, flagged
        print(f"Deleted {len(ids)} conversation(s) and recalculated indicator counts.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

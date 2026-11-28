import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import KnowledgeEntry


_stop_words = {
    "about", "after", "also", "and", "are", "can", "could", "does", "explain", "from",
    "have", "help", "into", "just", "like", "more", "most", "please", "should", "that",
    "their", "then", "there", "this", "what", "when", "where", "which", "with", "would",
}


def retrieve_knowledge(db: Session, question: str, limit: int = 5) -> list[KnowledgeEntry]:
    """Return a small keyword-ranked set of reference entries for the user's question."""
    terms = {
        term
        for term in re.findall(r"[a-z0-9][a-z0-9+#.-]{1,}", question.casefold())
        if term not in _stop_words
    }
    if not terms:
        return []

    entries = list(db.scalars(select(KnowledgeEntry).order_by(KnowledgeEntry.updated_at.desc()).limit(500)))
    ranked: list[tuple[int, KnowledgeEntry]] = []
    for entry in entries:
        searchable = f"{entry.title} {entry.topic} {entry.content}".casefold()
        score = sum(searchable.count(term) for term in terms)
        if score:
            ranked.append((score, entry))
    ranked.sort(key=lambda result: (result[0], result[1].updated_at), reverse=True)
    return [entry for _, entry in ranked[:limit]]

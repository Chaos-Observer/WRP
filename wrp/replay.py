"""WRP v0.6 section 6. Classify an authenticated lookup inside the caller's transaction."""
from enum import Enum


class Outcome(str, Enum):
    NEW = 'NEW'
    REPLAY = 'REPLAY'
    ID_CONFLICT = 'ID_CONFLICT'
    HISTORY_REQUIRED = 'HISTORY_REQUIRED'


def classify(digest: str, saved_digest: str | None, *, absence_proven: bool) -> Outcome:
    """Only a proven miss permits a new decision. Inputs are opaque canonical digests."""
    if not isinstance(digest, str) or not digest or type(absence_proven) is not bool:
        raise ValueError('invalid lookup')
    if saved_digest is None:
        return Outcome.NEW if absence_proven else Outcome.HISTORY_REQUIRED
    if not isinstance(saved_digest, str) or not saved_digest:
        raise ValueError('invalid stored digest')
    return Outcome.REPLAY if saved_digest == digest else Outcome.ID_CONFLICT

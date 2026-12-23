"""W3-C1 logical capacity. The trusted adapter verifies control and quorum evidence."""
from .chunks import MAX_MANIFESTS, MAX_SNAPSHOT, Manifest
from .retention import RetainedArchive
from .witness import MAX_LOG, require

# W1 permits 128 entries. W3 reserves the final entry for a seal.
SEAL_BYTES = 128
REVOKE_BYTES = 1040
REVOKE_GROWTH = 40
MAX_REVOKED = 4096
NORMAL_MANIFESTS = MAX_MANIFESTS - 3
MAX_HELD_ROOTS = NORMAL_MANIFESTS - 1


def check_capacity(entries,log_bytes,snapshot_bytes,revoked_rows,*,revocation=False):
    """Check post-operation sizes. Caller must authenticate and preview the operation."""
    require(type(revocation) is bool and
            all(type(n) is int and n>=0 for n in (entries,log_bytes,snapshot_bytes,revoked_rows)),
            'capacity fields')
    require(entries<=127 and log_bytes<=MAX_LOG-SEAL_BYTES,'seal required')
    require(snapshot_bytes<=MAX_SNAPSHOT and revoked_rows<=MAX_REVOKED,'snapshot capacity')
    if not revocation:
        require(entries<=126 and log_bytes<=MAX_LOG-SEAL_BYTES-REVOKE_BYTES,'control log reserve')
        require(snapshot_bytes<=MAX_SNAPSHOT-REVOKE_GROWTH and revoked_rows<MAX_REVOKED,
                'control state reserve')


class CapacityArchive(RetainedArchive):
    """Schema 2. Limits apply to new roots only, inside the candidate transaction."""
    schema_version = 2

    def begin(self,raw,*,expected=None):
        return self._begin(raw,expected,limit=NORMAL_MANIFESTS)

    def begin_seal(self,raw,*,expected,revocation=False):
        """For verified signed seals only. The adapter verifies revocation before priority."""
        require(expected is not None and type(revocation) is bool,'seal admission')
        return self._begin(raw,expected,limit=MAX_MANIFESTS-(1 if revocation else 2))

    def begin_certified(self,raw,*,expected,header,verify):
        """Only a certified successor may consume the last manifest slot."""
        following,root = verify(expected,header)
        require(following.start>expected.start and root==Manifest.decode(raw).root,'snapshot digest')
        return self._begin(raw,expected,limit=MAX_MANIFESTS)

    def _check_hold(self,db,root):
        super()._check_hold(db,root)
        held = {r for r, in db.execute('SELECT DISTINCT root FROM holds')}
        require(len(held | {root})<=MAX_HELD_ROOTS,'held roots')

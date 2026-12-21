"""FS1-R8: authenticated discovery of the last archived R7 checkpoint."""
from agent_wire import sign
from core_wire import cbor, decode
from frame_control import ControlledMember
from frame_fence import inspect_grant, check_acks
from frame_retention import verify_prefix
from frame_stream_wire import FrameGroup
from identity_log import verify
from segment_wire import verifier
from witness_wire import Group, array, digest
from wrp.segments import Segment, state_hash
from wrp.witness import require

QUERY = b'WRP-FS1-R8-QUERY:'
REPORT = b'WRP-FS1-R8-REPORT:'


def query(owner, raw, acks, member, nonce):
    return cbor([raw, acks, sign(owner, QUERY, [digest(raw), member, nonce])])


class DiscoveryMember(ControlledMember):
    def discover(self, envelope):
        raw, acks, command = array(decode(envelope), 3)
        term, owner = inspect_grant(self.authority, self.group, raw)
        check_acks(self.group, raw, acks)
        body, sig = array(decode(command), 2)
        grant_id, target, nonce = array(body, 3)
        require(grant_id == digest(raw) and target == self.member and
                type(nonce) is bytes and len(nonce) == 32, 'query binding')
        verify(owner, QUERY, body, sig)
        return self.fence.execute(term, owner, lambda: self._report(grant_id, nonce))

    def _report(self, grant_id, nonce):
        store = self.store
        with store.transaction() as db:
            latest, _ = store._load(db)
            head = latest.group.cursor
            cursor = store.genesis
            require(head != cursor, 'no checkpoint')
            for position, header in db.execute('SELECT position,header FROM seals ORDER BY position'):
                if position == head.start:
                    break
                cursor, _ = store.verify(cursor, header)
            require(verify_prefix(store, db, cursor, header), 'retained prefix')
            cert, = db.execute('SELECT certificate FROM full_segments WHERE start=?',
                               (cursor.start,)).fetchone()
            snapshot, = db.execute('SELECT base FROM active WHERE id=1').fetchone()
            point = cbor([cursor.config, cursor.start, cert, snapshot])
        return sign(self.replica.key, REPORT, [self.member, grant_id, nonce, point])


def restore(fields, authority, raw, nonce, reports):
    """Only an exact, current, independently signed agreement may feed R7."""
    group = Group(fields)
    inspect_grant(authority, group, raw)
    require(type(nonce) is bytes and len(nonce) == 32, 'query binding')
    require(type(reports) is list and 2 <= len(reports) <= 3, 'discovery quorum')
    seen, selected = set(), None
    for encoded in reports:
        body, sig = array(decode(encoded), 2)
        member, binding, challenge, point = array(body, 4)
        require(member in group.members and member not in seen, 'report member')
        require(binding == digest(raw) and challenge == nonce, 'report binding')
        verify(member, REPORT, body, sig)
        require(selected is None or point == selected, 'checkpoint disagreement')
        seen.add(member)
        selected = point
    config, start, cert, snapshot = array(decode(selected), 4)
    cursor = Segment(config, start)
    if start == 0:
        require(cursor == Segment.genesis(group.config), 'discovery genesis')
    header = FrameGroup(fields, cursor).header(cert)
    _, expected = verifier(fields)(cursor, header)
    require(state_hash(snapshot) == expected, 'snapshot digest')
    return selected

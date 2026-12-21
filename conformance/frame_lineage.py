"""FS1-R9: verify signed prefix reports before selecting an R7 recovery point."""
from dataclasses import dataclass

from agent_wire import sign
from core_wire import cbor, decode
from frame_discovery import DiscoveryMember
from frame_fence import check_acks, inspect_grant
from frame_retention import verify_prefix
from frame_stream_wire import FrameGroup
from identity_log import verify
from segment_wire import verifier
from witness_wire import Group, array, digest
from wrp.segments import Segment, state_hash
from wrp.witness import require

QUERY = b'WRP-FS1-R9-QUERY:'
REPORT = b'WRP-FS1-R9-REPORT:'
MAX_SEALS = 24


def query(owner, raw, acks, member, nonce):
    return cbor([raw, acks, sign(owner, QUERY, [digest(raw), member, nonce])])


class LineageMember(DiscoveryMember):
    def discover(self, envelope):
        raw, acks, command = array(decode(envelope), 3)
        term, owner = inspect_grant(self.authority, self.group, raw)
        check_acks(self.group, raw, acks)
        body, sig = array(decode(command), 2)
        binding, target, nonce = array(body, 3)
        require(binding == digest(raw) and target == self.member and
                type(nonce) is bytes and len(nonce) == 32, 'query binding')
        verify(owner, QUERY, body, sig)
        return self.fence.execute(term, owner, lambda: self._lineage(binding, nonce))

    def _lineage(self, binding, nonce):
        store = self.store
        with store.transaction() as db:
            active, _ = store._load(db)
            cursor, headers, point = store.genesis, [], None
            for position, header in db.execute('SELECT position,header FROM seals ORDER BY position'):
                require(len(headers) < MAX_SEALS, 'lineage limit')
                headers.append(header)
                prior = cursor
                cursor, _ = store.verify(prior, header)
                require(position == cursor.start, 'header position')
            require(cursor == active.group.cursor, 'archive cursor')
            if headers:
                require(verify_prefix(store, db, prior, headers[-1]), 'retained prefix')
                cert, = db.execute('SELECT certificate FROM full_segments WHERE start=?',
                                   (prior.start,)).fetchone()
                snapshot, = db.execute('SELECT base FROM active WHERE id=1').fetchone()
                point = cbor([prior.config, prior.start, cert, snapshot])
        report = sign(self.replica.key, REPORT, [self.member, binding, nonce, headers, point])
        require(len(report) <= 65536, 'lineage limit')
        return report


@dataclass(frozen=True)
class RecoveryPlan:
    floor: Segment
    latest: Segment
    copies: int
    checkpoint: bytes | None
    repair: bytes | None


def compare(fields, authority, raw, nonce, reports):
    """Only the longest observed tip can be eligible. Never downgrade to a prefix."""
    group = Group(fields)
    inspect_grant(authority, group, raw)
    require(type(nonce) is bytes and len(nonce) == 32, 'query binding')
    require(type(reports) is list and 2 <= len(reports) <= 3, 'discovery quorum')
    seen, histories = set(), []
    verify_link = verifier(fields)
    for encoded in reports:
        body, sig = array(decode(encoded), 2)
        member, binding, challenge, headers, point = array(body, 5)
        require(member in group.members and member not in seen, 'report member')
        require(binding == digest(raw) and challenge == nonce, 'report binding')
        verify(member, REPORT, body, sig)
        seen.add(member)
        require(type(headers) is list and len(headers) <= MAX_SEALS, 'lineage limit')
        path = [Segment.genesis(group.config)]
        for header in headers:
            following, expected = verify_link(path[-1], header)
            path.append(following)
        if headers:
            config, position, cert, snapshot = array(decode(point), 4)
            require(Segment(config, position) == path[-2], 'point source')
            require(FrameGroup(fields, path[-2]).header(cert) == headers[-1], 'point header')
            require(state_hash(snapshot) == expected, 'snapshot digest')
        else:
            require(point is None, 'genesis point')
        histories.append((path, point))
    histories.sort(key=lambda item: len(item[0]), reverse=True)
    longest, tip = histories[0]
    for path, point in histories[1:]:
        require(path == longest[:len(path)], 'lineage conflict')
        if path == longest:
            require(point == tip, 'checkpoint disagreement')
    copies = sum(path == longest for path, _ in histories)
    return RecoveryPlan(histories[1][0][-1], longest[-1], copies,
                        tip if copies >= 2 else None, tip if copies == 1 else None)

"""FS1-R10: signed, one-segment reads for a lagging fixed member."""
from secrets import token_bytes

from agent_wire import sign
from core_wire import cbor, decode
from frame_control import ControlledMember, RECEIPT, receipts, request
from frame_fence import check_acks, inspect_grant
from frame_retention import verify_prefix
from frame_stream_wire import FrameGroup
from identity_log import verify
from segment_wire import verifier
from witness_wire import Group, array, digest
from wrp.segments import Segment, state_hash
from wrp.witness import require

QUERY = b'WRP-FS1-R10-QUERY:'
ANSWER = b'WRP-FS1-R10-ANSWER:'


def ref(cursor):
    return [cursor.config, cursor.start]


def read_request(owner, raw, acks, member, nonce, source):
    return cbor([raw, acks, sign(owner, QUERY, [digest(raw), member, nonce, source])])


class CatchupMember(ControlledMember):
    def discover(self, envelope):
        grant, acks, command = array(decode(envelope), 3)
        term, owner = inspect_grant(self.authority, self.group, grant)
        check_acks(self.group, grant, acks)
        body, sig = array(decode(command), 2)
        binding, member, nonce, source = array(body, 4)
        require(binding == digest(grant) and member == self.member and
                type(nonce) is bytes and len(nonce) == 32, 'query binding')
        verify(owner, QUERY, body, sig)
        return self.fence.execute(term, owner, lambda: self._answer(body, source))

    def _answer(self, body, source):
        self.replica.reload()
        if source is None:
            payload = ref(self.replica.cursor)
        else:
            cursor = Segment(*array(source, 2))
            store = self.store
            with store.transaction() as db:
                row = db.execute('SELECT certificate FROM full_segments WHERE start=?',
                                 (cursor.start,)).fetchone()
                require(row is not None, 'missing segment')
                cert = row[0]
                header = FrameGroup(store.fields, cursor).header(cert)
                following, expected = store.verify(cursor, header)
                require(verify_prefix(store, db, cursor, header), 'retained prefix')
                require(following.start <= self.replica.cursor.start, 'not installed')
                # A historical successor's initial snapshot moves out of active at its seal.
                row = db.execute('SELECT base FROM full_segments WHERE start=?',
                                 (following.start,)).fetchone()
                snapshot, = row or db.execute('SELECT base FROM active WHERE id=1').fetchone()
                require(state_hash(snapshot) == expected, 'snapshot digest')
                point = cbor([cursor.config, cursor.start, cert, snapshot])
                receipt = sign(self.replica.key, RECEIPT,
                               [self.member, body[0], 'archive', digest(point)])
                payload = [point, receipt]
        return sign(self.replica.key, ANSWER, [body, payload])


def checked(answer, raw, member, nonce, source):
    body, signature = array(decode(answer), 2)
    binding, payload = array(body, 2)
    require(cbor(binding) == cbor([digest(raw), member, nonce, source]), 'page binding')
    verify(member, ANSWER, body, signature)
    return payload


def catch_up(fields, owner, raw, acks, rpc, target, *, limit=8, install_op='control'):
    """Return (last installed cursor, at_observed_head). Re-read progress on every call."""
    group = Group(fields)
    require(type(target) is int and 0 <= target < 3 and type(limit) is int and
            1 <= limit <= 32, 'page limit')
    others = [i for i in range(3) if i != target]

    def read(i, source=None):
        nonce = token_bytes(32)
        member = group.members[i]
        msg = read_request(owner, raw, acks, member, nonce, source)
        return checked(rpc(i, 'discover', msg), raw, member, nonce, source)

    def position(i):
        return Segment(*array(read(i), 2))

    cursor = position(target)
    end = position(others[0])
    require(position(others[1]) == end, 'source disagreement')
    require(cursor.start <= end.start, 'target ahead')
    for _ in range(limit):
        if cursor == end:
            return cursor, True
        require(cursor.start < end.start, 'cursor conflict')
        pages = [array(read(i, ref(cursor)), 2) for i in others]
        point, receipt = pages[0]
        require(point == pages[1][0], 'page disagreement')
        proofs = [receipt, pages[1][1]]
        require(receipts(group, raw, 'archive', point, proofs, 2)
                == {group.members[i] for i in others}, 'source pair')
        config, start, cert, snapshot = array(decode(point), 4)
        require(Segment(config, start) == cursor, 'page source')
        header = FrameGroup(fields, cursor).header(cert)
        following, expected = verifier(fields)(cursor, header)
        require(state_hash(snapshot) == expected and
                (following.start < end.start or following == end), 'page successor')
        for step, evidence, op in [('archive', [], 'control'), ('install', proofs, install_op)]:
            msg = request(owner, raw, acks, group.members[target], step, point, evidence)
            reply = rpc(target, op, msg)
            require(receipts(group, raw, step, point, [reply], 1) == {group.members[target]},
                    'target receipt')
        cursor = following
    return cursor, cursor == end

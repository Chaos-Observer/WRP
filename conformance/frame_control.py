"""FS1-R7. Term-bound archive, installation and retirement on fixed witnesses."""
from contextlib import closing

from agent_wire import sign
from core_wire import cbor, decode
from frame_archive import FrameArchive
from frame_fence import FencedVoter, check_acks, inspect_grant
from frame_retention import verify_prefix
from frame_stream_wire import FrameGroup, FrameReplica
from identity_log import verify
from witness_wire import array, digest
from wrp.segments import Segment, state_hash
from wrp.witness import require

COMMAND = b'WRP-FS1-R7-COMMAND:'
RECEIPT = b'WRP-FS1-R7-RECEIPT:'


def request(owner, grant, acks, member, phase, checkpoint, proofs):
    body = [digest(grant), member, phase, checkpoint, proofs]
    return cbor([grant, acks, sign(owner, COMMAND, body)])


def receipts(group, grant, phase, checkpoint, proofs, count):
    require(type(proofs) is list and count <= len(proofs) <= 3, 'receipt count')
    seen = set()
    for raw in proofs:
        body, sig = array(decode(raw), 2)
        member, binding, step, point = array(body, 4)
        require(member in group.members and member not in seen, 'receipt member')
        require(binding == digest(grant) and step == phase and point == digest(checkpoint),
                'receipt binding')
        verify(member, RECEIPT, body, sig)
        seen.add(member)
    return seen


class DeferredReplica(FrameReplica):
    """Install never implicitly deletes history. Only the fenced handler retires it."""
    def prune(self):
        return

    def retire(self):
        super().prune()


class ControlledMember(FencedVoter):
    def __init__(self, folder, plan, fields, secret, authority, *, create=False):
        replica = DeferredReplica(folder, plan, fields, secret, create=create)
        super().__init__(replica, authority, create=create)
        self.store = FrameArchive(folder/'retained.db', plan, fields, create=create)

    def control(self, envelope):
        raw, acks, command = array(decode(envelope), 3)
        term, owner = inspect_grant(self.authority, self.group, raw)
        check_acks(self.group, raw, acks)
        body, sig = array(decode(command), 2)
        binding, target, step, point, proofs = array(body, 5)
        require(binding == digest(raw) and target == self.member, 'control binding')
        verify(owner, COMMAND, body, sig)
        return self.fence.execute(term, owner, lambda: self._apply(raw, step, point, proofs))

    def _apply(self, raw, step, point, proofs):
        config, start, cert, snapshot = array(decode(point), 4)
        cursor = Segment(config, start)
        r = self.replica
        r.reload()
        header = FrameGroup(r.fields, cursor).header(cert)
        following, expected = r.verify(cursor, header)
        require(state_hash(snapshot) == expected, 'snapshot digest')
        require(r.cursor in (cursor, following), 'control cursor')
        if r.cursor == following:
            self._installed(cursor, following, header, snapshot)
        if step == 'archive':
            require(proofs == [], 'archive proofs')
            self.store.publish(cursor, cert)
        elif step == 'install':
            receipts(self.group, raw, 'archive', point, proofs, 2)
        elif step == 'prune':
            receipts(self.group, raw, 'install', point, proofs, 3)
        else:
            raise ValueError('control phase')
        with self.store.transaction() as db:
            require(verify_prefix(self.store, db, cursor, header), 'retained prefix')
            if step == 'install':
                require(r.install(header, snapshot) == following.start, 'install position')
            if step != 'archive':
                self._installed(cursor, following, header, snapshot)
            if step == 'prune':
                r.retire()
        return sign(r.key, RECEIPT, [self.member, digest(raw), step, digest(point)])

    def _installed(self, cursor, following, header, snapshot):
        r = self.replica
        r.reload()
        require(r.cursor == following and r.base == snapshot, 'installed state')
        with closing(r.archive.open()) as db:
            rows = db.execute('SELECT pos,config,header FROM chain ORDER BY pos DESC LIMIT 2').fetchall()
        require(len(rows) == 2 and rows[0][2] == header and
                rows[1][:2] == (cursor.start, cursor.config), 'installed link')

"""FS1-R3 recovery for one local group with two archives and three witnesses."""
from core_wire import cbor, decode
from frame_retention import FrameRetention, RetainedFrameReplica
from frame_stream_wire import FrameGroup, FrameProjection
from segment_wire import verifier
from witness_wire import Group, array
from wrp.seal_journal import SealJournal
from wrp.segments import Segment, state_hash
from wrp.witness import require


class CoordinatedReplica(RetainedFrameReplica):
    def install_only(self, header, snapshot):
        self.defer_cleanup = True
        try:
            return super().install(header, snapshot)
        finally:
            self.defer_cleanup = False

    def prune(self):
        if not getattr(self, 'defer_cleanup', False):
            super().prune()


class FrameCoordinator:
    def __init__(self, path, archives, replicas, *, create=False):
        self.archives, self.replicas = tuple(archives), tuple(replicas)
        require(len(self.archives) == 2, 'archive count')
        self.retention = FrameRetention(self.archives)
        self.plan, self.fields = decode(self.retention.plan), decode(self.retention.fields)
        group = Group(self.fields)
        from check_identity import public
        require(len(self.replicas) == len(group.members), 'replica binding')
        self.participants = tuple(r for r in self.replicas if r is not None)
        require(len(self.participants) >= self.minimum_installs, 'install quorum')
        for replica, member in zip(self.replicas, group.members):
            if replica is None:
                continue
            require(isinstance(replica, CoordinatedReplica) and public(replica.key) == member
                    and cbor(replica.fields) == self.retention.fields
                    and cbor(replica.plan) == self.retention.plan, 'replica binding')
            replica.retention = self.retention
        self.journal = SealJournal(path, Segment.genesis(group.config), create=create)

    minimum_installs = 3

    def _member(self, index):
        require(type(index) is int and 0 <= index < len(self.replicas), 'member index')
        replica = self.replicas[index]
        if replica is None:
            raise ConnectionError('offline member')
        return replica

    def vote(self, index, raw, snapshot):
        def process(cursor):
            replica = self._member(index)
            replica.reload()
            require(replica.cursor == cursor, 'journal cursor')
            return replica.vote(raw, snapshot)
        return self.journal.active(process)

    def _validate(self, cursor, payload):
        config, start, certificate, snapshot = array(decode(payload), 4)
        require(Segment(config, start) == cursor, 'handoff binding')
        group = FrameGroup(self.fields, cursor)
        header = group.header(certificate)
        following, digest = verifier(self.fields)(cursor, header)
        require(state_hash(snapshot) == digest, 'snapshot digest')
        base = None
        for replica in self.participants:
            replica.reload()
            if replica.cursor == cursor:
                base = replica.base
            else:
                require(replica.cursor == following and replica._prior() == cursor and
                        replica._installed_header() == header and replica.base == snapshot,
                        'journal cursor')
        if not cursor.start or base is not None:
            view = FrameProjection(self.plan, group, base, state_hash(base) if base else None)
            view(decode(certificate)[1])
            require(view.sealed and view.snapshot(view) == snapshot, 'handoff replay')
        return certificate, header, snapshot, following

    def submit(self, cursor, certificate, snapshot):
        payload = cbor([cursor.config, cursor.start, certificate, snapshot])
        self.journal.prepare(cursor, payload, self._validate)
        return self.journal.resume(self._install, expected=payload)

    def recover(self):
        return self.journal.resume(self._install)

    def _install(self, cursor, payload):
        certificate, header, snapshot, following = self._validate(cursor, payload)
        for archive in self.archives:
            archive.publish(cursor, certificate)
        self.retention.confirm(cursor, header)
        for replica in self.participants:
            require(replica.install_only(header, snapshot) == following.start, 'handoff position')
        for replica in self.participants:
            replica.reload()
            require(replica.cursor == following and replica.base == snapshot, 'handoff install')
        for replica in self.participants:
            replica.prune()
        return following

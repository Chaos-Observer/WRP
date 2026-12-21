"""FS1-R4 opt-in fixed 2/3 installation with fenced, bounded witness catch-up."""
from core_wire import decode
from frame_coordination import FrameCoordinator
from frame_stream_wire import FrameGroup, FrameProjection
from wrp.segments import state_hash
from wrp.witness import require


class QuorumFrameCoordinator(FrameCoordinator):
    minimum_installs = 2

    def rejoin(self, index, *, limit=8):
        """Catch up sealed history only. W1 still recovers any active tail."""
        require(type(limit) is int and 1 <= limit <= 64, 'rejoin limit')
        replica = self._member(index)

        def advance(target):
            replica.reload()
            start = replica.cursor
            require(start.start <= target.start, 'journal cursor')
            if start == target:
                # A previous rejoin may have committed the final install before pruning.
                replica.prune()
                return start
            source = self.archives[0]
            # Check the entire route against the journal before mutating this member.
            with source.transaction() as db:
                cursor = start
                terminal = None
                for position, header in db.execute(
                        'SELECT position,header FROM seals WHERE position>? AND position<=? '
                        'ORDER BY position', (start.start, target.start)):
                    prior = cursor
                    cursor, _ = replica.verify(prior, header)
                    require(position == cursor.start, 'rejoin position')
                    terminal = header
                require(terminal is not None and cursor == target, 'rejoin route')
            self.retention.confirm(prior, terminal)
            replica.prune()
            for _ in range(limit):
                cursor = replica.cursor
                raw = source.certificate(cursor)
                group = FrameGroup(self.fields, cursor)
                header = group.header(raw)
                following, digest = replica.verify(cursor, header)
                require(following.start <= target.start, 'rejoin position')
                base = replica.base
                view = FrameProjection(self.plan, group, base, state_hash(base) if base else None)
                view(decode(raw)[1])
                snapshot = view.snapshot(view)
                require(view.sealed and state_hash(snapshot) == digest, 'rejoin replay')
                replica.install_only(header, snapshot)
                replica.reload()
                require(replica.cursor == following and replica.base == snapshot, 'rejoin install')
                replica.prune()
                if replica.cursor == target:
                    break
            return replica.cursor

        return self.journal.active(advance)

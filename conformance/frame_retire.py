"""FS1-R11: retire only explicitly certified historical witness rows."""
from contextlib import closing

from agent_wire import sign
from core_wire import decode
from frame_catchup import CatchupMember
from frame_control import RECEIPT, receipts
from frame_retention import verify_prefix
from witness_wire import array, digest
from wrp.segments import Segment
from wrp.witness import Witness, require


class RetirementMember(CatchupMember):
    def _apply(self, raw, step, point, proofs):
        if step not in ('confirm-range', 'retire-range'):
            return super()._apply(raw, step, point, proofs)
        left, right, challenge = array(decode(point), 3)
        start = Segment(*array(left, 2))
        end = Segment(*array(right, 2))
        require(type(challenge) is bytes and len(challenge) == 32, 'range challenge')
        if step == 'confirm-range':
            require(proofs == [], 'unexpected proofs')
        else:
            receipts(self.group, raw, 'confirm-range', point, proofs, 3)
        replica = self.replica
        replica.reload()
        require(start.start < end.start <= replica.cursor.start, 'range bounds')
        with closing(replica.archive.open()) as catalog, self.store.transaction() as db:
            rows = catalog.execute('SELECT pos,config,header FROM chain WHERE pos BETWEEN ? AND ? '
                                   'ORDER BY pos LIMIT 34', (start.start, end.start)).fetchall()
            require(2 <= len(rows) <= 33 and rows[0][:2] == (start.start, start.config)
                    and rows[-1][:2] == (end.start, end.config), 'range binding')
            prior = Segment(rows[-2][1], rows[-2][0])
            require(verify_prefix(self.store, db, prior, rows[-1][2]), 'range archive')
            segments = []
            for (pos, config, _), (after, _, header) in zip(rows, rows[1:]):
                require(db.execute('SELECT header FROM seals WHERE position=?',
                                   (after,)).fetchone() == (header,), 'range link')
                cert, = db.execute('SELECT certificate FROM full_segments WHERE start=?',
                                   (pos,)).fetchone()
                segments.append((Segment(config, pos), decode(cert)[1]))
            if step == 'retire-range':
                for cursor, history in segments:
                    self._clear(cursor, history)
        return sign(replica.key, RECEIPT, [self.member, digest(raw), step, digest(point)])

    def _clear(self, cursor, certified):
        path = self.replica.path/(str(cursor.start)+'.db')
        store = Witness(path, cursor.config, self.member)
        with store.transaction() as db:
            require(db.execute('SELECT config,member FROM state WHERE id=1').fetchone()
                    == (cursor.config, self.member), 'binding')
            if db.execute('SELECT 1 FROM history LIMIT 1').fetchone() is None:
                return
            _, _, history = store._load(db)
            require(history == certified[:len(history)], 'uncertified history')
            db.execute('DELETE FROM history')

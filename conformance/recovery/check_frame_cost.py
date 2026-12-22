"""Compare original and single-pass replay under independent storage faults."""
from pathlib import Path
from tempfile import TemporaryDirectory
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from frame_cost import fixture, reference, verify_prefix, cbor, decode


def exercise(n, store, cursor, header, path, publish):
    with store.transaction() as db:
        def check(expected):
            for verify in (reference, verify_prefix):
                try:
                    result = verify(store, db, cursor, header)
                except ValueError:
                    result = False
                assert result is expected, (verify.__name__, expected)

        check(True)
        term, history, proof = decode(db.execute(
            'SELECT certificate FROM full_segments WHERE start=0').fetchone()[0])
        mutations = [
            ('DELETE FROM full_segments WHERE start=0', ()),
            ('UPDATE full_segments SET base=? WHERE start=2', (b'bad',)),
            ('UPDATE active SET base=?', (b'bad',)),
            ('UPDATE active SET term=3', ()),
            ('UPDATE seals SET header=? WHERE position=2', (header,)),
            ('UPDATE full_segments SET certificate=? WHERE start=0',
             (cbor([term, history, proof[:1]]),)),
            ('UPDATE full_segments SET certificate=? WHERE start=0',
             (cbor([term, history[1:], proof]),)),
            ('UPDATE full_segments SET certificate=? WHERE start=0',
             (cbor([term, [history[1], history[0], history[2]], proof]),)),
        ]
        for sql, args in mutations:
            db.execute('SAVEPOINT fault')
            db.execute(sql, args)
            check(False)
            db.execute('ROLLBACK TO fault')
            db.execute('RELEASE fault')
        check(True)
        print('PASS: both replay paths reject eight faults at', n, 'seals')


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    with TemporaryDirectory() as tmp:
        fixture(Path(tmp), [4, 32], exercise)

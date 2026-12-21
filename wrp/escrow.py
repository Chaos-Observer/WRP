"""E1 local escrow journal. The adapter authenticates peers and the allocation plan."""
from dataclasses import replace

from .budget import Budget, _id, _positive


def _require(ok, reason):
    if not ok:
        raise ValueError(reason)


def regional_scope(scope, plan, region):
    _require(type(plan) is bytes and len(plan) == 32, 'plan')
    _require(_id(region) and len(region) <= 48, 'region')
    return replace(scope, pool='e1-' + plan.hex() + '-' + region)


class Escrow:
    """Moves and local A1 reservations compete for the same durable balance."""
    def __init__(self, path, scope, plan, region, shares, *, create=False):
        self.region = region
        self.plan = plan
        local = regional_scope(scope, plan, region)
        _require(region in shares and all(_id(r) and len(r) <= 48 and _positive(n)
                                         for r, n in shares.items()), 'shares')
        self.total = sum(shares.values())
        _require(_positive(self.total), 'total')
        self.shares = dict(shares)
        self.pool = Budget(path, local, create_with=shares[region] if create else None)
        with self.pool.journal.transaction() as db:
            if create:
                db.execute('CREATE TABLE e1_plan(region TEXT PRIMARY KEY, initial INTEGER NOT NULL)')
                db.executemany('INSERT INTO e1_plan VALUES(?,?)', shares.items())
                db.execute('''CREATE TABLE outgoing(
                    op TEXT PRIMARY KEY, dest TEXT NOT NULL, units INTEGER NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('PENDING','ACKED','REJECTED')))''')
                db.execute('''CREATE TABLE incoming(
                    src TEXT, op TEXT, units INTEGER NOT NULL, PRIMARY KEY(src,op))''')
            _require(dict(db.execute('SELECT * FROM e1_plan')) == shares, 'shares')

    def _validate(self, peer, op, units):
        _require(_id(peer) and peer in self.shares and peer != self.region, 'peer')
        _require(_id(op) and _positive(units) and units <= self.total, 'transfer')

    def send(self, dest, op, units):
        """Release no transferable proof until this transaction has committed."""
        self._validate(dest, op, units)
        with self.pool.journal.transaction() as db:
            prior = db.execute('SELECT dest,units,status FROM outgoing WHERE op=?',(op,)).fetchone()
            if prior:
                _require(prior[:2] == (dest,units), 'ID_CONFLICT')
                return prior[2]
            changed = db.execute('UPDATE pool SET balance=balance-? WHERE id=1 AND balance>=?',
                                 (units,units))
            status = 'PENDING' if changed.rowcount else 'REJECTED'
            db.execute('INSERT INTO outgoing VALUES(?,?,?,?)', (op,dest,units,status))
            return status

    def pending(self):
        with self.pool.journal.transaction() as db:
            return db.execute("SELECT dest,op,units FROM outgoing WHERE status='PENDING' ORDER BY op").fetchall()

    def receive(self, src, op, units):
        """Call only after verifying the source signature, plan and destination."""
        self._validate(src, op, units)
        with self.pool.journal.transaction() as db:
            prior = db.execute('SELECT units FROM incoming WHERE src=? AND op=?',(src,op)).fetchone()
            if prior:
                _require(prior == (units,), 'ID_CONFLICT')
                return False
            changed = db.execute('UPDATE pool SET balance=balance+? WHERE id=1 AND balance<=?',
                                 (units,self.total-units))
            _require(changed.rowcount == 1, 'overflow')
            db.execute('INSERT INTO incoming VALUES(?,?,?)', (src,op,units))
            return True

    def acknowledge(self, dest, op, units):
        """A verified destination receipt only closes retries. It never credits the sender."""
        self._validate(dest, op, units)
        with self.pool.journal.transaction() as db:
            changed = db.execute("""UPDATE outgoing SET status='ACKED' WHERE op=? AND dest=?
                                    AND units=? AND status IN ('ACKED','PENDING')""",(op,dest,units))
            _require(changed.rowcount == 1, 'receipt')

    def snapshot(self):
        with self.pool.journal.transaction() as db:
            balance, = db.execute('SELECT balance FROM pool').fetchone()
            used, = db.execute('SELECT coalesce(sum(units),0) FROM allocation').fetchone()
            outgoing = db.execute("""SELECT op,dest,units,status FROM outgoing
                                     WHERE status!='REJECTED' ORDER BY op""").fetchall()
            incoming = db.execute('SELECT src,op,units FROM incoming ORDER BY src,op').fetchall()
            _require(self.shares[self.region] + sum(r[2] for r in incoming) ==
                     balance + used + sum(r[2] for r in outgoing), 'local conservation')
            return dict(plan=self.plan.hex(),region=self.region,balance=balance,used=used,
                        outgoing=outgoing,incoming=incoming)


def reconcile(plan, shares, snapshots, *, floors=None):
    """Audit trusted, quiescent snapshots, not independently sampled live counters."""
    if floors is not None:
        _require(set(floors) == set(shares), 'incomplete floor')
    seen, sent, credited = set(), {}, {}
    balance = used = 0
    for view in snapshots:
        region = view['region']
        _require(view['plan'] == plan.hex() and region in shares and region not in seen, 'snapshot')
        seen.add(region)
        _require(all(type(view[k]) is int and view[k] >= 0 for k in ('balance','used')), 'counter')
        if floors is not None:
            previous = floors[region]
            _require(previous['region'] == region and previous['plan'] == plan.hex(), 'floor')
            _require(view['used'] >= previous['used'], 'reservation rollback')
            old_in = {tuple(row) for row in previous['incoming']}
            _require(old_in <= {tuple(row) for row in view['incoming']}, 'credit rollback')
            current = {op:(dest,n,status) for op,dest,n,status in view['outgoing']}
            for op,dest,n,status in previous['outgoing']:
                _require(op in current and current[op][:2] == (dest,n) and
                         (status != 'ACKED' or current[op][2] == 'ACKED'), 'debit rollback')
        _require(shares[region] + sum(row[2] for row in view['incoming']) ==
                 view['balance'] + view['used'] + sum(row[2] for row in view['outgoing']),
                 'local conservation')
        balance += view['balance']
        used += view['used']
        for op,dest,n,status in view['outgoing']:
            _require(dest in shares and dest != region and _id(op) and _positive(n)
                     and status in ('ACKED','PENDING'), 'outgoing')
            _require((region,op) not in sent, 'duplicate')
            sent[region,op] = (dest,n,status)
        for src,op,n in view['incoming']:
            _require(src in shares and src != region and _id(op) and _positive(n), 'incoming')
            _require((src,op) not in credited, 'duplicate')
            credited[src,op] = (region,n)
    _require(seen == set(shares), 'incomplete')
    _require(credited.keys() <= sent.keys(), 'orphan')
    transit = 0
    for key,(dest,n,status) in sent.items():
        if key in credited:
            _require(credited[key] == (dest,n), 'mismatch')
        else:
            _require(status == 'PENDING', 'missing credit')
            transit += n
    _require(balance + used + transit == sum(shares.values()), 'global conservation')
    return dict(available=balance, reserved=used, in_transit=transit)

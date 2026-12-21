"""Two independent FS1 regions, durable player logins and recoverable asset moves."""
import hashlib
import json
import secrets
import sqlite3
import threading
from pathlib import Path
from contextlib import contextmanager
from time import time
from .live_room import Room, Refused, public, valid_index
from .constellation import CompetitionModel, protect


def require(ok, reason='invalid'):
    if not ok:
        raise Refused(reason)


def db(path):
    c = sqlite3.connect(path, isolation_level=None, timeout=20)
    c.execute('PRAGMA synchronous=FULL')
    c.row_factory = sqlite3.Row
    return c


@contextmanager
def transaction(path):
    conn = db(path)
    try:
        conn.execute('BEGIN IMMEDIATE')
        yield conn
        conn.commit()
    finally:
        conn.close()


def password(value, salt):
    return hashlib.scrypt(value.encode(), salt=salt, n=16384, r=8, p=1, dklen=32)


class Accounts:
    def __init__(self, root):
        self.path = root/'accounts.sqlite'
        with transaction(self.path) as c:
            c.execute('CREATE TABLE IF NOT EXISTS account(id INTEGER PRIMARY KEY,name TEXT UNIQUE,salt BLOB,verifier BLOB)')
            c.execute('CREATE TABLE IF NOT EXISTS material(id INTEGER PRIMARY KEY,value BLOB)')
            c.execute('CREATE TABLE IF NOT EXISTS sessions(token BLOB PRIMARY KEY, actor INTEGER, expires INTEGER)')
            c.execute('INSERT OR IGNORE INTO material VALUES(1,?)',(protect(secrets.token_bytes(672)),))
            self.seed = protect(c.execute('SELECT value FROM material WHERE id=1').fetchone()[0], True)

    def login(self, name, secret, create):
        require(type(name) is str and 1 <= len(name) <= 24 and name.isalnum())
        require(type(secret) is str and 10 <= len(secret) <= 128)
        with transaction(self.path) as c:
            row = c.execute('SELECT * FROM account WHERE name=?',(name,)).fetchone()
            if create:
                require(not row, 'exists')
                actor = c.execute('SELECT count(*) FROM account').fetchone()[0]
                require(valid_index(actor),'full')
                salt = secrets.token_bytes(16)
                c.execute('INSERT INTO account VALUES(?,?,?,?)',(actor,name,salt,password(secret,salt)))
            else:
                require(row and secrets.compare_digest(row['verifier'],password(secret,row['salt'])),'login')
                actor = row['id']
            token = secrets.token_hex(32)
            c.execute('DELETE FROM sessions WHERE expires<=?',(int(time()),))
            c.execute('INSERT INTO sessions VALUES(?,?,?)',(hashlib.sha256(token.encode()).digest(),actor,int(time())+43200))
            return token

    def identify(self, token, logout=False):
        key = hashlib.sha256(token.encode()).digest()
        with transaction(self.path) as c:
            row = c.execute('SELECT actor FROM sessions WHERE token=? AND expires>?',(key,int(time()))).fetchone()
            require(row,'login')
            if logout:
                c.execute('DELETE FROM sessions WHERE token=?',(key,))
            return row[0]


class Region:
    def __init__(self, root, world, seed, factory):
        self.path = root/('region%d.sqlite'%world)
        self.world = world
        self.guard = threading.RLock()
        self.seed = seed
        self.factory = factory
        self.room = None
        self.version = -1
        with transaction(self.path) as c:
            c.execute('CREATE TABLE IF NOT EXISTS frames(tick INTEGER PRIMARY KEY,intents TEXT,receipt BLOB)')
            c.execute('CREATE TABLE IF NOT EXISTS queue(actor INTEGER PRIMARY KEY,item INTEGER,tick INTEGER)')
            c.execute('CREATE TABLE IF NOT EXISTS grants(actor INTEGER PRIMARY KEY,remaining INTEGER)')
            c.execute('CREATE TABLE IF NOT EXISTS inventory(asset TEXT PRIMARY KEY,owner INTEGER,generation INTEGER,status TEXT,tx TEXT)')
            c.execute('CREATE TABLE IF NOT EXISTS outbound(tx TEXT PRIMARY KEY,asset TEXT,owner INTEGER,generation INTEGER,done INTEGER)')
            c.execute('CREATE TABLE IF NOT EXISTS inbound(tx TEXT PRIMARY KEY)')
            c.execute('CREATE TABLE IF NOT EXISTS stories(tick INTEGER PRIMARY KEY,body TEXT)')
            self.refresh(c)

    def refresh(self, c):
        n = c.execute('SELECT count(*) FROM frames').fetchone()[0]
        if self.version == n and not self.room.failed:
            return
        if self.room:
            self.room.tmp.cleanup()
        self.room = Room(self.seed, self.factory)
        self.model = CompetitionModel()
        self.version = -1
        for row in c.execute('SELECT * FROM frames ORDER BY tick'):
            intents = json.loads(row['intents'])
            self.room.apply(dict(op='batch',revision=self.room.revision,intents=intents))
            if self.room.records[-1] != row['receipt'] or self.room.scene.tick != row['tick']:
                raise RuntimeError('divergent frame replay')
            self.model.observe(intents)
        self.version = n

    @contextmanager
    def locked(self):
        with self.guard:
            try:
                with transaction(self.path) as c:
                    self.refresh(c)
                    yield c
            except Exception:
                if self.room and self.room.scene.tick != self.version:
                    self.version = -1
                raise

    def state(self, actor):
        with self.locked() as c:
            scene = self.room.scene
            return dict(world=self.world, tick=scene.tick, items=scene.items,budget=scene.budget,
                        pending=dict(c.execute('SELECT actor,item FROM queue')),
                        account=public(self.room.keys[actor]).hex(),actor=actor,
                        inventory=[dict(r) for r in c.execute("SELECT * FROM inventory WHERE owner=? AND status!='sent'",(actor,))],
                        agent=dict(c.execute('SELECT actor,remaining FROM grants')).get(actor,0),
                        story=[r[0] for r in c.execute('SELECT body FROM stories ORDER BY tick DESC LIMIT 6')],
                        digest=self.room.snapshot()['digest'], remote=bool(self.factory))

    def step(self, actor, data, auto=False):
        with self.locked() as c:
            r = self.room
            scene = r.scene
            op = data.get('op')
            if op == 'grant':
                remaining = data.get('remaining')
                require(type(remaining) is int and 0 <= remaining <= 3)
                if remaining:
                    require(scene.budget > 0 and scene.tick < 20, 'limit')
                c.execute('INSERT OR REPLACE INTO grants VALUES(?,?)',(actor,remaining))
                return
            require(scene.tick < 20,'limit')
            if not auto:
                require(type(data.get('tick')) is int and data['tick']==scene.tick,'stale')
            queue = dict(c.execute('SELECT actor,item FROM queue'))
            if op == 'queue':
                require(valid_index(data.get('item')))
                require(actor not in queue,'occupied')
                c.execute('INSERT INTO queue VALUES(?,?,?)',(actor,data['item'],scene.tick))
                return
            if op == 'cancel':
                c.execute('DELETE FROM queue WHERE actor=?',(actor,))
                return
            require(op=='settle')
            if not auto:
                require(actor in queue, 'empty')
            agents = []
            if scene.budget:
                for a, in c.execute('SELECT actor FROM grants WHERE remaining>0 ORDER BY actor'):
                    if a not in queue:
                        queue[a] = self.model.choose(queue,scene)
                        agents.append(a)
            if auto and not agents:
                return
            intents = sorted([a,i] for a,i in queue.items())
            before = scene.items
            r.apply(dict(op='batch',revision=r.revision,intents=intents))
            scene = r.scene
            c.execute('INSERT INTO frames VALUES(?,?,?)',(scene.tick,json.dumps(intents),r.records[-1]))
            c.execute('DELETE FROM queue')
            for a in agents:
                c.execute('UPDATE grants SET remaining=remaining-1 WHERE actor=?',(a,))
            if not scene.budget or scene.tick >= 20:
                c.execute('DELETE FROM grants')
            news = []
            for i, owner in enumerate(scene.items):
                if owner>=0 and before[i]<0:
                    asset = r.group.config.hex()+'-'+str(i)
                    c.execute("INSERT INTO inventory VALUES(?,?,0,'active',NULL)",(asset,owner))
                    news.append('探索者 %d 取得%s'%(owner+1,('潮汐晶','紫星核','日耀石')[i]))
            story = '第 %d 帧 · '%scene.tick + ('，'.join(news) or '所有权保持不变')
            c.execute('INSERT INTO stories VALUES(?,?)',(scene.tick,story))
            self.model.observe(intents)
        # Advance the cache only after SQLite COMMIT. A concurrent reader can safely replay.
        with self.guard:
            if self.room is r:
                self.version = scene.tick

    def lock_asset(self, actor, asset, generation):
        require(type(asset) is str and type(generation) is int and generation>=0)
        tx = secrets.token_hex(16)
        with transaction(self.path) as c:
            row = c.execute("UPDATE inventory SET status='locked',tx=? WHERE asset=? AND owner=? AND generation=? AND status='active'",
                            (tx,asset,actor,generation))
            require(row.rowcount==1,'stale')
            c.execute('INSERT INTO outbound VALUES(?,?,?,?,0)',(tx,asset,actor,generation))
        return tx


class Federation:
    def __init__(self, root, factory=None):
        root = Path(root)
        root.mkdir(mode=0o700,parents=True,exist_ok=True)
        if __import__('os').name!='nt' and root.stat().st_mode & 0o077:
            raise PermissionError('private profile directory required')
        self.accounts = Accounts(root)
        seed = self.accounts.seed
        self.regions = [Region(root,w,seed[:96]+seed[96+288*w:384+288*w],factory) for w in range(2)]
        self.reconcile()

    def deliver(self, w, tx, after_import=None):
        source, dest = self.regions[w], self.regions[1-w]
        with transaction(source.path) as c:
            msg = c.execute('SELECT * FROM outbound WHERE tx=? AND done=0',(tx,)).fetchone()
            if not msg:
                return
            require(c.execute("SELECT 1 FROM inventory WHERE asset=? AND tx=? AND status='locked'",
                              (msg['asset'],tx)).fetchone(),'lock')
        with transaction(dest.path) as c:
            if c.execute('INSERT OR IGNORE INTO inbound VALUES(?)',(tx,)).rowcount:
                old = c.execute('SELECT * FROM inventory WHERE asset=?',(msg['asset'],)).fetchone()
                require(not old or (old['status']=='sent' and old['generation']+1==msg['generation']
                                    and old['owner']==msg['owner']),'conflict')
                c.execute("INSERT OR REPLACE INTO inventory VALUES(?,?,?,'active',?)",
                          (msg['asset'],msg['owner'],msg['generation']+1,tx))
        if after_import:
            after_import()
        with transaction(source.path) as c:
            c.execute("UPDATE inventory SET status='sent' WHERE tx=? AND status='locked'",(tx,))
            c.execute('UPDATE outbound SET done=1 WHERE tx=?',(tx,))

    def reconcile(self):
        errors = []
        for w, region in enumerate(self.regions):
            try:
                with transaction(region.path) as c:
                    pending = list(c.execute('SELECT tx FROM outbound WHERE done=0'))
            except sqlite3.Error as exc:
                errors.append(exc)
                continue
            for tx, in pending:
                try:
                    self.deliver(w,tx)
                except (Refused, sqlite3.Error) as exc:
                    errors.append(exc)
        if errors:
            raise RuntimeError(f'{len(errors)} transfer recovery failures') from errors[0]

    def apply(self, actor, d):
        w = d.get('world')
        require(type(w) is int and w in (0,1))
        region = self.regions[w]
        if d.get('op')=='move':
            tx = region.lock_asset(actor,d.get('asset'),d.get('generation'))
            self.deliver(w,tx)
        else:
            region.step(actor,d)
        return region.state(actor)

    def close(self):
        for r in self.regions:
            r.room.tmp.cleanup()

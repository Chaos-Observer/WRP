"""W3-R1 local retention. Trusted hosts authenticate and serialize protocol operations."""
from contextlib import closing

from .chunks import ChunkArchive, Manifest, BLOCK_SIZE
from .segments import Segment
from .witness import require

MAX_HOLDS = 64


class RetainedArchive(ChunkArchive):
    """New local schema. Never infer candidate retention by scanning an external voter DB."""
    retention_enabled = True
    schema_version = 1

    def __init__(self,path,genesis,*,create=False):
        require(genesis.start==0,'genesis')
        super().__init__(path,genesis,create=create)
        self.genesis = genesis
        with closing(self.open()) as db, db:
            if create:
                db.execute('BEGIN IMMEDIATE')
                db.execute('CREATE TABLE retention_version(id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER)')
                db.execute('INSERT INTO retention_version VALUES(1,?)',(self.schema_version,))
                db.execute('CREATE TABLE candidates(config BLOB NOT NULL, root BLOB NOT NULL, PRIMARY KEY(config,root))')
                db.execute('CREATE TABLE holds(token BLOB PRIMARY KEY NOT NULL, root BLOB NOT NULL)')
            self._schema(db)

    def _schema(self,db):
        require(db.execute("SELECT count(*) FROM sqlite_master WHERE type='table' AND "
                           "name IN ('retention_version','candidates','holds')").fetchone()==(3,),
                'retention schema')
        require(db.execute('SELECT * FROM retention_version').fetchall()==[(1,self.schema_version)],'retention schema')

    @staticmethod
    def _head(db):
        pos,config,root = db.execute(
            'SELECT pos,config,state FROM chain ORDER BY pos DESC LIMIT 1').fetchone()
        return Segment(config,pos),root

    def begin(self,raw,*,expected=None):
        return self._begin(raw,expected)

    def _begin(self,raw,expected,*,limit=None):
        item = Manifest.decode(raw)
        with closing(self.open()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            self._schema(db)
            cursor,_ = self._head(db)
            require(expected is None or expected==cursor,'stale admission')
            if limit is not None and not db.execute('SELECT 1 FROM states WHERE id=?',(item.root,)).fetchone():
                require(db.execute('SELECT count(*) FROM states').fetchone()[0]<limit,'reserved inventory')
            self._admit(db,item,raw)
            # This must commit before any vote can reference the snapshot.
            db.execute('INSERT OR IGNORE INTO candidates VALUES(?,?)',(cursor.config,item.root))
        return item.root

    def stage(self,raw,*,expected=None):
        item = Manifest.from_state(raw)
        root = self.begin(item.encode(),expected=expected)
        for i in self.missing(root):
            self.put(root,i,raw[i*BLOCK_SIZE:(i+1)*BLOCK_SIZE])
        self.read(root)
        return root

    def read(self,root):
        with closing(self.open()) as db, db:
            db.execute('BEGIN')
            return self._read(db,root)

    def require_candidate(self,cursor,root):
        with closing(self.open()) as db, db:
            db.execute('BEGIN')
            self._schema(db)
            require(self._head(db)[0]==cursor,'stale candidate')
            require(db.execute('SELECT 1 FROM candidates WHERE config=? AND root=?',
                               (cursor.config,root)).fetchone(),'missing candidate')
            self._read(db,root)

    def _check_hold(self,db,root):
        require(db.execute('SELECT count(*) FROM holds').fetchone()[0]<MAX_HOLDS,
                'hold inventory')

    def hold(self,token,root):
        """Pin complete content for a reader. Tokens are caller-owned, unique and never reused."""
        require(type(token) is bytes and len(token)==32,'hold token')
        with closing(self.open()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            self._schema(db)
            self._read(db,root)
            prior = db.execute('SELECT root FROM holds WHERE token=?',(token,)).fetchone()
            if prior is None:
                self._check_hold(db,root)
                db.execute('INSERT INTO holds VALUES(?,?)',(token,root))
            else:
                require(prior==(root,),'hold binding')
        return root

    def release(self,token):
        """Only the owning trusted host releases a reader hold. Candidate pins are separate."""
        require(type(token) is bytes and len(token)==32,'hold token')
        with closing(self.open()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            self._schema(db)
            return db.execute('DELETE FROM holds WHERE token=?',(token,)).rowcount

    def advance(self,previous,header,verify):
        following,root = verify(previous,header)
        require(following.start>previous.start and type(root) is bytes and len(root)==32,'advance')
        with closing(self.open()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            self._schema(db)
            current,current_root = self._head(db)
            if current==following:
                require(current_root==root,'chain')
                self._read(db,root)
                return following
            require(current==previous,'stale')
            self._read(db,root)
            db.execute('INSERT INTO chain VALUES(?,?,?,?)',
                       (following.start,following.config,header,root))
            # Retain the chosen root via chain head, close every candidate of this segment.
            db.execute('DELETE FROM candidates WHERE config=?',(previous.config,))
        return following

    def collect(self,verify,*,floor=None):
        """Atomic bounded sweep. Keep verified latest state, current candidates and reader holds."""
        with closing(self.open()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            self._schema(db)
            cursor,latest = self.genesis,None
            seen = floor is None or floor==cursor
            require(db.execute('SELECT config FROM chain WHERE pos=0').fetchone()==(cursor.config,),
                    'genesis')
            for pos,config,header,root in db.execute('SELECT * FROM chain WHERE pos>0 ORDER BY pos'):
                cursor,latest = verify(cursor,header)
                require((cursor.start,cursor.config,latest)==(pos,config,root),'chain')
                seen |= floor==cursor
            require(seen,'rollback')
            candidates = db.execute('SELECT config,root FROM candidates').fetchall()
            require(all(config==cursor.config for config,_ in candidates),'candidate configuration')
            complete = {row[0] for row in db.execute('SELECT root FROM holds')}
            if latest is not None:
                complete.add(latest)
            for root in complete:
                self._read(db,root)
            roots = {root for _,root in candidates} | complete
            blocks = set()
            for root in roots:
                blocks.update(self._manifest(db,root).blocks)
            old_states = {row[0] for row in db.execute('SELECT id FROM states')}
            old_blocks = {row[0] for row in db.execute('SELECT id FROM blocks')}
            db.executemany('DELETE FROM states WHERE id=?',[(root,) for root in old_states-roots])
            db.executemany('DELETE FROM blocks WHERE id=?',[(block,) for block in old_blocks-blocks])
            return dict(manifests=len(old_states-roots),blocks=len(old_blocks-blocks),
                        retained_manifests=len(roots),retained_blocks=len(old_blocks & blocks))

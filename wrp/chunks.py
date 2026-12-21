"""W3 bounded, content-addressed snapshot transfer. Callers authenticate manifests."""
from contextlib import closing
from dataclasses import dataclass
from hashlib import sha256
import sqlite3
import struct

from .segments import Archive
from .witness import require

BLOCK_SIZE = 8192
MAX_SNAPSHOT = 1048576
MAX_BLOCKS = MAX_SNAPSHOT // BLOCK_SIZE
MAX_MANIFESTS = 16
MAX_STORED_BLOCKS = MAX_MANIFESTS * MAX_BLOCKS
MANIFEST_HEADER = struct.Struct('>IQII32s')


def block_hash(raw):
    require(type(raw) is bytes and 0 < len(raw) <= BLOCK_SIZE, 'block size')
    return sha256(b'WRP-W3-BLOCK\0'+raw).digest()


def state_hash(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_SNAPSHOT, 'snapshot size')
    return sha256(b'WRP-W3-STATE\0'+raw).digest()


@dataclass(frozen=True)
class Manifest:
    size: int
    state: bytes
    blocks: tuple

    def __post_init__(self):
        require(type(self.size) is int and 0 < self.size <= MAX_SNAPSHOT, 'manifest size')
        require(type(self.state) is bytes and len(self.state)==32, 'state digest')
        require(type(self.blocks) is tuple and
                len(self.blocks)==(self.size+BLOCK_SIZE-1)//BLOCK_SIZE and
                all(type(b) is bytes and len(b)==32 for b in self.blocks), 'manifest blocks')

    @classmethod
    def from_state(cls, raw):
        digest = state_hash(raw)
        return cls(len(raw),digest,tuple(block_hash(raw[i:i+BLOCK_SIZE])
                                       for i in range(0,len(raw),BLOCK_SIZE)))

    def encode(self):
        return MANIFEST_HEADER.pack(1,self.size,BLOCK_SIZE,len(self.blocks),self.state)+b''.join(self.blocks)

    @classmethod
    def decode(cls, raw):
        require(type(raw) is bytes and MANIFEST_HEADER.size <= len(raw) <= MANIFEST_HEADER.size+32*MAX_BLOCKS,
                'manifest frame')
        version,size,width,count,state = MANIFEST_HEADER.unpack(raw[:MANIFEST_HEADER.size])
        require(version==1 and width==BLOCK_SIZE and 1 <= count <= MAX_BLOCKS and
                len(raw)==MANIFEST_HEADER.size+32*count,'manifest frame')
        blocks = tuple(raw[i:i+32] for i in range(MANIFEST_HEADER.size,len(raw),32))
        result = cls(size,state,blocks)
        require(result.encode()==raw,'manifest frame')
        return result

    @property
    def root(self):
        return sha256(b'WRP-W3-MANIFEST\0'+self.encode()).digest()

    def block_length(self, index):
        require(type(index) is int and 0 <= index < len(self.blocks),'block index')
        return min(BLOCK_SIZE,self.size-index*BLOCK_SIZE)


def content_id(raw):
    return Manifest.from_state(raw).root


class ChunkArchive(Archive):
    """W2 archive contract, with W3 manifest roots and durable independently checked blocks."""
    retention_enabled = False

    def __init__(self, path, genesis, *, create=False):
        super().__init__(path,genesis,create=create)
        if create:
            with closing(self.open()) as db:
                db.execute('CREATE TABLE blocks(id BLOB PRIMARY KEY, value BLOB NOT NULL)')
        else:
            with closing(self.open()) as db:
                db.execute('SELECT id,value FROM blocks LIMIT 0')
                if not self.retention_enabled:
                    require(not db.execute("SELECT 1 FROM sqlite_master WHERE name='retention_version'").fetchone(),
                            'retention required')

    def _manifest(self, db, root):
        require(type(root) is bytes and len(root)==32,'digest')
        row = db.execute('SELECT value FROM states WHERE id=?',(root,)).fetchone()
        require(row,'missing manifest')
        manifest = Manifest.decode(row[0])
        require(manifest.root==root,'manifest digest')
        return manifest

    def begin(self, raw):
        manifest = Manifest.decode(raw)
        with closing(self.open()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            self._admit(db,manifest,raw)
        return manifest.root

    @staticmethod
    def _admit(db,manifest,raw):
        prior = db.execute('SELECT value FROM states WHERE id=?',(manifest.root,)).fetchone()
        if prior is None:
            require(db.execute('SELECT count(*) FROM states').fetchone()[0]<MAX_MANIFESTS,
                    'manifest inventory')
            db.execute('INSERT INTO states VALUES(?,?)',(manifest.root,raw))
        else:
            require(prior==(raw,),'manifest digest')

    def missing(self, root):
        with closing(self.open()) as db, db:
            db.execute('BEGIN')
            manifest = self._manifest(db,root)
            missing = []
            for i,digest in enumerate(manifest.blocks):
                row = db.execute('SELECT value FROM blocks WHERE id=?',(digest,)).fetchone()
                if row is None or len(row[0])!=manifest.block_length(i) or block_hash(row[0])!=digest:
                    missing.append(i)
            return missing

    def put(self, root, index, raw):
        with closing(self.open()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            manifest = self._manifest(db,root)
            require(type(raw) is bytes and len(raw)==manifest.block_length(index),'block size')
            digest = block_hash(raw)
            require(digest==manifest.blocks[index],'block digest')
            prior = db.execute('SELECT 1 FROM blocks WHERE id=?',(digest,)).fetchone()
            if prior is None:
                require(db.execute('SELECT count(*) FROM blocks').fetchone()[0]<MAX_STORED_BLOCKS,
                        'block inventory')
            db.execute('INSERT INTO blocks VALUES(?,?) ON CONFLICT(id) DO UPDATE SET value=excluded.value',
                       (digest,raw))
        return digest

    def block(self, root, index):
        with closing(self.open()) as db, db:
            db.execute('BEGIN')
            manifest = self._manifest(db,root)
            size = manifest.block_length(index)
            digest = manifest.blocks[index]
            row = db.execute('SELECT value FROM blocks WHERE id=?',(digest,)).fetchone()
            require(row and len(row[0])==size and block_hash(row[0])==digest,'missing block')
            return row[0]

    def _read(self, db, root):
        manifest = self._manifest(db,root)
        parts = []
        for i,digest in enumerate(manifest.blocks):
            row = db.execute('SELECT value FROM blocks WHERE id=?',(digest,)).fetchone()
            require(row and len(row[0])==manifest.block_length(i) and block_hash(row[0])==digest,
                    'missing block')
            parts.append(row[0])
        raw = b''.join(parts)
        require(len(raw)==manifest.size and state_hash(raw)==manifest.state,'state digest')
        return raw

    def stage(self, raw):
        manifest = Manifest.from_state(raw)
        root = self.begin(manifest.encode())
        for i in self.missing(root):
            self.put(root,i,raw[i*BLOCK_SIZE:(i+1)*BLOCK_SIZE])
        self.read(root)
        return root

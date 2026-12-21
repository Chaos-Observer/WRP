"""M1 stop-and-transfer witness. All callers must validate the transfer authority."""
from .witness import Witness,head,require,term_number


class RetiringWitness(Witness):
    """A single irreversible handoff per old configuration, serialized with all votes."""
    storage_version = 11

    def __init__(self,path,config,member,*,create=False):
        super().__init__(path,config,member,create=create)
        if create:
            with self.transaction() as db:
                db.execute('CREATE TABLE retirement(id INTEGER PRIMARY KEY CHECK(id=1),target BLOB)')
                db.execute('INSERT INTO retirement VALUES(1,NULL)')

    def _target(self,db):
        rows = db.execute('SELECT id,target FROM retirement').fetchall()
        require(len(rows)==1 and rows[0][0]==1,'retirement missing')
        return rows[0][1]

    def _load(self,db):
        require(self._target(db) is None,'retired')
        return super()._load(db)

    def retire(self,term,history,target):
        """Compare and freeze within the very same write lock used by prepare and accept."""
        require(term_number(term) and type(target) is bytes and len(target)==32 and
                target!=self.config,'target')
        head(self.config,history)
        with self.transaction() as db:
            promised,accepted,prior = super()._load(db)
            require(promised==accepted==term and prior==history,'retirement cursor')
            frozen = self._target(db)
            if frozen is not None:
                require(frozen==target,'retirement conflict')
                return False
            db.execute('UPDATE retirement SET target=? WHERE id=1',(target,))
            return True

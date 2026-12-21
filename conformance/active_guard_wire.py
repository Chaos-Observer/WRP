"""W3-G1 uses C1 admission, R1 retention and a mandatory active guard."""
from capacity_wire import CapacityReplica
from check_identity import public
from core_wire import decode
from wrp.active_guard import ActiveGuard
from wrp.capacity import CapacityArchive
from wrp.witness import require


class GuardedArchive(CapacityArchive):
    schema_version = 3


class GuardedReplica(CapacityReplica):
    archive_type = GuardedArchive

    def __init__(self,root,fields,secret,*,owner,anchor,create=False):
        require(isinstance(anchor,ActiveGuard) and anchor.member==public(secret),'guard binding')
        super().__init__(root,fields,secret,owner=owner,anchor=anchor,create=create)

    def _open_active(self,member,create):
        require(self.anchor.member==member,'guard binding')
        return self.anchor.witness(self.log,self.cursor,create=create)

    def _check_local(self):
        require(self.ready,'inactive replica')
        self.ready = False
        with self.active.transaction() as db:
            history = self.active._load(db)[2]
        if history:
            last = decode(history[-1])
            if last[0]=='seal':
                self.archive.require_candidate(self.cursor,last[3])
        self.ready = True

    def vote(self,raw,manifest):
        self._check_local()
        return super().vote(raw,manifest)

    def install(self,header,manifest):
        self._check_local()
        return super().install(header,manifest)

    def _stage_next(self,following):
        self.anchor.stage(self.path/(str(following.start)+'.db'),following)

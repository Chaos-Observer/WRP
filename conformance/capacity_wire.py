"""Optional W3-C1 admission for trusted W3 writers and local witness hosts."""
from agent_wire import SCOPE, REVOKE, read_signed
from chunk_wire import ChunkProjection, unpack
from core_wire import decode
from retention_wire import RetainedReplica
from witness_wire import array
from wrp.capacity import CapacityArchive, check_capacity
from wrp.escrow import regional_scope
from wrp.witness import require


def is_revocation(entry,owner,scope):
    message = decode(entry)
    require(type(message) is list and message,'entry')
    if message[0]!='revoke':
        return False
    _,envelope = array(message,2)
    fields,digest = read_signed(envelope,owner,REVOKE,2)
    require(fields==list(scope.fields()),'scope')
    require(type(digest) is bytes and len(digest)==32,'grant')
    return True


class CapacityProjection(ChunkProjection):
    def check(self,entry):
        control = is_revocation(entry,self.region.agent.owner,self.region.store.pool.scope)
        trial = super().check(entry)
        _,_,tables = unpack(trial)
        check_capacity(len(self.applied)+1,sum(map(len,self.applied))+len(entry),
                       len(trial),len(tables[2]),revocation=control)
        return trial


class CapacityReplica(RetainedReplica):
    archive_type = CapacityArchive

    def __init__(self,root,fields,secret,*,owner,create=False,anchor=None):
        require(type(owner) is bytes and len(owner)==32,'owner')
        self.owner = owner
        self.scope = regional_scope(SCOPE,fields[0],fields[1])
        super().__init__(root,fields,secret,create=create,anchor=anchor)

    def _admit_seal(self,manifest,history):
        # ChunkReplica.receive already checked the writer, prefix proof, seal and manifest.
        control = is_revocation(history[-2],self.owner,self.scope)
        return self.archive.begin_seal(manifest,expected=self.cursor,revocation=control)

    def receive_certified(self,header,manifest):
        require(self.ready,'inactive replica')
        if self.anchor is not None:
            require(self.anchor.current()==self.cursor,'anchor mismatch')
        return self.archive.begin_certified(manifest,expected=self.cursor,
                                            header=header,verify=self.verify)

"""Optional W3-R1 local storage policy. W3 wire bytes remain unchanged."""
from core_wire import decode
from chunk_wire import ChunkReplica
from wrp.retention import RetainedArchive
from wrp.witness import require


class RetainedReplica(ChunkReplica):
    archive_type = RetainedArchive

    def bind(self,*,create):
        history = super().bind(create=create)
        if history:
            last = decode(history[-1])
            if last[0]=='seal':
                self.archive.require_candidate(self.cursor,last[3])
        return history

    def admit(self,manifest):
        return self.archive.begin(manifest,expected=self.cursor)

    def collect(self):
        require(self.ready,'inactive replica')
        if self.anchor is not None:
            require(self.anchor.current()==self.cursor,'anchor mismatch')
        # Reload protocol state before deleting anything. Hosts serialize this with vote/install.
        self.reload()
        return self.archive.collect(self.verify,floor=self.cursor)

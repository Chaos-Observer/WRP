"""One signed craft command per confirmed H1 transcript. Lab identities only."""
from dataclasses import dataclass

from core_wire import PROFILE, unpack
from craft_domain import submit
from handshake import confirm, digest, require

FEATURE = 'h1-craft-1'


@dataclass(frozen=True)
class CraftSession:
    message_id: str
    max_frame: int

    @classmethod
    def establish(cls, hello, selected, last, now):
        choice = confirm(hello, selected, last, now)
        require(choice.profile == PROFILE and {FEATURE, 'inventory'} <= set(choice.features),
                'UNSUPPORTED')
        return cls('h1-' + digest(last).hex(), choice.max_frame)

    def execute(self, path, command, clock):
        require(0 < len(command) <= self.max_frame)
        ctx, _ = unpack(command, 'Command', clock())
        require(ctx[6] == self.message_id, 'UNAUTHENTICATED')
        # submit validates the command again and checks time and permissions in the transaction.
        receipt = submit(path, command, clock)
        require(0 < len(receipt) <= self.max_frame)
        return receipt

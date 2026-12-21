"""FS1-R6 signed coordinator grants and per-witness fencing for FS1 vote traffic."""
from agent_wire import sign
from check_identity import public
from core_wire import cbor, decode
from identity_log import verify
from witness_wire import Group, array, digest
from wrp.coordinator_fence import CoordinatorFence
from wrp.witness import require, term_number

GRANT = b'WRP-FS1-R6-GRANT:'
ACK = b'WRP-FS1-R6-ACK:'
CALL = b'WRP-FS1-R6-CALL:'


def grant(authority, group, term, owner):
    return sign(authority, GRANT, [group.config, term, public(owner)])


def inspect_grant(authority, group, raw):
    body, signature = array(decode(raw), 2)
    scope, term, owner = array(body, 3)
    require(scope == group.config and term_number(term) and type(owner) is bytes
            and len(owner) == 32 and owner not in (*group.members, *group.writers, authority),
            'grant binding')
    verify(authority, GRANT, body, signature)
    return term, owner


def check_acks(group, raw, replies):
    require(type(replies) is list and 2 <= len(replies) <= 3, 'fence quorum')
    seen = set()
    for reply in replies:
        body, signature = array(decode(reply), 2)
        member, binding = array(body, 2)
        require(member in group.members and member not in seen and binding == digest(raw),
                'ack binding')
        verify(member, ACK, body, signature)
        seen.add(member)
    return seen


def packet(owner, raw, replies, member, request, snapshot):
    body = [digest(raw), member, request, snapshot]
    return cbor([raw, replies, sign(owner, CALL, body)])


class FencedVoter:
    """Use a dedicated R6 endpoint. No unfenced requests on the same member."""
    def __init__(self, replica, authority, *, create=False):
        self.replica = replica
        self.member = public(replica.key)
        self.group = Group(replica.fields)
        require(self.member in self.group.members and type(authority) is bytes
                and len(authority) == 32 and authority not in (*self.group.members, *self.group.writers),
                'authority binding')
        self.authority = authority
        scope = digest(GRANT + self.group.config + authority)
        self.fence = CoordinatorFence(replica.path/'coordinator.db', scope, self.member, create=create)

    def accept(self, raw):
        term, owner = inspect_grant(self.authority, self.group, raw)
        self.fence.promise(term, owner)
        return sign(self.replica.key, ACK, [self.member, digest(raw)])

    def vote(self, envelope):
        raw, replies, signed = array(decode(envelope), 3)
        term, owner = inspect_grant(self.authority, self.group, raw)
        check_acks(self.group, raw, replies)
        body, signature = array(decode(signed), 2)
        binding, member, request, snapshot = array(body, 4)
        require(binding == digest(raw) and member == self.member, 'call binding')
        verify(owner, CALL, body, signature)

        def apply():
            self.replica.reload()
            return self.replica.vote(request, snapshot)

        return self.fence.execute(term, owner, apply)

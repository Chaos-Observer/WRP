"""I1 state transitions. The adapter must authenticate the event before applying it."""
from dataclasses import dataclass, replace
from hashlib import sha256
import re


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def public_key(value):
    check(type(value) is bytes and len(value) == 32, 'key')
    return value


@dataclass(frozen=True)
class Account:
    principal: str
    controller: bytes
    recovery: bytes
    epoch: int
    head: bytes
    devices: frozenset[bytes]
    used: frozenset[bytes]

    @classmethod
    def anchor(cls, principal, controller, recovery):
        check(type(principal) is str and re.fullmatch(r'wrp:principal:[a-z0-9-]{1,100}', principal),
              'principal')
        check(public_key(controller) != public_key(recovery), 'key reuse')
        root = sha256(b'WRP-I1-ROOT\0' + principal.encode('ascii') + b'\0' + controller + recovery).digest()
        return cls(principal, controller, recovery, 0, root, frozenset(),
                   frozenset((controller, recovery)))

    def advance(self, principal, epoch, previous, action, key, event_hash):
        check(principal == self.principal, 'principal')
        check(type(epoch) is int and 0 < epoch < 2**63, 'epoch')
        check(type(previous) is bytes and len(previous) == 32, 'link')
        check(epoch == self.epoch + 1 and previous == self.head, 'history')
        check(type(event_hash) is bytes and len(event_hash) == 32, 'digest')
        public_key(key)
        check(action in ('add', 'remove', 'rotate', 'recover'), 'action')
        state = replace(self, epoch=epoch, head=event_hash)
        if action == 'remove':
            check(key in self.devices, 'device')
            return replace(state, devices=self.devices - {key})
        check(key not in self.used, 'key reuse')
        state = replace(state, used=self.used | {key})
        if action == 'add':
            check(len(self.devices) < 32, 'device limit')
            return replace(state, devices=self.devices | {key})
        return replace(state, controller=key,
                       devices=frozenset() if action == 'recover' else self.devices)

    def require_device(self, key, epoch, head):
        check(type(epoch) is int and epoch == self.epoch and head == self.head, 'history')
        check(public_key(key) in self.devices, 'device')

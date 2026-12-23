"""Require configured retention acknowledgements before a destructive transition.

Verification callbacks authenticate and re-read their own durable storage. Identities
and independence are supplied by trusted deployment configuration.
"""
from .witness import require


class RetentionGate:
    def __init__(self, replicas, required=2):
        items = tuple(replicas)
        require(type(required) is int and 2 <= required <= len(items), 'retention policy')
        require(all(type(name) is str and name and callable(check) for name, check in items),
                'retention replicas')
        require(len({name for name, _ in items}) == len(items), 'duplicate archive')
        self._replicas, self._required = items, required

    def confirm(self, checkpoint):
        confirmed = []
        for name, verify in self._replicas:
            try:
                valid = verify(checkpoint)
            except (OSError, ValueError):
                continue
            if valid is True:
                confirmed.append(name)
        require(len(confirmed) >= self._required, 'archive durability')
        return tuple(confirmed)

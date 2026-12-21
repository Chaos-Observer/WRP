"""Pure policy for the WRP v0.6 experimental handshake. No keys or transport."""
from dataclasses import dataclass


class NegotiationError(ValueError):
    """Stable local rejection category, never an instruction to lower policy."""


@dataclass(frozen=True)
class Selection:
    profile: str
    features: tuple[str, ...]
    max_frame: int

    def wire(self):
        return dict(profile=self.profile, features=list(self.features), max_frame=self.max_frame)


def _identifier(value):
    return (type(value) is str and 1 <= len(value) <= 128 and value.isascii()
            and value.isprintable() and ' ' not in value)


def _ids(values, limit, *, ordered=False):
    return (type(values) is list and len(values) <= limit and all(map(_identifier, values))
            and len(values) == len(set(values)) and (ordered or values == sorted(values)))


def validate(offer):
    fields = {'world', 'config', 'profiles', 'features', 'required', 'max_frame'}
    if (type(offer) is not dict or offer.keys() != fields
            or not _identifier(offer['world'])
            or type(offer['config']) is not bytes or len(offer['config']) != 32
            or not _ids(offer['profiles'], 16, ordered=True) or not offer['profiles']
            or not _ids(offer['features'], 64) or not _ids(offer['required'], 64)
            or not set(offer['required']).issubset(offer['features'])
            or type(offer['max_frame']) is not int or not 1024 <= offer['max_frame'] <= 65536):
        raise NegotiationError('MALFORMED')


def negotiate(initiator, responder):
    """Use locally approved offers. Feature semantics must hold for every listed profile."""
    validate(initiator)
    validate(responder)
    if initiator['world'] != responder['world'] or initiator['config'] != responder['config']:
        raise NegotiationError('STALE_VERSION')
    profile = next((p for p in initiator['profiles'] if p in responder['profiles']), None)
    common = set(initiator['features']).intersection(responder['features'])
    mandatory = set(initiator['required']).union(responder['required'])
    if profile is None or not mandatory <= common:
        raise NegotiationError('UNSUPPORTED')
    return Selection(profile, tuple(sorted(common)), min(initiator['max_frame'], responder['max_frame']))

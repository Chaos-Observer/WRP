"""F2 admission receipts and close records in one W1 log."""
from frame_wire import binding as f1_binding, vote_process
from core_wire import cbor, decode
from identity_log import verify
from witness_wire import array, digest
from wrp.ingress import Inbox
from wrp.witness import head, require, term_number

INPUT = b'WRP-F2-INPUT\0'


def scope(plan):
    f1_binding(plan)  # same five fields and uniqueness rules
    return digest(b'WRP-F2-PLAN\0' + cbor(plan))


def sign(group, key, *command):
    body = [group.config, list(command)]
    return cbor([body, key.sign(INPUT + cbor(body))])


def authenticate(plan, group, packet):
    body, signature = array(decode(packet), 2)
    config, command = array(body, 2)
    actor = array(command, 5)[0]
    require(config == group.config and type(actor) is int and 0 <= actor <= 3, 'actor')
    verify(plan[actor + 1], INPUT, body, signature)
    return command


def admit(packets):
    return cbor(['admit', sorted(packets)])


def close(tick, pending):
    return cbor(['close', tick, digest(b'WRP-F2-SET\0' + cbor(sorted(pending)))])


def replay(plan, group, history):
    require(decode(group.fields)[0] == scope(plan), 'plan')
    require(len(set(plan + list(group.members) + list(group.writers))) == 10, 'roles')
    head(group.config, history)
    state, events, pending = Inbox(), [], []
    for pos, entry in enumerate(history):
        record = decode(entry)
        require(type(record) is list and record, 'record')
        if record[0] == 'admit':
            packets = array(record, 2)[1]
            require(type(packets) is list and 1 <= len(packets) <= 8
                    and all(type(p) is bytes for p in packets)
                    and packets == sorted(set(packets)), 'canonical batch')
            state = state.admit([authenticate(plan, group, p) for p in packets])
            pending.extend(packets)
            # Never acknowledge an admission that would leave no room to close.
            head(group.config, history[:pos+1] + [close(state.scene.tick + 1, pending)])
        else:
            _, tick, _ = array(record, 3)
            require(term_number(tick) and tick == state.scene.tick + 1, 'tick')
            require(entry == close(tick, pending), 'incomplete set')
            state, results = state.close(tick)
            events.append(results)
            pending.clear()
    return state, events


def receipt(plan, group, certificate, packet):
    """Client pins group and original packet. ADMITTED is provisional."""
    term, history, proof = array(decode(certificate), 3)
    group.certificate(term, history, proof)
    state, _ = replay(plan, group, history)
    command = authenticate(plan, group, packet)
    result = state.status(command)
    require(result is not None, 'missing')
    require(any(len(row) == 2 and row[0] == 'admit' and packet in row[1]
                for row in map(decode, history)), 'packet mismatch')
    return result


def process(root, packet):
    return vote_process(root, packet, scope, replay)

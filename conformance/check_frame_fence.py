"""FS1-R6: independent witness processes, selective delivery over IPv6 loopback."""
from contextlib import ExitStack
from multiprocessing import get_context
from pathlib import Path
import socket
from tempfile import TemporaryDirectory

from check_live_votes import key, public, token_bytes, rejects
from core_wire import cbor, decode
from frame_fence import FencedVoter, grant, packet, check_acks
from frame_stream_wire import FrameGroup, FrameProjection, FrameReplica, binding
from ingress_wire import admit, close, sign
from segment_wire import SegmentWriter
from witness_wire import Group
from wrp.segments import Segment


def receive(stream):
    with stream.makefile('rb') as f:
        size = int.from_bytes(f.read(4), 'big')
        if not 0 < size <= 65536:
            raise ValueError('size')
        return decode(f.read(size))


def send(stream, value):
    data = cbor(value)
    stream.sendall(len(data).to_bytes(4, 'big') + data)


def worker(pipe, folder, plan, fields, seed, authority, create):
    replica = FrameReplica(folder, plan, fields, key(seed), create=create)
    voter = FencedVoter(replica, authority, create=create)
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as listener:
        listener.bind(('::1', 0))
        listener.listen()
        pipe.send(listener.getsockname()[1])
        pipe.close()
        while True:
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(10)
                try:
                    verb, raw = receive(conn)
                    if verb == 'grant':
                        answer = voter.accept(raw)
                    elif verb == 'vote':
                        answer = voter.vote(raw)
                    else:
                        raise ValueError('operation')
                except ValueError as exc:
                    send(conn, [False, str(exc)])
                else:
                    send(conn, [True, answer])


def scenario(root, stack, *, remote=None, remote_slots=()):
    fresh = set(remote_slots)
    keys = [key(token_bytes(32)) for _ in range(12)]
    plan = [token_bytes(32), *map(public, keys[:4])]
    fields = [binding(plan), 'A', list(map(public, keys[4:7])), list(map(public, keys[7:9]))]
    authority, old, new = keys[9:]
    group = Group(fields)
    segment = Segment.genesis(group.config)
    g = FrameGroup(fields, segment)
    ctx = get_context('spawn')
    ports, children = {}, {}

    def stop(p):
        if p.is_alive():
            p.terminate()
        p.join(10)
        assert not p.is_alive()

    def start(i, create):
        if i in remote_slots:
            return
        folder = root/str(i)
        folder.mkdir(exist_ok=True)
        reader, sender = ctx.Pipe(duplex=False)
        p = ctx.Process(target=worker, args=(sender, folder, plan, fields,
                        keys[4+i].private_bytes_raw(), public(authority), create))
        p.start()
        stack.callback(stop, p)
        sender.close()
        with reader:
            assert reader.poll(20)
            ports[i] = reader.recv()
        children[i] = p

    def rpc(i, verb, raw):
        if i in remote_slots:
            data = cbor([plan, fields, keys[4+i].private_bytes_raw(), public(authority),
                         i in fresh, verb, raw])
            ok, result = remote(i, data)
            fresh.discard(i)
            if not ok:
                raise ValueError(result)
            return result
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
            sock.settimeout(10)
            sock.connect(('::1', ports[i]))
            send(sock, [verb, raw])
            ok, result = receive(sock)
        if not ok:
            raise ValueError(result)
        return result

    def writer(owner, authorization, replies, index):
        def call(i, raw, snapshot):
            envelope = packet(owner, authorization, replies, group.members[i], raw, snapshot)
            return rpc(i, 'vote', envelope)
        return SegmentWriter(g, keys[7+index], root/f'writer{index}', call, FrameProjection(plan, g))

    for i in range(3):
        start(i, True)
    first = grant(authority, group, 1, old)
    acks = [rpc(i, 'grant', first) for i in range(3)]
    a = writer(old, first, acks, 0)
    assert a.recover(1, [0, 1]) == 0
    commands = [sign(group, keys[i], i, 1, 1, 'take', 0) for i in (0, 1)]
    a.propose(admit(commands), [0, 1])
    second = grant(authority, group, 2, new)
    replies = [rpc(i, 'grant', second) for i in [1, 2]]
    assert len(check_acks(group, second, replies)) == 2
    rejects('ack binding', check_acks, group, second, replies[:1]*2)
    rejects('ack binding', check_acks, group, second, [acks[0], replies[1]])
    rejects('signature', rpc, 1, 'grant', grant(old, group, 3, old))
    rejects('stale coordinator', rpc, 1, 'grant', grant(authority, group, 2, old))
    if 1 not in remote_slots:
        stop(children[1])
    start(1, False)
    rejects('stale coordinator', rpc, 1, 'grant', first)
    # Even a higher business term cannot override a newer coordinator.
    request = g.request(keys[7], 3, 'prepare')
    def attempt(i, owner, raw, proof):
        return rpc(i, 'vote', packet(owner, raw, proof, group.members[i], request, None))
    rejects('signature', attempt, 1, old, second, replies)
    rejects('fence quorum', attempt, 1, new, second, replies[:1])
    rejects('stale coordinator', attempt, 1, old, first, acks)
    rejects('stale coordinator', attempt, 2, old, first, acks)
    assert attempt(0, old, first, acks)
    b = writer(new, second, replies, 1)
    assert b.recover(2, [1, 2]) == 1
    state, results = b.propose(close(1, commands), [1, 2])
    assert sum(row[-1] == 'ACQUIRED' for row in results) == 1
    header, snapshot = b.seal([1, 2])
    assert g.header(b.commit) == header
    rpc(0, 'grant', second)
    rejects('stale coordinator', attempt, 0, old, first, acks)
    print('PASS: FS1-R6', len(remote_slots), 'SSH and', 3-len(remote_slots), 'IPv6 loopback witnesses, member 1 restarted, old authority 1/3 then 0/3')
    print('PASS: open frame recovered, two contenders, one acquisition, new quorum sealed')
    print('PASS: wrong owner, forged grant, same-term replacement, duplicate and mixed replies refused')


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    with TemporaryDirectory() as tmp, ExitStack() as stack:
        scenario(Path(tmp), stack)

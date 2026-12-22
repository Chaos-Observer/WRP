"""F2 real W1 votes. Interrupt admission before the proposer sees any reply."""
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from check_live_votes import key, public, Coordinator, token_bytes, Group, cbor, decode, rejects
from ingress_wire import process, scope, sign, admit, close, replay, receipt
from wrp.witness import head, MAX_LOG

HERE = Path(__file__).resolve().parent


def setup(members):
    keys = [key(token_bytes(32)) for _ in range(6)]
    plan = [token_bytes(32), *map(public, keys[:4])]
    group = Group([scope(plan), 'A', members, list(map(public, keys[4:]))])
    return keys, plan, group


def scenario(root, remote=None):
    for i in range(3):
        (root/str(i)).mkdir()

    def invoke(i, mode, value=None):
        packet = cbor([mode, value])
        if remote and i:
            return remote[i-1](packet)
        if mode == 'cut':
            child = subprocess.run([sys.executable, '-B', str(Path(__file__).resolve()), 'worker'],
                                   cwd=root/str(i), input=packet, timeout=15)
            assert child.returncode == 78
            return None
        return process(root/str(i), packet)

    keys, plan, group = setup([invoke(i, 'new') for i in range(3)])
    config = cbor([plan, decode(group.fields)])
    for i in range(3):
        assert invoke(i, 'bind', config) == group.config

    def action(a, k, t, v, x):
        return sign(group, keys[a], a, k, t, v, x)

    p, ai, q = [action(i, 1, 1, 'take', 0) for i in range(3)]
    agent = action(1, 2, 2, 'take', 1)
    player = action(2, 2, 2, 'take', 1)
    revoke = action(3, 1, 2, 'revoke', 1)
    shots = [action(0, 2, 3, 'shoot', 2), action(2, 3, 3, 'shoot', 0)]
    drop = False

    def call(i, raw):
        result = invoke(i, 'cut' if drop and i == 1 else 'vote', raw)
        if drop:
            assert result is None if i == 1 else decode(result)[0]
            raise TimeoutError
        ok, reply = decode(result)
        if not ok:
            raise ValueError(reply)
        return reply

    def writer(term, peers, length):
        w = Coordinator(group, keys[4+(term-1)%2], root/f'leader-{term}', call,
                        lambda h: replay(plan, group, h))
        assert w.recover(term, peers) == length
        commits.append(w.commit)
        return w

    def submit(w, entry, peers):
        result = w.propose(entry, peers)
        commits.append(w.commit)
        return result

    def refuse(w, peer, entry, reason):
        term, history, proof = decode(w.commit)
        request = group.request(w.key, term, 'append', history+[entry], proof)
        before = invoke(peer, 'read')
        rejects(reason, call, peer, request)
        assert before == invoke(peer, 'read')

    commits = []
    a = writer(1, [0, 1], 0)
    refuse(a, 0, admit([sign(group, keys[1], 0, 1, 1, 'take', 0)]), 'signature')
    refuse(a, 0, admit([agent]), 'window')
    refuse(a, 0, admit([p, p]), 'canonical batch')
    refuse(a, 0, close(1, []), 'empty')
    submit(a, admit([p]), [0, 1])
    assert receipt(plan, group, a.commit, p) == 'ADMITTED'
    rejects('missing', receipt, plan, group, a.commit, q)
    refuse(a, 0, admit([action(0, 1, 1, 'take', 1)]), 'operation conflict')
    refuse(a, 0, admit([p]), 'duplicate')
    drop = True
    rejects('quorum', a.propose, admit([ai, q]), [0, 1])
    drop = False
    assert a.state == 'FENCED'
    rejects('inactive', a.propose, close(1, [p]), [0, 1])
    b = writer(2, [1, 2], 2)
    assert all(receipt(plan, group, b.commit, x) == 'ADMITTED' for x in [p, ai, q])
    refuse(b, 1, close(1, [p, ai]), 'incomplete set')
    refuse(b, 2, close(1, [p, ai, q, q]), 'incomplete set')
    refuse(b, 1, close(2, [p, ai, q]), 'tick')
    submit(b, close(1, [q, p, ai]), [1, 2])
    assert [receipt(plan, group, b.commit, x) for x in [p, ai, q]] == ['ACQUIRED', 'TAKEN', 'TAKEN']
    refuse(b, 1, admit([action(0, 4, 1, 'take', 2)]), 'window')
    submit(b, admit([agent, player]), [1, 2])
    submit(b, admit([revoke]), [1, 2])
    refuse(b, 2, close(2, [agent, player]), 'incomplete set')
    submit(b, close(2, [agent, revoke, player]), [1, 2])
    c = writer(3, [0, 1, 2], 6)
    submit(c, admit(shots), [0, 1, 2])
    state, events = submit(c, close(3, shots), [0, 1, 2])
    packets = [p, ai, q, agent, player, revoke, *shots]
    results = [receipt(plan, group, c.commit, x) for x in packets]
    assert results == ['ACQUIRED', 'TAKEN', 'TAKEN', 'DENIED', 'ACQUIRED', 'REVOKED', 'HIT', 'HIT']
    assert state.scene.items == (0, 2, -1) and state.scene.alive == (False, True, False)
    assert not state.pending and state.scene.revoked and state.scene.budget == 0
    reports = [invoke(i, 'read') for i in range(3)]
    assert all(decode(r) == [3, 3, state.snapshot(), events] for r in reports)
    term, history, proof = decode(c.commit)
    rejects('quorum', receipt, plan, group, cbor([term, history, proof[:1]]), p)
    rejects('cursor', receipt, plan, group, cbor([term, history[:-1], proof]), p)
    return dict(binding=config.hex(), commits=[v.hex() for v in commits],
                reports=[r.hex() for r in reports], root=group.certificate(term, history, proof).hex())


def boundaries():
    keys, plan, group = setup([token_bytes(32) for _ in range(3)])
    packets = [sign(group, keys[a], a, k, 1, 'take', 0) for a in range(3) for k in (1, 2)]
    revoke = sign(group, keys[3], 3, 1, 1, 'revoke', 1)
    extra = sign(group, keys[0], 0, 3, 1, 'take', 1)
    rejects('seat capacity', replay, plan, group, [admit(packets), admit([extra])])
    full = packets + [revoke]
    s, _ = replay(plan, group, [admit(packets), admit([revoke]), close(1, full)])
    assert s.scene.revoked and len(s.scene.receipts) == 7
    # Change the batch boundaries and the arrival order, preserving the packet set.
    for i in range(1, len(full)):
        assert replay(plan, group, [admit(full[i:]), admit(full[:i]), close(1, full)])[0] == s
    fields = decode(group.fields)
    fields[1] = 'B'
    rejects('actor', replay, plan, Group(fields), [admit(packets)])
    # A 128th entry can close the frame but cannot be another admission.
    history = []
    for tick in range(1, 65):
        packet = sign(group, keys[0], 0, tick, tick, 'take', 0)
        history.extend([admit([packet]), close(tick, [packet])])
    replay(plan, group, history)
    other = sign(group, keys[1], 1, 64, 64, 'take', 0)
    candidate = history[:-1] + [admit([other])]
    head(group.config, candidate)
    rejects('history', replay, plan, group, candidate)
    # Construct an admission that fits the byte limit with < one close left.
    history = []
    for tick in range(1, 43):
        pair = [sign(group, keys[i], i, tick, tick, 'take', 0) for i in range(2)]
        history += [admit(pair), close(tick, pair)]
    last = [sign(group, keys[i%3], i%3, 2**32+i, 43, 'take', 0) for i in range(4)]
    candidate = history + [admit(last)]
    size = sum(map(len, candidate))
    assert size <= MAX_LOG < size + len(close(43, last)), size
    head(group.config, candidate)
    rejects('capacity', replay, plan, group, candidate)
    print('PASS: reserved close at 128 entries and', size, 'bytes')


def audit(data, path):
    with path.open('x', encoding='utf8') as f:
        json.dump(data, f, indent=2)
    subprocess.run(['node', str(HERE / 'node' / 'audit_ingress.mjs'), str(path), data['root']], check=True)
    print('PASS: F2 admission recovery and complete close', data['root'])


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    if sys.argv[1:] == ['worker']:
        sys.stdout.buffer.write(process(Path.cwd(), sys.stdin.buffer.read(65537)))
    else:
        boundaries()
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            audit(scenario(root), root/'report.json')

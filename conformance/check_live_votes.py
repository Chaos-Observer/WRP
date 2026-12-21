"""Live W1 votes, O1 decisions and independently replayable certificates."""
import json
import os
from pathlib import Path
from secrets import token_bytes
import sys
from tempfile import TemporaryDirectory

from check_escrow import key
from check_identity import public
from check_witness import rejects
from core_wire import cbor,decode
from ordered_wire import scope,message,transition
from witness_wire import Group,Coordinator,array
from wrp.witness import Witness,require
from wrp.ordered import Stream


def replay(plan,history):
    state = Stream.new(scope(plan),plan[4])
    result = None
    for raw in history:
        state,result = transition(state,raw,plan)
    return state,result


def worker(folder,packet):
    op,raw = array(decode(packet),2)
    secret = folder/'local.seed'
    binding = folder/'group.cbor'
    log = folder/'votes.db'
    if op=='new':
        with secret.open('xb') as f:
            f.write(token_bytes(32))
        return public(key(secret.read_bytes()))
    signer = key(secret.read_bytes())
    if op=='bind':
        plan,fields = array(decode(raw),2)
        require(scope(plan)==fields[0] and public(signer) in Group(fields).members,'binding')
        with binding.open('xb') as f:
            f.write(raw)
        Witness(log,Group(fields).config,public(signer),create=True)
        return Group(fields).config
    plan,fields = decode(binding.read_bytes())
    group = Group(fields)
    try:
        term,verb,history = group.inspect(raw)
        if history is not None:
            replay(plan,history)
        response = group.process(log,signer,raw)
        if op=='cut':
            os._exit(74)
        return cbor([True,response])
    except ValueError as exc:
        return cbor([False,str(exc)])


def audit(data):
    plan,fields = decode(bytes.fromhex(data['binding']))
    group = Group(fields)
    require(scope(plan)==fields[0],'plan')
    previous = []
    terms = []
    for item in data['commits']:
        term,history,votes = decode(bytes.fromhex(item))
        root = group.certificate(term,history,votes)
        require(history[:len(previous)]==previous,'prefix')
        previous = history
        terms.append(term)
    require(terms==[1,1,2,2,2,2,3,3,4,4],'terms')
    require(len(votes)==3,'final quorum')
    state,result = replay(plan,history)
    require(state.balance==62 and state.last==4 and state.rows[-1][-1]==1,'final state')
    require([row[2:] for row in state.rows]==[(24,1),(8,1),(90,0),(6,1)],'effects')
    require(len(history)==7,'history')
    return dict(balance=state.balance,root=root.hex(),voters=len(votes),
                actions=len(history),decisions=state.last,terms=term)


def scenario(root,peers):
    keys = [key(token_bytes(32)) for _ in range(5)]
    plan = [token_bytes(32),*map(public,keys[:3]),100]
    members = [peer(cbor(['new',None])) for peer in peers]
    fields = [scope(plan),'A',members,list(map(public,keys[3:]))]
    group = Group(fields)
    binding = cbor([plan,fields])
    for peer in peers:
        assert peer(cbor(['bind',binding]))==group.config
    drops = set()
    certs = []
    def call(i,raw):
        packet = cbor(['cut' if i in drops and i==1 else 'vote',raw])
        reply = peers[i](packet)
        if i in drops:
            assert (reply is None if i==1 else decode(reply)[0] is True)
            raise TimeoutError
        ok,value = decode(reply)
        if not ok:
            raise ValueError(value)
        return value

    def begin(term,indices,n):
        w = Coordinator(group,keys[3+(term-1)%2],root/str(term),call,lambda h:replay(plan,h))
        assert w.recover(term,indices)==n
        certs.append(w.commit.hex())
        return w

    def spend(i,n):
        return message(keys[0],scope(plan),'consume',i,[[bytes([i])*32,n]])

    def write(w,action,indices,balance,expected):
        state,result = w.propose(action,indices)
        assert result==expected and state.balance==balance
        certs.append(w.commit.hex())

    yes = ('DECIDED',(1,))
    first = begin(1,[0,1],0)
    write(first,spend(1,24),[0,1],76,yes)
    t,h,p = decode(first.commit)
    old = group.request(keys[3],t,'append',h+[spend(2,8)],p)
    drops.update([0,1])
    rejects('quorum',first.propose,spend(2,8),[0,1])
    drops.clear()
    rejects('inactive',first.propose,spend(2,8),[0,1])
    second = begin(2,[1,2],2)
    rejects('stale',call,1,old)
    write(second,spend(2,8),[1,2],68,('REPLAY',(1,)))
    write(second,spend(2,9),[1,2],68,'ID_CONFLICT')
    write(second,spend(3,90),[1,2],68,('DECIDED',(0,)))
    rejects('quorum',second.propose,spend(4,6),[2])
    assert second.state=='FENCED'
    # Exclude the minority-only tail, then rejoin that voter at a higher term.
    third = begin(3,[0,1],5)
    write(third,spend(4,6),[0,1],62,yes)
    fourth = begin(4,[0,1,2],6)
    write(fourth,spend(4,6),[0,1,2],62,('REPLAY',(1,)))
    result = dict(binding=binding.hex(),commits=certs)
    result['verified'] = audit(result)
    return result


def local(root):
    import subprocess
    def make(i):
        folder = root/('member'+str(i))
        folder.mkdir()
        def invoke(data):
            proc = subprocess.run([sys.executable,str(Path(__file__).resolve()),'worker'],
                                  input=data,cwd=folder,stdout=subprocess.PIPE,timeout=20)
            if proc.returncode==74:
                return None
            proc.check_returncode()
            return proc.stdout
        return invoke
    return scenario(root,[make(i) for i in range(3)])


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    if sys.argv[1:]==['worker']:
        sys.stdout.buffer.write(worker(Path.cwd(),sys.stdin.buffer.read(65537)))
    else:
        with TemporaryDirectory() as tmp:
            print('PASS: live quorum',local(Path(tmp))['verified'])

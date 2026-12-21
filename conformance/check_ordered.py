"""O1 end-to-end conformance and deterministic evidence generator."""
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from check_control_capacity import seed,owner,agent,a,members,writers
from check_identity import public
from check_witness import rejects
from chunk_wire import ChunkWriter,deliver,genesis as w3_genesis,w3_verifier
from core_wire import cbor,decode
from ordered_wire import (OrderedReplica,OrderedGroup,OrderedProjection,genesis,
                          scope,message,transition,verify_chain)
from wrp.active_guard import ActiveGuard
from wrp.chunks import BLOCK_SIZE,Manifest,content_id
from wrp.ordered import Stream,MAX_INT,WINDOW

PLAN = [seed(30),public(agent),public(a),public(owner),2000]
BINDING = scope(PLAN)
FIELDS = [BINDING,'A',list(map(public,members)),list(map(public,writers))]
ORIGIN = genesis(FIELDS)
ALL = [0,1,2]


def intent(seq):
    # Reject every 64th request. Include a final rejected request in the retained tail.
    return [sha256(f'panel-{seq}'.encode()).digest(),3000 if seq%64==0 else 1]


def consume(first,n=1):
    return message(agent,BINDING,'consume',first,[intent(i) for i in range(first,first+n)])


def checks():
    initial = Stream.new(BINDING,2000)
    good = consume(1)
    rejects('signature',transition,initial,message(owner,BINDING,'consume',1,[intent(1)]),PLAN)
    rejects('action binding',transition,initial,message(agent,seed(22),'consume',1,[intent(1)]),PLAN)
    rejects('batch',initial.submit,True,[intent(1)])
    rejects('batch',initial.submit,MAX_INT,[intent(1),intent(2)])
    rejects('intent',initial.submit,1,[[seed(1),True]])
    state,_ = transition(initial,good,PLAN)
    assert state.submit(1,[intent(1),intent(2)])==(state,'OVERLAP')
    assert state.submit(3,[intent(3)])==(state,'GAP')
    rejects('prefix binding',state.control,'close',1,seed(2))
    rejects('signature',transition,state,message(agent,BINDING,'close',1,state.at(1)),PLAN)
    rejects('signature',transition,state,message(owner,BINDING,'delivered',1,state.at(1)),PLAN)
    rejects('snapshot binding',Stream.restore,state.encode(),seed(7),2000)
    rejects('snapshot frame',Stream.restore,state.encode()[:-1],BINDING,2000)
    rejects('stream bounds',replace(state,last=2).encode)
    rejects('conservation',replace(state,balance=1).encode)
    rejects('decision',replace(state,rows=((1,intent(1)[0],1,0),)).encode)
    assert genesis(FIELDS)!=w3_genesis(FIELDS)
    # A rolling sequence of cuts must preserve the same commitment as one cut.
    state,_ = state.submit(2,[intent(i) for i in range(2,17)])
    state,_ = state.control('delivered',16,state.at(16))
    once,_ = state.control('close',16,state.at(16))
    for i in range(1,17):
        state,_ = state.control('close',i,state.at(i))
    assert state==once and state.balance==1984 and state.spent==16
    assert Stream.restore(once.encode(),BINDING,2000)==once


def run(root,*,make_peer=None,before_close=None):
    def peer(i,create=False):
        if make_peer is not None:
            return make_peer(root,i,create)
        folder = root/str(i)
        if create:
            folder.mkdir()
        guard = ActiveGuard(root/f'pin-{i}.db',ORIGIN,public(members[i]),create=create)
        return OrderedReplica(folder,FIELDS,members[i],plan=PLAN,anchor=guard,create=create)
    peers = [peer(i,True) for i in ALL]
    cursor,base,expected = ORIGIN,None,None
    trace,metrics,lost = [],[],[]
    drop = False
    def call(i,raw,manifest,state):
        reply = deliver(peers[i],raw,manifest,state)
        if drop:
            lost.append(i)
            raise TimeoutError
        return reply
    def start(term=1,indices=ALL,count=0):
        projection = OrderedProjection(PLAN,cursor,base,expected)
        writer = ChunkWriter(OrderedGroup(FIELDS,cursor),writers[term-1],root/f'cache-{term}',call,projection)
        assert writer.recover(term,indices)==count
        return writer
    def seal(writer,label,indices=ALL):
        nonlocal base,cursor,expected
        header,raw = writer.seal(indices)
        following,expected = verify_chain(FIELDS)(cursor,header)
        if cursor==ORIGIN:
            rejects('binding',w3_verifier(FIELDS),w3_genesis(FIELDS),header)
        item = Manifest.from_state(raw)
        assert expected==item.root
        for i,p in enumerate(peers):
            if i not in indices:
                assert p.receive_certified(header,item.encode())==item.root
                for k in p.archive.missing(item.root):
                    p.archive.put(item.root,k,raw[k*BLOCK_SIZE:(k+1)*BLOCK_SIZE])
            assert p.install(header,item.encode())==following.start
            assert p.collect()['retained_manifests']==1
        cursor,base = following,raw
        state = Stream.restore(raw,BINDING,PLAN[4])
        assert all(p.base==base for p in peers)
        metrics.append(dict(label=label,bytes=len(raw),blocks=len(item.blocks),last=state.last,
                            floor=state.floor,rows=len(state.rows),delivered=state.delivered,
                            spent=state.spent,balance=state.balance,position=cursor.start))
        trace.append(dict(header=header.hex(),certificate=writer.commit.hex(),snapshot=raw.hex()))
        return state
    for j in range(8):
        writer = start()
        for i in range(j*128+1,j*128+129,16):
            result = writer.propose(consume(i,16),ALL)
            assert result==('DECIDED',tuple(int(k%64!=0) for k in range(i,i+16)))
        full = seal(writer,'fill')
    assert full.last==WINDOW and full.balance==992
    writer = start()
    root_id = full.at(1008)
    close = message(owner,BINDING,'close',1008,root_id)
    ack = message(a,BINDING,'delivered',1008,root_id)
    assert writer.propose(consume(1025),ALL)=='BUSY'
    assert writer.propose(close,ALL)=='PENDING'
    assert writer.projection.region==full
    assert writer.propose(ack,ALL)=='ACKED'
    before = seal(writer,'acknowledged')
    assert before.delivered==1008 and before.floor==0
    if before_close is not None:
        before_close(peers,before)
    writer = start()
    drop = True
    rejects('quorum',writer.propose,close,[0,1])
    assert writer.state=='FENCED' and lost==[0,1]
    drop = False
    peers = [peer(i) for i in ALL]
    writer = start(2,[1,2],1)
    assert writer.projection.result=='CLOSED'
    assert writer.propose(close,[1,2])=='CLOSED'
    assert writer.propose(message(owner,BINDING,'close',1024,before.at(1024)),[1,2])=='PENDING'
    after = seal(writer,'closed',[1,2])
    assert after.floor==1008 and after.spent==993 and len(after.rows)==16
    assert after.balance==before.balance and after.at(1024)==before.at(1024)
    assert all(p.archive.read(expected)==base for p in peers)
    for p in peers:
        rejects('missing manifest',p.archive.read,content_id(before.encode()))
    # Fresh replica instances and fresh writer, no historical bodies used for restoration.
    peers = [peer(i) for i in ALL]
    cursor,base = peers[2].cursor,peers[2].base
    assert Stream.restore(base,BINDING,2000)==after
    writer = start()
    outcomes = []
    for entry,want in [(consume(1),'HISTORY_REQUIRED'),(consume(1008),'HISTORY_REQUIRED'),
                       (consume(1009),('REPLAY',(1,))),(consume(1024),('REPLAY',(0,))),
                       (message(agent,BINDING,'consume',1009,[intent(1)]),'ID_CONFLICT'),
                       (consume(1026),'GAP'),(consume(1025),('DECIDED',(1,)))]:
        result = writer.propose(entry,ALL)
        assert result==want
        state = writer.projection.region
        assert state.balance==(991 if entry==consume(1025) else 992)
        outcomes.append([result if isinstance(result,str) else [result[0],list(result[1])],state.balance])
    final = seal(writer,'continued')
    assert final.balance==991 and final.last==1025
    assert Stream.restore(peer(0).base,BINDING,2000)==final
    return dict(profile='WRP-O1/1',plan=cbor(PLAN).hex(),group=cbor(FIELDS).hex(),
                segments=trace,measurements=metrics,retries=outcomes,lost_replies=lost)


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    checks()
    with TemporaryDirectory() as tmp:
        result = run(Path(tmp))
    target = Path(__file__).resolve().parents[1]/'specs/v0.6/ordered-1.json'
    if sys.argv[1:]==['--generate']:
        target.write_text(json.dumps(result,indent=2)+'\n',encoding='utf8')
    else:
        assert json.loads(target.read_text(encoding='utf8'))==result
    before,after,final = result['measurements'][-3:]
    print('PASS: O1 3 protected replicas, 11 seals, two lost replies, takeover, cold restart')
    print('PASS: O1 bytes',before['bytes'],'->',after['bytes'],'blocks',before['blocks'],'->',after['blocks'])
    print('PASS: O1 balances',before['balance'],after['balance'],final['balance'],'retries',result['retries'])

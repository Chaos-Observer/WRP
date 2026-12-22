"""O1-RC1 historical receipts across takeover, collection and restart."""
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import json
import sqlite3
import os
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_ordered import (PLAN,FIELDS,ORIGIN,BINDING,agent,public,members,run,consume,
                           message,intent,rejects,verify_chain,ActiveGuard,cbor,decode)
from receipt_wire import ReceiptReplica,certify,verify_receipt
from wrp.receipts import ROW,tree,inclusion,ReceiptStore

SPECS = Path(__file__).resolve().parents[2]/'specs/v0.6'
SOURCE = json.loads((SPECS/'ordered-1.json').read_text(encoding='utf8'))


def flip(raw):
    return raw[:-1]+bytes([raw[-1]^1])


class ProbeReplica(ReceiptReplica):
    blocked = 0

    def vote(self,raw,manifest):
        _,_,history = self.group.inspect(raw)
        if self.cursor.start==67 and history and decode(history[0])[0]=='close':
            prior = self.anchor.position()
            with patch.object(self.vault,'fetch',side_effect=ValueError('HISTORY_REQUIRED')):
                rejects('HISTORY_REQUIRED',super().vote,raw,manifest)
            assert self.anchor.position()==prior
            ProbeReplica.blocked += 1
        return super().vote(raw,manifest)


def peer(root,i,create=False):
    folder = root/str(i)
    if create:
        folder.mkdir()
    guard = ActiveGuard(root/f'pin-{i}.db',ORIGIN,public(members[i]),create=create)
    return ProbeReplica(folder,FIELDS,members[i],plan=PLAN,anchor=guard,
                          vault=root/f'vault-{i}.db',create=create)


def prepare(peers,state):
    p = peers[0]
    closed,_ = state.control('close',1008,state.at(1008))
    rejects('HISTORY_REQUIRED',p.check_archive,closed)
    rejects('undelivered range',p.attest,1,1009)
    parts = []
    for lo,hi in [(1,257),(258,1008)]:
        signed = [member.attest(lo,hi) for member in peers]
        cert = certify(signed[:2])
        payload = b''.join(ROW.pack(*r) for r in state.rows[lo-1:hi])
        parts.append((cert,payload))
        rejects('receipt quorum',certify,signed[:1])
        rejects('receipt signer',p.verify_range,certify([signed[0]]*2))
        body,proof = decode(cert)
        rejects('receipt quorum',p.verify_range,cbor([body,proof[:1]]))
        rejects('signature',p.verify_range,flip(cert))
        rejects('range digest',p.vault.append,cert,flip(payload),p.verify_range)
        rejects('range payload',p.vault.append,cert,payload[:-1],p.verify_range)
    rejects('range gap',p.vault.append,*parts[1],p.verify_range)
    for i,(cert,payload) in enumerate(parts):
        for member in peers:
            assert member.vault.append(cert,payload,member.verify_range)
            assert not member.vault.append(cert,payload,member.verify_range)
            if not i:
                rejects('HISTORY_REQUIRED',member.check_archive,closed)
            else:
                member.check_archive(closed)
    rejects('range conflict',p.vault.append,certify(signed),payload,p.verify_range)


def crash_worker(folder,cut):
    connect = sqlite3.connect
    class Fault(sqlite3.Connection):
        inserted = False

        def execute(self,sql,*args,**kwargs):
            result = super().execute(sql,*args,**kwargs)
            if sql.startswith('INSERT INTO ranges'):
                self.inserted = True
                if cut=='insert':
                    os._exit(41)
            return result

        def __exit__(self,*args):
            result = super().__exit__(*args)
            if self.inserted and cut=='commit':
                os._exit(41)
            return result

    source = peer(folder,1)
    _,cert,rows = source.vault.fetch(1,source.verify_range)
    store = ReceiptStore(folder/(cut+'.db'),ORIGIN.config,create=True)
    with patch('sqlite3.connect',lambda *a,**kw:connect(*a,factory=Fault,**kw)):
        store.append(cert,b''.join(rows),source.verify_range)
    raise AssertionError('cut not reached')


def crash_checks(root,source):
    _,cert,rows = source.vault.fetch(1,source.verify_range)
    for cut in ('insert','commit'):
        result = subprocess.run([sys.executable,__file__,'--cut',str(root),cut],timeout=30)
        assert result.returncode==41
        store = ReceiptStore(root/(cut+'.db'),ORIGIN.config)
        if cut=='insert':
            rejects('HISTORY_REQUIRED',store.fetch,1,source.verify_range)
        else:
            assert store.fetch(257,source.verify_range)==(1,cert,rows)
        assert store.append(cert,b''.join(rows),source.verify_range)==(cut=='insert')
        assert store.fetch(1,source.verify_range)==(1,cert,rows)


def check(root):
    for n in (1,2,3,7,8,9,1023,1024):
        rows = [ROW.pack(k,*intent(k),1) for k in range(1,n+1)]
        for i in {0,n//2,n-1}:
            result,path = tree(rows,i)
            assert inclusion(rows[i],i,n,path)==result
            rejects('receipt path',inclusion,rows[i],i,n,path+[result])
    assert run(root,make_peer=peer,before_close=prepare)==SOURCE
    assert ProbeReplica.blocked>=2
    p = peer(root,0)
    crash_checks(root,p)
    start = p.anchor.position(),p.base
    assert p.current_stream().balance==991
    pins = {}
    cursor = ORIGIN
    for item in SOURCE['segments']:
        cursor,manifest = verify_chain(FIELDS)(cursor,bytes.fromhex(item['header']))
        pins[cursor.start] = cursor.config,manifest
    def lookup(req,i):
        return p.lookup(req,i,authorize=lambda scope,seq: scope==BINDING and seq==i)
    def check_one(raw,req,i,pin=pins.get):
        return verify_receipt(raw,PLAN,FIELDS,pin,req,i)
    samples,sizes = [],[]
    accepted = 0
    for seq in range(1,1009):
        if seq%16==1:
            request = consume(seq,16)
        raw = lookup(request,seq)
        status = check_one(raw,request,seq)
        assert status==('COMMITTED' if seq%64 else 'REJECTED')
        accepted += int(status=='COMMITTED')
        sizes.append(len(raw))
        if seq in (1,64,256,257,258,1008):
            samples.append(dict(seq=seq,request=request.hex(),receipt=raw.hex(),status=status))
            rejects('receipt checkpoint',check_one,raw,request,seq,lambda _:None)
            cert,row,path = decode(raw)
            rejects('receipt inclusion',check_one,cbor([cert,flip(row),path]),request,seq)
            rejects('receipt inclusion',check_one,cbor([cert,row,[flip(path[0])]+path[1:]]),request,seq)
            rejects('receipt path',check_one,cbor([cert,row,path[:-1]]),request,seq)
            rejects('signature',check_one,cbor([flip(cert),row,path]),request,seq)
    assert accepted==993
    rejects('HISTORY_REQUIRED',lookup,consume(1009),1009)
    rejects('request sequence',lookup,consume(2),1)
    rejects('ID_CONFLICT',lookup,message(agent,BINDING,'consume',1,[intent(2)]),1)
    rejects('ID_CONFLICT',lookup,message(agent,BINDING,'consume',1,[[intent(1)[0],2]]),1)
    with patch.object(p.vault,'proof',side_effect=AssertionError):
        rejects('DENIED',lambda:p.lookup(b'',1,authorize=lambda *_:False))
    with closing(p.vault.open()) as db:
        total = db.execute('SELECT sum(length(certificate)+length(payload)) FROM ranges').fetchone()[0]
        payload = db.execute('SELECT payload FROM ranges WHERE first=1').fetchone()[0]
        db.execute('UPDATE ranges SET payload=? WHERE first=1',(flip(payload),))
        rejects('range digest',lookup,consume(1),1)
        db.execute('DELETE FROM ranges WHERE first=1')
        rejects('HISTORY_REQUIRED',lookup,consume(1),1)
    backup = peer(root,1)
    cert,row,path = backup.vault.proof(1,backup.verify_range)
    assert check_one(cbor([cert,row,path]),consume(1),1)=='COMMITTED'
    cold = peer(root,0)
    assert start==(cold.anchor.position(),cold.base) and cold.current_stream().balance==991
    return dict(profile='WRP-O1-RC1/1',source='ordered-1.json',samples=samples,
                metrics=dict(queries=len(sizes),committed=accepted,rejected=len(sizes)-accepted,
                             min_bytes=min(sizes),max_bytes=max(sizes),archive_bytes=total,balance=991))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    if sys.argv[1:2]==['--cut']:
        crash_worker(Path(sys.argv[2]),sys.argv[3])
    with TemporaryDirectory() as tmp:
        result = check(Path(tmp))
    target = SPECS/'receipts-1.json'
    if sys.argv[1:]==['--generate']:
        with target.open('x',encoding='utf8',newline='\n') as out:
            out.write(json.dumps(result,indent=2)+'\n')
    else:
        assert json.loads(target.read_text(encoding='utf8'))==result
    print('PASS: O1-RC1 two archive crash cuts, original seals byte-identical, rejection and tamper cases, cold restart')
    print('PASS: O1-RC1',result['metrics'])

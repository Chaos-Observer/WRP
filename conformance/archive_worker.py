"""Opt-in C2 three-host worker. Standard streams carry public fixture data only."""
from contextlib import closing
from hashlib import sha256
from pathlib import Path
import json,sys
from check_archive_sync import (source,restore,verify,state,origin,entry,validate,anchor,
                                Portfolio,cbor,decode,rejects,samples,ReceiptStore)


def summary(store):
    digest = sha256()
    accepted = 0
    for i in range(1,state.floor+1):
        proof = cbor(list(store.proof(i,verify)))
        result = validate(anchor.head,*entry(i,proof))
        accepted += int(result=='COMMITTED')
        digest.update(proof)
    assert accepted==993
    return dict(proofs=digest.hexdigest(),queries=state.floor,accepted=accepted,balance=state.balance)


def run(mode,folder):
    if mode=='export':
        store = source(folder)
        ranges = []
        for i in (1,258):
            _,cert,rows = store.fetch(i,verify)
            ranges.append([i,cert,b''.join(rows)])
        return cbor(ranges)
    if mode=='first':
        index,cert,payload = decode(sys.stdin.buffer.read(53249))
        stage = restore(folder,True)
        assert stage.accept(index,cert,payload)
        rejects('HISTORY_REQUIRED',stage.finish,state)
        return str(stage.missing()).encode()
    if mode=='resume':
        index,cert,payload = decode(sys.stdin.buffer.read(53249))
        stage = restore(folder)
        assert index==stage.missing()==258
        rejects('range digest',stage.accept,index,cert,payload[:-1]+bytes([payload[-1]^1]))
        assert stage.accept(index,cert,payload)
        store = stage.finish(state)
        wallet = Portfolio(folder/'wallet.db',anchor.head,validate,create=True)
        rows = [entry(s['seq'],cbor(list(store.proof(s['seq'],verify)))) for s in samples]
        assert wallet.merge(rows)==6
        return b'complete'
    if mode=='audit':
        store = restore(folder).finish(state)
        wallet = Portfolio(folder/'wallet.db',anchor.head,validate)
        for s in samples:
            assert wallet.get(origin,s['seq'])[0]==s['status']
        return json.dumps(summary(store)).encode()
    if mode=='origin':
        return json.dumps(summary(ReceiptStore(folder/'source.db',origin))).encode()
    raise ValueError('mode')


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    sys.stdout.buffer.write(run(sys.argv[1],Path.cwd()))

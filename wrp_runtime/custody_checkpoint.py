"""One-seat handover evidence for frozen FW1-C1 replicas. Does not run elections."""
from .custody import PROFILE,array,check,decode,digest,encode,hexstr,pub,sign,symbol,verify


def members(group):
    array(group,3)
    check(all(hexstr(k,64) for k in group) and len(set(group))==3,'members')
    return set(group)


def proposal(snapshot,epoch,prev,after):
    profile,name,scope,rows=array(snapshot,4)
    check(profile==PROFILE and symbol(name) and hexstr(scope,64),'snapshot')
    array(rows,4)
    for row,table in zip(rows,['issuance','assets','inbox','outbox']):
        tag,count,root=array(row,3)
        check(tag==table and type(count) is int and 0<=count<2**53 and hexstr(root,64),'table')
    check(type(epoch) is int and 0<=epoch<2**53-1,'epoch')
    check(len(members(prev)&members(after))==2,'one seat')
    return ['FW1-H1',name,epoch,epoch+1,digest(snapshot),prev,after]


def attest(key,phase,body,local_snapshot):
    check(phase in ('freeze','installed'),'phase')
    check(body==proposal(local_snapshot,body[2],body[5],body[6]),'local snapshot')
    check(pub(key) in body[5 if phase=='freeze' else 6],'seat')
    return [pub(key),sign(key,[phase,digest(body)])]


def confirm(raw,expected):
    body,old,new=array(decode(raw),3)
    check(encode(body)==encode(expected),'pin')
    for rows,group,phase in [(old,body[5],'freeze'),(new,body[6],'installed')]:
        check(type(rows) is list and 2<=len(rows)<=3,'quorum')
        seen=set()
        for row in rows:
            key,record=array(row,2)
            check(key in group and key not in seen,'duplicate seat')
            check(verify(key,record)==[phase,digest(body)],'binding')
            seen.add(key)
    return body[4]

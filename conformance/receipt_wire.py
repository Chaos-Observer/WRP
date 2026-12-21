"""O1-RC1 historical decision receipts. Only the authenticated host may expose lookup."""
from contextlib import closing
from hashlib import sha256

from active_guard_wire import GuardedArchive
from agent_wire import read_signed
from check_identity import public
from core_wire import cbor,decode
from identity_log import verify
from ordered_wire import OrderedReplica,genesis,scope
from witness_wire import array
from wrp.chunks import content_id
from wrp.ordered import Stream,ROW,WINDOW,digest,number,validate_batch
from wrp.receipts import ReceiptStore,inclusion,tree
from wrp.witness import require

PURPOSE = b'WRP-O1-RC1-RANGE\0'


def certify(attestations):
    require(type(attestations) is list and 2<=len(attestations)<=3,'receipt quorum')
    body = attestations[0][0]
    require(all(cbor(statement)==cbor(body) for statement,_,_ in attestations),'range disagreement')
    return cbor([body,sorted([[k,sig] for _,k,sig in attestations])])


def certificate(raw,fields,pinned):
    """pinned(position) returns the trusted (successor config, manifest root) for this group."""
    require(type(raw) is bytes and 0<len(raw)<=1024,'certificate size')
    body,proof = array(decode(raw),2)
    version,origin,binding,pos,config,manifest,first,last,root = array(body,9)
    require(type(version) is int and version==1 and origin==genesis(fields).config
            and binding==fields[0],'receipt binding')
    require(number(pos) and pos>0 and digest(config) and digest(manifest) and
            pinned(pos)==(config,manifest),'receipt checkpoint')
    require(number(first) and number(last) and first>0 and 1<=last-first+1<=WINDOW
            and digest(root),'range size')
    require(type(proof) is list and 2<=len(proof)<=3,'receipt quorum')
    prior = b''
    for pair in proof:
        member,sig = array(pair,2)
        require(digest(member) and member in fields[2] and prior<member,'receipt signer')
        verify(member,PURPOSE,body,sig)
        prior = member
    return first,last,root


def check_request(plan,request,seq):
    require(number(seq) and seq>0,'receipt sequence')
    verb,raw = array(decode(request),2)
    binding,action,first,items = read_signed(raw,plan[1],b'WRP-O1-ACTION\0',4)
    require(verb==action=='consume' and binding==scope(plan),'action binding')
    validate_batch(first,items)
    require(first<=seq<first+len(items),'request sequence')
    return items[seq-first]


def verify_receipt(raw,plan,fields,pinned,request,seq):
    require(type(raw) is bytes and 0<len(raw)<=1536,'receipt size')
    require(scope(plan)==fields[0],'stream plan')
    intent,units = check_request(plan,request,seq)
    cert,row,path = array(decode(raw),3)
    first,last,root = certificate(cert,fields,pinned)
    require(first<=seq<=last,'receipt sequence')
    require(inclusion(row,seq-first,last-first+1,path)==root,'receipt inclusion')
    index,original,amount,ok = ROW.unpack(row)
    require(index==seq and number(amount) and amount>0 and ok in (0,1),'receipt row')
    require((intent,units)==(original,amount),'ID_CONFLICT')
    return 'COMMITTED' if ok else 'REJECTED'


class ReceiptArchive(GuardedArchive):
    schema_version = 4


class ReceiptReplica(OrderedReplica):
    archive_type = ReceiptArchive

    def __init__(self,path,fields,secret,*,plan,anchor,vault,create=False):
        self.vault = ReceiptStore(vault,genesis(fields).config,create=create)
        super().__init__(path,fields,secret,plan=plan,anchor=anchor,create=create)

    def pinned(self,pos):
        # The local chain was verified on activation. Hosts serialize lifecycle changes.
        require(self.ready and self.anchor.current()==self.cursor,'inactive replica')
        if pos>self.cursor.start:
            return None
        with closing(self.archive.open()) as db:
            return db.execute('SELECT config,state FROM chain WHERE pos=?',(pos,)).fetchone()

    def verify_range(self,raw):
        return certificate(raw,self.fields,self.pinned)

    def current_stream(self):
        if self.base is None:
            return Stream.new(self.fields[0],self.plan[4])
        return Stream.restore(self.base,self.fields[0],self.plan[4])

    def attest(self,first,last):
        self._check_local()
        state = self.current_stream()
        require(number(first) and number(last) and state.floor<first<=last<=state.delivered,
                'undelivered range')
        manifest = content_id(self.base)
        require(self.pinned(self.cursor.start)==(self.cursor.config,manifest),'receipt checkpoint')
        rows = [ROW.pack(*r) for r in state.rows[first-1-state.floor:last-state.floor]]
        body = [1,self.genesis.config,state.scope,self.cursor.start,self.cursor.config,
                manifest,first,last,tree(rows)[0]]
        return body,public(self.key),self.key.sign(PURPOSE+cbor(body))

    def check_archive(self,state):
        """Freeze only the newly closed range, before voting and before archive rotation."""
        prior = self.current_stream()
        require(state.floor>=prior.floor,'floor rollback')
        index,root,spent = prior.floor+1,prior.prefix,prior.spent
        while index<=state.floor:
            first,_,rows = self.vault.fetch(index,self.verify_range)
            for raw in rows[index-first:]:
                if index>state.floor:
                    break
                _,_,amount,ok = ROW.unpack(raw)
                root = sha256(b'WRP-O1-STEP\0'+root+raw).digest()
                spent += amount*ok
                index += 1
        require((root,spent)==(state.prefix,state.spent),'closed history')

    def lookup(self,request,seq,*,authorize):
        # Only the host supplies this callback from the current authenticated session.
        require(authorize(self.fields[0],seq) is True,'DENIED')
        check_request(self.plan,request,seq)
        require(seq<=self.current_stream().floor,'HISTORY_REQUIRED')
        cert,row,path = self.vault.proof(seq,self.verify_range)
        raw = cbor([cert,row,path])
        verify_receipt(raw,self.plan,self.fields,self.pinned,request,seq)
        return raw

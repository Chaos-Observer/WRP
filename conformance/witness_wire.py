"""W1 authenticated fixed-membership quorum. All network adapters use the same CBOR frames."""
from hashlib import sha256

from agent_wire import sign
from check_identity import public
from core_wire import cbor, decode
from identity_log import verify
from wrp.witness import Witness, head, highest, require, term_number

REQUEST = b'WRP-W1-WRITER\0'
PROMISE = b'WRP-W1-PROMISE\0'
VOTE = b'WRP-W1-VOTE\0'


def digest(data):
    return sha256(data).digest()


def array(value, length):
    require(type(value) is list and len(value) == length, 'frame')
    return value


class Group:
    def __init__(self, fields):
        plan, region, members, writers = array(fields,4)
        require(type(plan) is bytes and len(plan)==32 and region in ('A','B','C'), 'region')
        array(members,3)
        array(writers,2)
        keys = members+writers
        require(all(type(k) is bytes and len(k)==32 for k in keys) and len(set(keys))==5,'keys')
        self.members, self.writers = tuple(members),tuple(writers)
        self.fields = cbor(fields)
        self.config = digest(b'WRP-W1-GROUP\0'+self.fields)

    def request(self, writer, term, verb, history=None, proof=None):
        require(term_number(term) and public(writer)==self.writers[(term-1)%2], 'owner')
        return sign(writer,REQUEST,[self.config,term,verb,history,proof])

    def inspect(self, request):
        body,sig = array(decode(request),2)
        config,term,verb,history,proof = array(body,5)
        require(config==self.config and term_number(term), 'configuration')
        verify(self.writers[(term-1)%2],REQUEST,body,sig)
        if verb == 'prepare':
            require(history is None and proof is None, 'prepare')
        elif verb == 'adopt':
            root = head(config,history)
            _,length,expected = self.promises(term,proof)
            require((len(history),root)==(length,expected), 'wrong adoption')
        elif verb == 'append':
            head(config,history)
            require(len(history)>0, 'empty append')
            self.certificate(term,history[:-1],proof)
        else:
            raise ValueError('verb')
        return term,verb,history

    def signatures(self, purpose, term, proof):
        require(term_number(term) and type(proof) is list and 2 <= len(proof) <= 3, 'quorum')
        seen = set()
        for row in proof:
            member,body,sig = array(row,3)
            require(member in self.members and member not in seen, 'member')
            seen.add(member)
            require(type(body) is list and len(body)>=2 and body[0]==self.config
                    and type(body[1]) is int and body[1]==term, 'binding')
            verify(member,purpose,body,sig)
            yield body

    def promises(self, term, proof):
        positions = []
        for body in self.signatures(PROMISE,term,proof):
            _,_,accepted,n,root = array(body,5)
            require(type(accepted) is int and 0 <= accepted < term and type(n) is int
                    and 0 <= n <= 128 and type(root) is bytes and len(root)==32, 'position')
            require(accepted or (not n and root==head(self.config,[])), 'initial')
            positions.append((accepted,n,root))
        return highest(positions)

    def certificate(self, term, history, proof):
        root = head(self.config,history)
        for body in self.signatures(VOTE,term,proof):
            require(cbor(body)==cbor([self.config,term,len(history),root]), 'cursor')
        return root

    def process(self, path, key, raw, *, create=False, store=None):
        member = public(key)
        require(member in self.members, 'member')
        term,verb,history = self.inspect(raw)
        if store is None:
            store = Witness(path,self.config,member,create=create)
        else:
            require(not create and (store.config,store.member)==(self.config,member),'witness binding')
        if verb == 'prepare':
            prior,old = store.prepare(term)
            body = [self.config,term,prior,len(old),head(self.config,old)]
            return cbor([[member,body,key.sign(PROMISE+cbor(body))],old])
        root = store.accept(term,history,adoption=verb=='adopt')
        body = [self.config,term,len(history),root]
        return cbor([member,body,key.sign(VOTE+cbor(body))])


class Coordinator:
    """One active proposer per assigned term. A local certificate never grants a new term."""
    def __init__(self, group, key, cache, call, replay):
        self.group, self.key, self.cache = group,key,cache
        self.call, self.replay = call,replay
        self.state = 'RECOVERING'
        self.term = 0

    def _round(self, peers, request):
        replies = []
        for peer in peers:
            try:
                replies.append(decode(self.call(peer,request)))
            except (TimeoutError,ConnectionError):
                continue
        require(len(replies)>=2,'quorum')
        return replies

    def _publish(self, history, proof):
        self.group.certificate(self.term,history,proof)
        encoded = cbor([self.term,history,proof])
        temp = self.cache.with_suffix('.tmp')
        temp.write_bytes(encoded)
        temp.replace(self.cache)
        self.commit = encoded
        self.state = 'ACTIVE'

    def recover(self, term, peers):
        self.state = 'RECOVERING'
        self.term = term
        request = self.group.request(self.key,term,'prepare')
        responses = self._round(peers,request)
        promises = [array(r,2)[0] for r in responses]
        _,n,root = self.group.promises(term,promises)
        candidates = [h for _,h in responses if len(h)==n and head(self.group.config,h)==root]
        require(candidates, 'missing history')
        history = candidates[0]
        self.replay(history)
        request = self.group.request(self.key,term,'adopt',history,promises)
        self._publish(history,self._round(peers,request))
        return len(history)

    def propose(self, entry, peers):
        require(self.state=='ACTIVE', 'inactive')
        self.state = 'FENCED'
        # A replaced/rolled back cache cannot be a base for further writes.
        require(self.cache.read_bytes()==self.commit, 'cache changed')
        term,prior,proof = decode(self.commit)
        history = prior+[entry]
        head(self.group.config,history)
        result = self.replay(history)
        request = self.group.request(self.key,term,'append',history,proof)
        self._publish(history,self._round(peers,request))
        return result

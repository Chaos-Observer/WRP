"""Framed mTLS RPC for invited replica operators only. Plaintext never sent."""
from pathlib import Path
import json,math,socket,ssl,threading
from time import monotonic
from hashlib import sha256
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from concurrent.futures import ThreadPoolExecutor
from .mesh import check,wire

ALPN='wrp-mesh/1'
LIMIT=131072
FRAME_TIMEOUT=20


def duration(value):
    check(type(value) in (int,float) and math.isfinite(value) and value>0,'positive finite timeout')
    return value


def context(folder,server,trust=None,identity=None):
    role=identity or ('writer.test' if server else 'reader.test')
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    trusted=list(trust) if trust is not None else [folder/('reader.test.pem' if server else 'writer.test.pem')]
    check(1<=len(trusted)<=32,'explicit TLS trust set')
    for cert in trusted:
        ctx.load_verify_locations(cafile=str(cert))
    ctx.verify_mode=ssl.CERT_REQUIRED
    ctx.load_cert_chain(str(folder/(role+'.pem')),str(folder/(role+'.key')))
    ctx.set_alpn_protocols([ALPN])
    return ctx



def identity_pin(path):
    cert=x509.load_pem_x509_certificate(Path(path).read_bytes())
    key=cert.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
    return sha256(key).hexdigest()


def client_key_pins(values,allow_empty=False):
    check(type(values) is list and (0 if allow_empty else 1)<=len(values)<=32 and
          all(type(pin) is str and len(pin)==64 and
              all(ch in '0123456789abcdef' for ch in pin) for pin in values) and
          len(set(values))==len(values),'client public-key pins')
    return frozenset(values)

def exactly(sock,n,deadline=None):
    data=bytearray()
    previous=sock.gettimeout() if deadline is not None else None
    try:
        while len(data)<n:
            if deadline is not None:
                left=deadline-monotonic()
                if left<=0:
                    raise TimeoutError('frame deadline exceeded')
                sock.settimeout(left if previous is None else min(previous,left))
            piece=sock.recv(n-len(data))
            if not piece:
                raise EOFError()
            if deadline is not None and monotonic()>=deadline:
                raise TimeoutError('frame deadline exceeded')
            data.extend(piece)
        return bytes(data)
    finally:
        if deadline is not None:
            # Another thread may be shutting down this socket while we read.
            try: sock.settimeout(previous)
            except OSError: pass


def receive(sock,*,timeout=FRAME_TIMEOUT):
    deadline=monotonic()+duration(timeout)
    size=int.from_bytes(exactly(sock,4,deadline),'big')
    check(0<size<=LIMIT,'frame')
    data=exactly(sock,size,deadline)
    obj=json.loads(data)
    check(wire(obj)==data,'canonical')
    return obj


def send(sock,data):
    payload=wire(data)
    check(0<len(payload)<=LIMIT,'size')
    sock.sendall(len(payload).to_bytes(4,'big')+payload)


class Link:
    def __init__(self,ctx,address,server_key_pin,timeout=12):
        self.timeout=duration(timeout)
        self.closed=False
        raw=socket.create_connection(address,timeout=timeout)
        try:
            self.sock=ctx.wrap_socket(raw,server_hostname='writer.test')
            check(self.sock.selected_alpn_protocol()==ALPN,'profile')
            peer=self.sock.getpeercert(binary_form=True)
            check(peer is not None and type(server_key_pin) is str and len(server_key_pin)==64 and
                  sha256(x509.load_der_x509_certificate(peer).public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)).hexdigest()==server_key_pin,'untrusted server key identity')
        except BaseException:
            raw.close()
            if hasattr(self,'sock'):
                self.sock.close()
            raise
        self.lock=threading.Lock()

    def close(self):
        self.closed=True
        try: self.sock.shutdown(socket.SHUT_RDWR)
        except OSError: pass
        self.sock.close()

    def __call__(self,op,data):
        with self.lock:
            if self.closed:
                raise ConnectionError('link closed; request was not sent')
            try:
                send(self.sock,[op,data])
                response=receive(self.sock,timeout=self.timeout)
                check(type(response) is list and len(response)==2 and
                      type(response[0]) is bool,'RPC response')
                ok,result=response
            except EOFError as exc:
                self.close()
                raise ConnectionError('lost reply; request outcome unknown') from exc
            except (OSError,ValueError,TypeError,RecursionError):
                # Never reuse a stream containing a partial or invalid response.
                # No reconnect or request replay is attempted here.
                self.close()
                raise
            if not ok:
                raise ValueError(result)
            return result



class HealthPeer:
    """Connect on demand, never reuse a health reply or retain an idle slot."""
    def __init__(self,ctx,address,pin,timeout=3):
        self.ctx,self.address,self.pin,self.timeout=ctx,address,pin,timeout
        client_key_pins([pin])

    def __call__(self,op,data):
        check(op=='health' and data is None,'health-only link')
        link=Link(self.ctx,self.address,self.pin,timeout=self.timeout)
        try:
            return link(op,data)
        finally:
            link.close()


class QuorumFreshness:
    """Fail closed against the installed membership, using a pinned peer superset.

    The configured peer set may include a prospective successor. Only peers in
    the locally installed roster are queried. A standby or retired local seat
    may only co-sign a rotation admitting it after catching up to the old quorum.
    Install remains the certificate-checked convergence path.
    """
    def __init__(self,local,peers,roster):
        self.local,self.peers,self.roster=local,list(peers),frozenset(roster)
        check(2<=len(self.peers)<=4,'two to four pinned freshness peers required')
        ids=[seat for seat,_ in self.peers]
        check(len(set(ids))==len(ids) and self.local.id not in ids and
              set(ids).issubset(self.roster) and self.local.id in self.roster,
              'freshness trust roster')
        check(set(local.members()).issubset(self.roster),'installed members outside pinned roster')

    def __call__(self,op,data,pin):
        # A valid majority certificate is independently verified by Seat.install.
        # It must remain installable while replicas are converging.
        if op in ('install','install_page'):
            return True
        active=tuple(self.local.members())
        if not set(active).issubset(self.roster):
            return False
        local_health=self.local.handle('health',None)
        successor_vote=False
        if self.local.id not in active:
            if op!='vote' or type(data) is not list:
                return False
            try:
                prospective=self.local.prospective_members(data)
            except (ValueError,TypeError,IndexError,KeyError):
                return False
            successor_vote=(data[0][6]=='rotate' and self.local.id in prospective)
            if not successor_vote:
                return False
        expected=set(active)-({self.local.id} if self.local.id in active else set())
        links={seat:link for seat,link in self.peers if seat in expected}
        if set(links)!=expected:
            return False
        rows=[] if successor_vote else [local_health]
        for seat in sorted(expected):
            link=links[seat]
            try:
                row=link('health',None)
            except (OSError,ValueError,ConnectionError):
                continue
            if (type(row) is list and len(row)==5 and row[0]==seat and
                type(row[1]) is int and row[1]>=0 and type(row[2]) is str and
                len(row[2])==64 and all(ch in '0123456789abcdef' for ch in row[2]) and
                type(row[3]) is int and row[3]>=0 and
                (row[4] is None or (type(row[4]) is list and len(row[4])==2 and
                                    type(row[4][0]) is str and type(row[4][1]) is str and
                                    len(row[4][1])==64 and
                                    all(ch in '0123456789abcdef' for ch in row[4][1])))):
                rows.append(row)
        ids=[row[0] for row in rows]
        if (len(set(ids))!=len(ids) or
            (not successor_vote and self.local.id not in ids) or len(rows)<2):
            return False
        top=max(row[1] for row in rows)
        tips=[row for row in rows if row[1]==top]
        groups={}
        for row in tips:
            groups.setdefault((row[1],row[2],row[3]),[]).append(row)
        winners=[key for key,items in groups.items() if len(items)>=2]
        local_tip=(local_health[1],local_health[2],local_health[3])
        if len(winners)!=1:
            return False
        if local_tip!=winners[0] or tuple(self.local.members())!=active:
            return False
        pending=[row[4] for row in tips if row[4] and row[4][0]=='transport']
        if pending:
            if op!='vote' or type(data) is not list:
                return False
            from .mesh import root
            if any(root(data)!=ballot[1] for ballot in pending):
                return False
        return True


def serve(listener,ctx,handle,stop,allowed_client_keys,authorize=None,authenticated=False,
          peer_client_keys=(),freshness=None,*,frame_timeout=FRAME_TIMEOUT,handshake_timeout=20):
    duration(frame_timeout);duration(handshake_timeout)
    allowed_client_keys=client_key_pins(list(allowed_client_keys),allow_empty=True)
    peer_client_keys=client_key_pins(list(peer_client_keys),allow_empty=True)
    authorize=authorize or (lambda pin:pin in allowed_client_keys)
    # Bound accepted connections including pending TLS handshakes. Application
    # sessions and replica-health probes have independent lanes.
    total_slots=threading.BoundedSemaphore(16)
    application_slots=threading.BoundedSemaphore(8)
    health_slots=threading.BoundedSemaphore(2)
    active=set()
    active_lock=threading.Lock()
    closing=threading.Event()
    def connection(raw):
        lane=None
        sock=raw
        try:
            # Swap ownership before starting the blocking TLS handshake. The
            # accept-loop cleanup can then interrupt every tracked connection.
            with active_lock:
                if closing.is_set():
                    return
                raw.settimeout(handshake_timeout)
                sock=ctx.wrap_socket(raw,server_side=True,do_handshake_on_connect=False)
                active.discard(raw)
                active.add(sock)
            sock.do_handshake()
            check(sock.selected_alpn_protocol()==ALPN,'profile')
            peer=sock.getpeercert(binary_form=True)
            check(peer is not None,'client certificate required')
            pin=sha256(x509.load_der_x509_certificate(peer).public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)).hexdigest()
            check(authorize(pin) or pin in peer_client_keys,'uninvited client key')
            sock.settimeout(frame_timeout)
            first=True
            while not stop.is_set():
                request=receive(sock,timeout=frame_timeout)
                check(type(request) is list and len(request)==2 and type(request[0]) is str,'RPC request')
                op,data=request
                is_peer_health=(op=='health' and pin in peer_client_keys)
                if first:
                    candidate=health_slots if is_peer_health else application_slots
                    if not candidate.acquire(blocking=False):
                        return
                    lane=candidate
                    first=False
                # A session cannot switch between the two reserved lanes.
                if (lane is health_slots)!=is_peer_health:
                    return
                if not is_peer_health and not authorize(pin):
                    return
                if op=='health' and not is_peer_health:
                    return
                if freshness is not None and op!='health' and not freshness(op,data,pin):
                    return
                if stop.is_set():
                    return
                try:
                    result=[True,handle(op,data) if is_peer_health else
                            (handle(op,data,pin,allowed_client_keys) if authenticated else handle(op,data))]
                except (ValueError,TypeError,IndexError,KeyError):
                    result=[False,'refused']
                send(sock,result)
        except (OSError,ValueError,EOFError,RecursionError,TypeError):
            return
        finally:
            try: sock.close()
            except OSError: pass
            with active_lock:
                active.discard(raw)
                active.discard(sock)
            if lane is not None:
                lane.release()
            total_slots.release()
    listener.settimeout(.4)
    workers=ThreadPoolExecutor(max_workers=16)
    try:
        while not stop.is_set():
            try:
                raw,_=listener.accept()
            except socket.timeout:
                continue
            except OSError:
                if stop.is_set() or listener.fileno()<0:
                    break
                raise
            if not total_slots.acquire(blocking=False):
                raw.close()
                continue
            with active_lock:
                active.add(raw)
            try:
                workers.submit(connection,raw)
            except BaseException:
                with active_lock:
                    active.discard(raw)
                raw.close()
                total_slots.release()
                raise
    finally:
        stop.set()
        # Closing the sockets interrupts handshake and receive, so worker-pool
        # shutdown does not have to wait for idle connection deadlines. A handler
        # already executing still owns its transaction and is allowed to finish.
        with active_lock:
            closing.set()
            sockets=list(active)
        for sock in sockets:
            try: sock.shutdown(socket.SHUT_RDWR)
            except OSError: pass
            sock.close()
        workers.shutdown(wait=True)

"""Standalone WRP reference node. The local API works with any client."""
import argparse
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import json
import threading
import traceback
import tempfile
from .federation import Federation, Refused, require

class Handler(BaseHTTPRequestHandler):
    timeout = 8

    def log_message(self, *args):
        pass

    def reply(self, status, body, mime='application/json'):
        if isinstance(body, dict):
            body = json.dumps(body).encode()
        self.send_response(status)
        self.send_header('Content-Type', mime)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Cross-Origin-Resource-Policy', 'same-origin')
        self.send_header('Content-Security-Policy', "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'")
        self.end_headers()
        self.wfile.write(body)

    def local(self):
        return self.headers.get_all('Host') == [self.server.host]

    def do_GET(self):
        if not self.local():
            return self.reply(403,{})
        if self.path=='/node':
            return self.reply(200,dict(profile='wrp-fw1-lab/1',worlds=[0,1]))
        self.reply(404,{})

    def do_POST(self):
        if not self.local() or self.headers.get_all('Origin')!=['http://'+self.server.host]:
            return self.reply(403,{})
        if self.path!='/api' or self.headers.get_content_type()!='application/json':
            return self.reply(404,{})
        f = self.server.federation
        try:
            length = self.headers.get('Content-Length','')
            require(length.isdecimal() and len(length)<6 and 0<int(length)<=2048 and 'Transfer-Encoding' not in self.headers)
            d = json.loads(self.rfile.read(int(length)))
            require(type(d) is dict)
            op = d.get('op')
            self.op = op
            if op in ('login','register'):
                token = f.accounts.login(d.get('name'),d.get('pass'),op=='register')
                return self.reply(200,dict(token=token))
            actor = f.accounts.identify(self.headers.get('X-WRP-Session',''),op=='logout')
            if op=='logout':
                return self.reply(200,{})
            w = d.get('world')
            require(type(w) is int and w in (0,1))
            if op=='state':
                result = f.regions[w].state(actor)
            elif op=='export':
                with f.regions[w].locked():
                    return self.reply(200,f.regions[w].room.export(),'application/cbor')
            else:
                result = f.apply(actor,d)
            self.reply(200,result)
        except Refused as e:
            self.reply(401 if str(e)=='login' else 409,dict(error=str(e)))
        except (json.JSONDecodeError,UnicodeError,RecursionError):
            self.reply(400,{})
        except Exception:
            traceback.print_exc()
            self.reply(503,dict(error='retry'))


def cluster(stack,args):
    from wrp_runtime.cluster_live import Remote, connect, deploy, BytesIO, ZipFile, ZIP_DEFLATED, CORE
    package = BytesIO()
    with ZipFile(package,'w',ZIP_DEFLATED) as z:
        for name in ('wrp','conformance'):
            for f in (CORE/name).glob('*.py'):
                z.writestr(f.relative_to(CORE).as_posix(), f.read_bytes())
    endpoints = [deploy(stack,connect(stack,*args[i:i+2]),package.getvalue(),standby=True) for i in (0,2)]
    return lambda i,r:Remote(endpoints[i-1],i,r)


def maintain(f):
    # A failing world must not prevent unrelated agents from making progress.
    try:
        f.reconcile()
    except Exception:
        traceback.print_exc()
    for r in f.regions:
        try:
            if r.version < 20:
                r.step(None,dict(op='settle'),auto=True)
        except Exception:
            traceback.print_exc()


def pulse(server, stop):
    f = server.federation
    while not stop.wait(12):
        maintain(f)


class Server(ThreadingHTTPServer):
    daemon_threads = False


def main():
    import signal
    if hasattr(signal, 'SIGBREAK'):
        signal.signal(signal.SIGBREAK, signal.default_int_handler)
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--profile',type=Path)
    cli.add_argument('--port',type=int,default=0)
    cli.add_argument('--remote',nargs=4)
    opts = cli.parse_args()
    if opts.profile and opts.remote:
        cli.error('remote witness experiment requires a temporary profile')
    with ExitStack() as stack:
        factory = cluster(stack,opts.remote) if opts.remote else None
        root = opts.profile or stack.enter_context(tempfile.TemporaryDirectory())
        federation = Federation(root,factory)
        stack.callback(federation.close)
        server = stack.enter_context(Server(('127.0.0.1',opts.port),Handler))
        server.host = '127.0.0.1:'+str(server.server_port)
        server.federation = federation
        print('http://'+server.host,flush=True)
        stop = threading.Event()
        thread = threading.Thread(target=pulse,args=(server,stop))
        thread.start()
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            stop.set()
            thread.join()
        if factory:
            print('witness calls',[[getattr(n,'calls',0) for n in region.room.nodes]
                                   for region in federation.regions])


if __name__=='__main__':
    main()

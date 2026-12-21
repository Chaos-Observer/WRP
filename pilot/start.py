"""WRP Windows pilot. The standalone node and bundled UI have separate listeners."""
import argparse
from contextlib import ExitStack
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import sys
import threading
import time
import webbrowser
from stats import Stats,VERSION

from portal import Gateway,ASSETS
from wrp_runtime.node import Federation,Server,Handler,pulse


class Pilot(Gateway):
    def do_GET(self):
        if self.local() and self.path=='/metrics':
            return self.reply(200,self.server.stats.export())
        super().do_GET()


class Node(Handler):
    def do_POST(self):
        self.started=time.monotonic()
        super().do_POST()

    def reply(self,status,body,mime='application/json'):
        if hasattr(self,'started'):
            self.server.stats.add(getattr(self,'op','other'),status,(time.monotonic()-self.started)*1000)
        return super().reply(status,body,mime)


def run():
    parser=argparse.ArgumentParser()
    parser.add_argument('--no-open',action='store_true')
    parser.add_argument('--profile',type=Path)

    args=parser.parse_args()
    root=args.profile or Path(os.environ['LOCALAPPDATA'])/'WRP-Pilot'/'alpha1'
    root.mkdir(parents=True,exist_ok=True)
    import msvcrt
    with ExitStack() as stack:
        lock=stack.enter_context((root/'active.lock').open('a+b'))
        try:
            msvcrt.locking(lock.fileno(),msvcrt.LK_NBLCK,1)
        except OSError:
            raise SystemExit('This profile is already running. Use the existing window.')
        f=Federation(root)
        stack.callback(f.close)
        node=stack.enter_context(Server(('127.0.0.1',0),Node))
        node.federation=f
        node.host='127.0.0.1:'+str(node.server_port)
        ui=stack.enter_context(ThreadingHTTPServer(('127.0.0.1',0),Pilot))
        ui.host='127.0.0.1:'+str(ui.server_port)
        ui.node=node.host
        node.stats=ui.stats=Stats()
        stop=threading.Event()
        worker=threading.Thread(target=pulse,args=(node,stop))
        server=threading.Thread(target=node.serve_forever)
        worker.start()
        server.start()
        try:
            link='http://'+ui.host+'/'
            print(link,flush=True)
            print('WRP Pilot '+VERSION+' | Node http://'+node.host+' | Ctrl+C to stop',flush=True)
            if not args.no_open:
                webbrowser.open(link)
            ui.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            stop.set()
            node.shutdown()
            server.join()
            worker.join()


if __name__=='__main__':
    run()

"""Two remote FS1 witnesses over SSH, with a separate worker process for each call."""
from contextlib import ExitStack
from io import BytesIO
from pathlib import Path
import sys
from zipfile import ZipFile, ZIP_DEFLATED

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from wrp_runtime.live_room import Room, CORE, cbor, public
from wrp_runtime.verify_room import verify_room
from core_wire import decode
from ssh_archive import connect, deploy, execute


class Remote:
    def __init__(self, endpoint, i, room):
        self.endpoint = endpoint
        self.replica = self
        self.room = room
        self.args = [room.plan, room.fields, room.keys[4+i].private_bytes_raw(), public(room.keys[9])]
        self.calls = 0
        self.member = "member-" + __import__("uuid").uuid4().hex

    def call(self, op, msg):
        t, path = self.endpoint
        raw = cbor([*self.args, self.calls == 0, op, msg])
        self.calls += 1
        output = execute(t, 'cd '+path+' && PYTHONPATH=. python3 -B conformance/check_frame_catchup.py worker ' + self.member, raw)
        ok, result = decode(output)
        if not ok:
            raise ValueError(result)
        return result

    def accept(self, data):
        return self.call('grant', data)

    def control(self, data):
        return self.call('control', data)

    def vote(self, data):
        return self.call('vote', data)

    def discover(self, data):
        return self.call('discover', data)

    def reload(self):
        from frame_stream_wire import FrameGroup
        from segment_wire import verifier
        from wrp.segments import Segment
        start, _, self.base = self.call('status', b'')
        cursor = Segment.genesis(self.room.group.config)
        for header in self.room.headers:
            if cursor.start == start:
                break
            cursor, _ = verifier(self.room.fields)(cursor, header)
        if cursor.start != start:
            raise ValueError('unexpected remote position')
        self.cursor = cursor


def run(factory):
    room = Room(factory=factory)

    def act(op, **fields):
        room.apply(dict(op=op, revision=room.revision, **fields))
        print(op, room.snapshot()['positions'], room.scene.items, flush=True)

    try:
        act('toggle', node=2)
        act('claim', actors=[0,1,2], item=0)
        act('toggle', node=2)
        act('sync', node=2)
        act('toggle', node=0)
        act('claim', actors=[0,1,2], item=1, revoke=True)
        act('toggle', node=0)
        act('sync', node=0)
        assert room.scene.items == (0,2,-1)
        assert all(n.replica.base == room.base for n in room.nodes)
        assert verify_room(room.export())[0] == room.scene
        print('PASS 3 witnesses, identical snapshots, verified replay', room.snapshot()['digest'])
        print('Remote worker invocations', [n.calls for n in room.nodes[1:]])
    finally:
        room.tmp.cleanup()


def main(args):
    if len(args)!=4 or not __debug__:
        raise SystemExit('user@host SHA256:pin user@host SHA256:pin')
    package = BytesIO()
    with ZipFile(package, 'w', ZIP_DEFLATED) as z:
        for name in ('wrp','conformance'):
            for f in (CORE/name).glob('*.py'):
                z.writestr(f.relative_to(CORE).as_posix(), f.read_bytes())
    with ExitStack() as stack:
        hosts = [connect(stack,*args[i:i+2]) for i in (0,2)]
        endpoints = [deploy(stack,t,package.getvalue(),standby=True) for t in hosts]
        run(lambda i, room: Remote(endpoints[i-1],i,room))
    print('Temporary remote stores cleaned')


if __name__ == '__main__':
    main(sys.argv[1:])

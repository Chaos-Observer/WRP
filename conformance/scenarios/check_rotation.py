"""Three additional round trips between two writers on live TLS connections."""
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_direct import exercise,check


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    with TemporaryDirectory() as tmp,ExitStack() as stack:
        root = Path(tmp)
        data = exercise(root,stack,fault='rotate')
        assert [e[2:] for e in data['events'] if e[1]=='recovered']==[
            [8,5,55],[10,6,52],[12,7,41]]
        check(data,root/'result.json')

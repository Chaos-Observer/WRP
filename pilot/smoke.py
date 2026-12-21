"""Exercise the extracted executable without repository modules or developer paths."""
import hashlib,json,os,sys,subprocess,tempfile
from pathlib import Path
from zipfile import ZipFile
from contextlib import contextmanager
import secrets

out=Path(sys.argv[1])
archive=next(out.glob('*.zip'))
digest=hashlib.sha256(archive.read_bytes()).hexdigest()
assert digest==(out/'SHA256SUMS.txt').read_text().split()[0]
with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)/'星港 内测'
    with ZipFile(archive) as z:
        assert not z.testzip()
        assert not any(n.endswith(('.sqlite','.db','.key','.pem')) for n in z.namelist())
        z.extractall(root)
    exe=root/'WRP-Pilot/WRP-Pilot.exe'
    env={k:v for k,v in os.environ.items() if not k.startswith('PYTHON')}
    reports=root/'reports'
    reports.mkdir()
    env['WRP_DEMO_PW']=secrets.token_hex(12)
    for stage in ['first','resume']:
        with subprocess.Popen([exe,'--profile',root/'实验存档','--no-open'],cwd=root,env=env,
                              text=True,stdout=subprocess.PIPE) as child:
            try:
                link=child.stdout.readline().strip()
                if not link.startswith('http://127.0.0.1:'):
                    raise RuntimeError('startup failed')
                subprocess.run(['node',Path(__file__).with_name('smoke.cjs').resolve(),link,stage,reports,out],
                               env=env,cwd=root,timeout=48,check=True)
            finally:
                child.terminate()
                child.wait(timeout=10)

    (reports/'bad.json').write_text('{}')
    sys.path.insert(0,str(Path(__file__).parent))
    from stats import validate
    for file in reports.glob('*.json'):
        data=file.read_bytes()
        try:
            doc=validate(json.loads(data))
            print(file.name,len(data),list(doc['counts']))
        except Exception as exc:
            print(file.name,len(data),data[:12].hex(),type(exc).__name__,str(exc)[:100])
    print('source summary',__import__('summary').summarize(reports)['runs'])
    summary=__import__('summary').summarize(reports)
    assert (summary['runs'],summary['duplicates'],summary['rejected'])==(2,1,1),summary
    assert summary['operations']['settle']['ok']==1
    assert summary['operations']['move']['ok']==1
    assert summary['operations']['login']['refused']==1
    print('PASS ZIP + native app + restart + report collection and deduplication')
    (out/'smoke.json').write_text(json.dumps(dict(sha256=digest,source='synthetic',summary=summary),indent=2))

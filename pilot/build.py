"""Build a private Windows test archive in a clean staging area."""
from pathlib import Path
import hashlib
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile,ZIP_DEFLATED
from importlib import metadata

here=Path(__file__).resolve().parent
core=here.parent
platform=core.parent/'WRP-Platform'
out=Path(sys.argv[1]).resolve()
out.mkdir(exist_ok=True)
archive=out/'WRP-Pilot-0.1.0-alpha.1-win-x64.zip'
if archive.exists():
    raise FileExistsError(archive)
with TemporaryDirectory() as tmp:
    t=Path(tmp)
    portal=(platform/'tools/worlds.py').read_text('utf8')
    portal=portal[:portal.index('def endpoint(')].replace('resolve().parents[1]','resolve().parent')
    portal+="\nASSETS['/metrics.js']=(ROOT/'web/metrics.js','text/javascript')\n"
    (t/'portal.py').write_text(portal,encoding='utf8')
    web=t/'web'
    web.mkdir()
    for name in ['worlds.html','worlds.css','worlds.js','live.css','scene.js','orbit.svg']:
        shutil.copy2(platform/'web'/name,web/name)
    shutil.copytree(platform/'web/vendor',web/'vendor')
    shutil.copy2(here/'metrics.js',web)
    html=(web/'worlds.html').read_text('utf8').replace('<main>',(here/'report.html').read_text('utf8')+'<main>')
    (web/'worlds.html').write_text(html,encoding='utf8')
    with (web/'worlds.css').open('a',encoding='utf8') as f:
        f.write('.pilot{padding:12px;text-align:center;font-size:13px;color:#a1b1c9}.pilot button{color:#69dfc5}dialog{max-width:min(90vw,560px);border:1px solid #35445d;border-radius:14px;background:#111b2b;color:white}dialog::backdrop{background:#030916ba}table{width:100%;text-align:center;font-size:12px;margin-top:12px}td{padding:4px;border-bottom:1px solid #35445d}#overview{overflow:auto}pre{overflow:auto;max-height:32vh;background:#090f1a;padding:12px}')
    subprocess.run([sys.executable,'-m','PyInstaller','--onedir','--noupx','--name','WRP-Pilot',
        '--log-level','WARN','--paths',str(t),'--paths',str(core),'--paths',str(core/'conformance'),
        '--add-data',str(web)+';web','--exclude-module','paramiko','--exclude-module','tkinter',
        '--add-data',str(core/'specs/v0.6')+';specs/v0.6',str(here/'start.py')],cwd=t,check=True)
    app=t/'dist/WRP-Pilot'
    shutil.copy2(here/'guide.txt',app/'README.txt')
    licenses=app/'licenses'
    licenses.mkdir()
    shutil.copy2(core/'LICENSE',licenses/'WRP-Apache-2.0.txt')
    shutil.copy2(web/'vendor/LICENSE',licenses/'Three.js.txt')
    shutil.copy2(Path(sys.base_prefix)/'LICENSE.txt',licenses/'Python.txt')
    for package in ('cryptography','cffi','cbor2','pyinstaller','pycparser'):
        d=metadata.distribution(package)
        for entry in d.files:
            if entry.name.upper().startswith(('LICENSE','NOTICE','COPYING')):
                source=Path(entry.locate())
                if source.is_file():
                    shutil.copy2(source,licenses/(package+'-'+entry.name))
    with ZipFile(archive,'x',ZIP_DEFLATED) as z:
        for f in sorted(app.rglob('*')):
            if f.is_file():
                z.write(f, f.relative_to(app.parent).as_posix())
    digest=hashlib.sha256(archive.read_bytes()).hexdigest()
    (out/'SHA256SUMS.txt').write_text(digest+'  '+archive.name+'\n',encoding='ascii')
    print(archive,archive.stat().st_size,digest)

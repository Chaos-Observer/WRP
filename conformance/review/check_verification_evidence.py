"""Offline report parsing and source fingerprint regression checks."""
import importlib.util
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('wrp_record_verification', ROOT / 'tools/record_verification.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def main():
    valid = b'Running a.py\r\nPASS module\r\nexit_code 0\r\nPASS: 1 local checks\r\n'
    assert module.summarize(valid, 0)['passed']
    for raw, code in [(valid, 1), (b'', 0), (valid.replace(b'exit_code 0', b'exit_code 1'), 0),
                      (valid.replace(b'1 local checks', b'2 local checks'), 0),
                      (valid.replace(b'exit_code 0\r\n', b''), 0),
                      (valid + b'PASS: 1 local checks\n', 0),
                      (valid + b'Running b.py\n', 0),
                      (b'Running a.py\nRunning b.py\nexit_code 0\nPASS: 1 local checks\n', 0),
                      (b'exit_code 0\n' + valid, 0),
                      (b'Running a\nexit_code 0\nRunning a\nexit_code 0\nPASS: 2 local checks\n', 0)]:
        assert not module.summarize(raw, code)['passed']
    with TemporaryDirectory() as folder:
        root = Path(folder)
        (root / 'conformance/python/wrp_runtime').mkdir(parents=True)
        file = root / 'conformance/python/wrp_runtime/example.py'
        file.write_bytes(b'one\r\n')
        first = module.inventory(root)
        assert first['conformance/python/wrp_runtime/example.py'] == module.digest(file)
        file.write_bytes(b'one\n')
        assert module.inventory(root) != first
        (root / 'conformance/python/wrp_runtime/__pycache__').mkdir(parents=True)
        (root / 'conformance/python/wrp_runtime/__pycache__/ignored.pyc').write_bytes(b'ignored')
        assert len(module.inventory(root)) == 1
        (root / 'crates/wrp-core').mkdir(parents=True)
        (root / 'crates/wrp-core/src').mkdir()
        (root / 'crates/wrp-core/Cargo.toml').write_bytes(b'[package]\n')
        (root / 'Cargo.toml').write_bytes(b'[workspace]\n')
        assert 'Cargo.toml' in module.inventory(root)
        assert 'crates/wrp-core/Cargo.toml' in module.inventory(root)
    print('PASS verification evidence, complete result pairing, failed and duplicate runs, byte-exact hashes and source change detection')


if __name__ == '__main__':
    main()

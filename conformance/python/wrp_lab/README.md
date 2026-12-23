# Python validation fixtures

This directory contains deterministic model oracles and browser-rendering fixtures used by the WRP conformance suite. It is test support only. User-facing node and world runtime code is built from the Rust workspace.

Run the supported local verification entry point from the repository root.

```sh
python -m pip install ".[test]"
python tools/verify.py --jobs 1
```

The procedural orbit renderer and its sample textures are isolated under `orbit/`. The vendored Three.js license is recorded at [`orbit/vendor/LICENSE`](orbit/vendor/LICENSE). These files are excluded from the WRP-Platform production web build and Rust preview archives.

# Python validation layer

This directory contains Python-only validation code. It is a model oracle,
wire-vector implementation, deterministic fixture set, and experiment helper
for the Rust WRP workspace. It is not the WRP node runtime and it is not a
supported server or client SDK.

## Package boundaries

| Package | Role | Supported use |
| --- | --- | --- |
| `wrp` | protocol and state-model helpers | conformance checks and vectors |
| `wrp_runtime` | early mesh, custody, room, and read-permit models | model checks and migration fixtures |
| `wrp_lab` | small browser and procedural rendering fixtures | local demonstrations and rendering tests |

The product runtime is implemented by the Rust crates under `crates/`, with
`wrp-node` providing the executable services. The official browser portal is
maintained in the sibling `WRP-Platform` repository. Python files must not be
used as evidence that a production service, public federation, or global
network path exists.

## Running the layer

Run commands from the WRP repository root so the verification runner can add
this directory to `PYTHONPATH` and keep imports deterministic.

```sh
python -m pip install ".[test]"
python tools/verify.py --jobs 1
```

The package names remain stable for existing vectors and fixtures. New
production behavior belongs in a Rust crate first, followed by a normative
wire profile, cross-language vectors, and a focused conformance test.

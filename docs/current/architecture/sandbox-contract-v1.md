# WRP execution sandbox contract

`wrp.compute.sandbox/1.0.0` is the deterministic contract shared by Agent and
Compute runtimes. It makes an execution request portable across nodes while
keeping host isolation in a node-specific adapter.

## Admission

An admitted request binds the operation, authenticated actor, policy ID, model
digest, tool package digest, input digest and a bounded time window. The policy
contains a sorted tool allowlist, each tool's package digest and capabilities,
plus CPU, memory, wall-time, I/O and network quotas. Network and filesystem
policies are explicit. Unknown tools, model drift, missing input, zero IDs and
windows wider than the policy are rejected before execution.

## Settlement

The host adapter returns a result digest and measured usage. The deterministic
core accepts the result only when the operation matches the lease, the result
is nonzero, the settlement is within the lease, and every measured resource is
within quota. A node must persist the lease, usage and result receipt atomically
with the replicated decision. A late or over-quota result is a refusal and does
not silently resume work.

## Isolation boundary

The core does not claim to provide operating-system isolation. A production
adapter still has to enforce the policy with platform primitives such as a
container, VM, job object, seccomp profile, cgroup, network namespace or an
equivalent reviewed mechanism. The adapter must report the actual enforcement
profile and quarantine execution when it cannot enforce a required limit.

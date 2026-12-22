# Security policy

## Scope

WRP is a distributed protocol and reference runtime. Security reports are welcome for wire parsing, authorization, identity and device recovery, operation idempotency, replication, storage recovery, transport authentication, release tooling and the WRP-Platform integration boundary.

The current alpha is not a production security guarantee. It uses declared crash-fault and fixed-membership profiles for some services. Public federation, Byzantine operators, production account custody, production end-to-end encryption and unrestricted creator code are outside the supported threat model until a profile says otherwise.

## Reporting

Please do not publish an exploitable vulnerability before maintainers have had time to investigate. Use the repository's private GitHub security advisory channel when available. If that channel is unavailable, open a minimal issue asking for a private contact and do not include credentials, private keys, personal data or a working exploit.

Include the affected commit or release, protocol profile, operating system and architecture, the smallest reproduction, attacker capabilities, expected safety or liveness property, and whether data or keys may have been exposed. Redact addresses, tokens and account identifiers.

## Response and disclosure

Maintainers will acknowledge a report, reproduce it in an isolated fixture, classify its impact and publish a fix or mitigation with an explicit compatibility note. A release note will state which profiles and versions are affected. Evidence from a local or private test is never expanded to a public-network claim without a separate measurement.

## Safe testing

Use synthetic identities and disposable directories. Never test against an account, asset, message, node or relay that you do not own or have explicit authorization to operate. Preserve the original operation key when testing unknown outcomes. Do not bypass TLS pinning, admission checks or revocation in a shared environment.

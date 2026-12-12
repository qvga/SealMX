# Deployment gate

See [the deployed pilot](PILOT.md) for the current mail.example.test implementation, operating limits and verification. The original feasibility notes below describe the separate probes.

## Original feasibility checkpoint

No production release exists. Run only on a development machine with loopback networking. Keep public ports closed. The SMTP fixture uses a short-lived self-signed certificate and a testing-only TLS API. The browser test intercepts requests in a disposable profile. Node is a development dependency.

Release requires supported TLS and verification adapters, configured recipient checks, storage quotas, resource testing, session protection, backup drills, plaintext persistence checks and a reviewed recovery path. Real ARM64 execution was waived by the owner. No ARM64 claim is made.

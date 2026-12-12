# SealMX contributor instructions

Read docs/SPECIFICATION.md, docs/IMPLEMENTATION-STATUS.md and docs/adr before changes.
The owner waived the ARM64 run on 2026-12-12. Preserve the supplied specification verbatim.
Before producing a large plan, when an error repeats, and before declaring a long task done, the primary agent must spawn architect, wait for review and address blocking findings.
For library, framework, SDK, API, CLI and cloud questions use Context7 MCP. Resolve the library ID first unless an exact ID was supplied, choose the relevant reputable match, then query with the full question. Skip general programming, refactoring, business logic debugging, scripts from scratch and code review.
Define milestone checks before implementation. Run tests/run.sh, record shortcomings and security decisions, then commit a coherent milestone. Keep fixture probes separate from production code. Never use real mail or copy a private identity into a log or fixture.

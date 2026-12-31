# Third-party software

SealMX’s original code uses Apache-2.0. Upstream components retain their respective copyrights and licenses. No ownership of upstream code is asserted.

The build assembles third-party license texts from the installed dependencies and includes them at /notices.txt. The exact Go modules and checksums are recorded in [go.mod](pilot/go.mod) and [go.sum](pilot/go.sum). The Rust verifier uses [mail-auth](https://github.com/stalwartlabs/mail-auth) and the [locked crates](pilot/verifier/Cargo.lock), with static musl. The browser bundles use age-encryption, Noble, Scure, PostalMime and fzstd from [package-lock.json](package-lock.json). The Wasm reader uses MoonBit core, Moonzip and the packages Moonzip depends on. MoonBit dependencies are declared in [moon.mod](moon.mod).

Development-only tools and the separate feasibility probes have additional dependencies. Consult the corresponding upstream packages for their licenses when redistributing those artifacts. Do not remove upstream attribution from distributions.

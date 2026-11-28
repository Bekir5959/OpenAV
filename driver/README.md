# Minifilter Driver (Phase 10)

- Kept outside the workspace; loaded only in a **VM with test-signing enabled** (Secure Boot off).
- `windows-drivers-rs` (`wdk`, `wdk-sys`) does not include filter manager bindings → we will need our own bindgen output for `fltKernel.h`.
- Production signing (EV + Partner Center attestation) and ELAM/PPL are out of scope (docs/DECISIONS.md D-14).

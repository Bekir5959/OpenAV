# Test Strategy (SKELETON)

## 1. Layers

| Layer | Where | What |
|---|---|---|
| Unit | Linux CI + Windows CI | pure logic, parsers, verdict combination |
| Fuzz | Linux CI (cargo-fuzz) | one target per parser (`fuzz/`) |
| Windows integration | `windows-latest` runner | Win32 adapters, service installation (the runner is admin), named pipe ACLs |
| End-to-end | Local Windows 10 VM | ETW, AMSI, USN, device arrival, simulators, (P10) test-signing driver |
| FP set | Local VM | clean Windows + common software is scanned, the FP rate is reported |
| Performance | Local VM | file open latency, CPU/RAM |

## 2. Safety rules

- Real malware is **never** run on the host machine and never enters the repository (`/samples` and `/data` are in gitignore).
- The EICAR test string is not kept in the repository as a file; it is generated at runtime in tests (because of Defender and GitHub scanning).
- Simulators: the `--i-am-in-a-vm` flag + a test directory check + touching only files they created themselves, marked with a signature header (T-41).
- Defender is active on the Windows runner; EICAR tests run in an exclusion folder or in memory.
- Signed fixtures are synthetic (`av_testkit::authenticode`, D-65): structurally valid Authenticode
  with the right digest and a meaningless, self-described certificate. Tests build their own
  signer lists from these certificates; no test certificate ever goes into
  `rules/signers/signers.toml`. On platforms without an OS trust decision, tests inject one with
  `Engine::with_trust_provider`; Windows tests use real System32 binaries.

## 3. EICAR variants (Phase 1 acceptance criterion)

plain file · inside a ZIP · nested ZIP · 7z · RAR · inside an ADS · long path · Unicode name · USB (P3).

## 4. Hardware baseline

The target CPU baseline is x86-64-v1 (SSE2). Release binaries must also run on older x86-64 CPUs without SSSE3/SSE4.1/AVX (pre-2011 class) running Windows 10.

## 5. Hash database v2 (Phase 1.5 WP D, D-72–D-74)

- `crates/av-scan/tests/hashdb_v2.rs` (normal tests, debug build): builder/loader round trip at
  1,000,000 synthetic digests (every member found, 1 M non-members missed, zero false matches,
  the filter's false-positive count printed), equivalence of our BinaryFuse16 query with
  `xorf::BinaryFuse16::contains` for 1 M members and 1 M non-members, one rejection test per
  validation rule (flipped body byte, unsorted and duplicate records, wrong fan-out, each filter
  descriptor invariant, filter false negative, trailing and truncated files, header fields,
  padding and signature slot, labels), the kind/slot check, format auto-detection and the
  engine's `Partial` result on read errors.
- **10 M acceptance** (median ≤ 2 µs, peak RSS < 64 MB, zero wrong answers): not a test but the
  blocking Linux CI step "Hash DB v2 acceptance" (decision §6.4): `av-cli hashdb synth` writes
  10 M synthetic digests, `hashdb build` builds the database, `hashdb bench` runs 1 M lookups
  (99 % unlisted, 1 % listed) in a fresh release process and exits non-zero on a missed target.
  Peak RSS is `VmHWM` on Linux and the peak working set on Windows. Run it locally the same way
  (≈ 1 GB of temporary disk, ≈ 670 MB of RAM for the build).
- Fuzz target `hashdb_v2_open` (raw images, images with a recomputed body hash, mutated builds).

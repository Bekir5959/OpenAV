# Network indicator lists

`av-net` (network sub-phase, `docs/NETWORK_PLAN.md`) loads every `*.txt` file of this directory
(or of the directory given with `--lists`). One entry per line, `#` starts a comment:

```text
# kind           value                                   id                 score
cidr             192.0.2.0/24                            NET-EXAMPLE-C2     50
domain           c2.example                              NET-EXAMPLE-DOM    40
domain-suffix    example.net                             NET-EXAMPLE-ZONE   30
ja3              ada70206e40642a3e4461f35503241d5        NET-EXAMPLE-JA3    20
ja4              t13d1516h2_8daaf6152771_e5627efa2ab1    NET-EXAMPLE-JA4    20
```

- `cidr` — IPv4/IPv6 prefix (bare address = /32 or /128, host bits must be zero); IPv4 and
  IPv4-mapped IPv6 forms of an address match each other's prefixes.
- `domain` — exactly this name; `domain-suffix` — the name and every name below it.
- `ja3` — JA3 MD5 (32 hex digits); `ja4` — JA4 client fingerprint.
- `id` — `NET-` + upper-case letters, digits, `-`; `score` — 1–60.

A hit is a `Network` signal (D-403): capped at 60 and never decisive, so network evidence alone
makes a process `Suspicious` at most. Shared hosting, CDNs and fingerprint collisions (many
programs share a TLS library and therefore a JA3/JA4) make these lists corroborating evidence,
not proof.

**No third-party list is shipped (D-401).** Add your own lists here or point `--lists` at a
directory. Data sources must allow redistribution if a list is committed; captured traffic and
live indicators of real campaigns are never committed to this repository.

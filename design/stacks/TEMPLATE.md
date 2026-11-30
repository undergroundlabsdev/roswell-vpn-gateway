# Stack profile template (copy to `stacks/<name>.md`)

Fill every section; the spec (`../SPEC.md`) must not be edited to fit the stack.

1. **Choices table** — language/version, TUI framework, VICI client, netlink, PKI/crypto, YAML, test frameworks, linters, packaging.
2. **Layout** — how SPEC §9 modules map to directories/packages.
3. **Capability check** — for each row of SPEC §2, name the library/approach that satisfies it. Flag any gap (e.g. no maintained VICI client → implement the VICI wire protocol; no TUI type-ahead widget → build one).
4. **Conformance harness** — how `conformance/` cases are run in this stack.
5. **Platform notes** — runtime prerequisites on target distros, packaging, console/glyph fallback.
6. **Known limitations** vs. the spec, if any.

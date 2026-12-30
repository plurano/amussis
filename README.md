<!-- markdownlint-disable MD013 MD023 MD033 MD036 MD041 -->
<picture>
  <source media="(max-width: 600px)" srcset="docs/assets/readme-phone.png">
  <img src="docs/assets/readme.png" width="100%" alt="Amussis, a mason’s level resting on stone blocks">
</picture>

# Amussis

Amussis helps Rust and Go programs decide when an action can run, when it
needs a second person’s approval and when it must stop.

[![Release](https://img.shields.io/github/v/release/plurano/amussis?style=for-the-badge&labelColor=111a35&color=3b82f6&label=release)](https://github.com/plurano/amussis/releases)
[![Verification gate](https://img.shields.io/github/actions/workflow/status/plurano/amussis/ci.yml?branch=main&event=push&style=for-the-badge&labelColor=111a35&label=Verification%20gate)](https://github.com/plurano/amussis/actions/workflows/ci.yml)
[![Licence](https://img.shields.io/badge/Licence-EUPL--1.2_·_module_MIT_·_Unicode--3.0-3b82f6?style=for-the-badge&labelColor=111a35)](#licence)

[Documentation](https://plurano.github.io/amussis/) · [Go examples](examples/go-consumer/example_test.go) · [Releases](https://github.com/plurano/amussis/releases)

Rust applications use the decision engine directly. Go applications run
the same engine as an embedded WebAssembly module, without cgo or a Rust
toolchain. Both can record decisions in a tamper-evident audit log.

## Get started

### Rust

Add the [decision crate](crates/amussis-decision/) to your project.

```sh
cargo add amussis-decision
```

### Go

Install the [Go binding](bindings/go/) at a tagged version.

```sh
go get github.com/plurano/amussis/bindings/go@v0.2.0
```

## Go binding

Run the [complete examples](examples/go-consumer/example_test.go) from a
checkout to see which actions run and which require approval.

```sh
(cd examples/go-consumer && go test -mod=readonly -v ./...)
```

In your program, supply a clock, a signer and a durable sink. Pass the
proposal as JSON and run the action only when `Permits()` returns true.
This excerpt uses the compiled mode for amd64 and arm64.

```go
import "github.com/plurano/amussis/bindings/go/decision"

engine, err := decision.New(ctx, decision.Config{
    KeyID:        "host-key-01",
    SinkDeadline: 250 * time.Millisecond,
    Mode:         decision.Compiled,
    Clock:        clock, Signer: signer, Sink: sink,
})
if err != nil {
    return err
}
outcome, err := engine.Decide(ctx, proposalJSON)
if outcome.Permits() {
    act() // only a permitted action runs
}
```

The full example also reports the decision and closes the engine. The
[Go binding guide](docs/go-binding.md) covers host configuration,
[approvals](docs/go-binding.md#decide-a-pending-approval) and
[restarting from the audit log](docs/go-binding.md#resume-an-audit-chain).

### Identities in the audit chain

Use keyed hashes for people’s identities. The [identity example](docs/go-binding.md#identities-in-the-audit-chain)
shows how to verify who approved an action without storing their name.

<details>
<summary>Architecture, workspace map and verification</summary>

## Why Amussis

- The same decision engine serves Rust (`amussis-decision`) and Go
  (`bindings/go`), where the WebAssembly module is embedded and run in the
  process with wazero: no cgo, no shared library and no Rust toolchain for the
  consumer.
- The WebAssembly module has no access to the operating system and asks the
  host for three effects only: `Clock`, `Signer` and `Sink`.
- The README and guide use Go blocks that run line for line
  in `examples/go-consumer/example_test.go`, whose examples check their output.
- `tools/wasm_module.py check` rebuilds the WebAssembly module from source and
  compares it with the committed module that `bindings/go` embeds: byte for
  byte first, and on a Windows or macOS host whose bytes differ, up to function
  order (see [Exceptions](https://plurano.github.io/amussis/exceptions/)).
- `tools/third_party_notices.py` writes the third-party licence notices of the
  WebAssembly module from the lock file and the pinned toolchain, and holds the
  committed notices to them.

## At a glance

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'fontFamily': 'ui-sans-serif, Segoe UI, Helvetica, Arial, sans-serif', 'fontSize': '15px', 'primaryColor': '#111a35', 'primaryTextColor': '#e2e8f0', 'primaryBorderColor': '#3b82f6', 'lineColor': '#3b82f6', 'edgeLabelBackground': '#111a35', 'tertiaryColor': '#0b1020'}}}%%
flowchart TD
  classDef input fill:#0b1020,stroke:#06b6d4,stroke-width:2px,color:#e2e8f0
  classDef step fill:#111a35,stroke:#3b82f6,stroke-width:2px,color:#e2e8f0
  classDef decide fill:#111a35,stroke:#8b5cf6,stroke-width:2px,color:#e2e8f0

  rust["Rust program"]:::input
  engine["amussis-decision<br/>decision engine"]:::decide
  wasm["amussis-decision-wasm<br/>wasm32 module, eight exported functions"]:::step
  host["Host supplies<br/>Clock, Signer, Sink"]:::input
  gobind["bindings/go<br/>package decision, embedded module"]:::step
  wazero["wazero runtime<br/>runs in process, no cgo"]:::step
  goprog["Go program"]:::input
  sink["Sink<br/>signed records, audit chain"]:::decide

  rust --> engine
  engine --> wasm
  host --> wasm
  wasm --> gobind
  gobind --> wazero
  wazero --> goprog
  wasm -->|signed records| sink
```

| Path | Holds |
| :--- | :--- |
| `crates/` | One directory per library crate; each joins the workspace by a written-out line in `Cargo.toml`. |
| `crates/amussis-decision/` | The decision engine, imported with its history from the operating-system repository, where it is the crate `aegis-justitia`. |
| `crates/amussis-decision-wasm/` | The decision engine as a WebAssembly module: eight exported functions, three host functions (clock, signer, sink). |
| `bindings/go/` | The Go module that embeds the WebAssembly module and runs it without cgo; package `decision`. |
| `examples/go-consumer/`, `tools/readme_snippets.py` | A Go module that requires the binding as a program outside this repository does, holding every Go block of this README and the guide in examples that run; and the check that each block stands there line for line. |
| `exceptions.toml`, `tools/exceptions_check.py` | The workspace's exceptions to its own rules, each with one rule, one file, a reason and an end date, and the check that holds every entry to what it names. |
| `tools/wasm_module.py` | Builds the WebAssembly module and compares it with the one `bindings/go` embeds: byte for byte first, up to function order on a Windows or macOS host whose bytes differ. |
| `tools/settings_sync.py` | Holds the shared toolchain and lint settings to their recorded source. |
| `tools/third_party_notices.py`, `tools/notices/` | Writes the notices of the WebAssembly module from the lock file and holds the committed ones to it; the standard library part per toolchain, and the planted crate of the licence check. See [Licence](#licence). |
| `deny.toml` | The licences a crate of the locked graph may carry. |
| `tools/origin_names.py` | Counts the operating system's component numbers and `aegis.` schema tags in the crates' sources. They may stand only in the line that says where the crate came from. |
| `docs/handover/` | What left this repository for the operating-system repository, each with paths, hashes and the steps to switch: the service unit, and the conversation schemas with the subsystem graph. |
| `tools/apicompat/`, `.github/workflows/praetor-api.yml` | Written by the Praetor engine: on a pull request, compares the exported API of the Go module with the base commit. |
| `settings-source.json` | The record: source repository, commit, file hashes and manifest settings. |
| `.github/workflows/release.yml`, `release-build.yml` | The release: a version tag builds, signs and attests the release files and stores them in a draft release. See [Releases](https://plurano.github.io/amussis/releases/). |
| `LICENSES/`, `REUSE.toml` | Licence text and the annotations for files that cannot carry a header. |
| `.standards.yaml`, `.standards.lock`, `.standards-baseline.json` | The Praetor adoption: profile, pinned policy and the recorded debt the audit lets shrink, never grow. |

</details>

## On the documentation site

- [Verification gate](https://plurano.github.io/amussis/verification/): one
  target (`make verify-all`), the same one CI runs on Linux, macOS and Windows.
- [Exceptions](https://plurano.github.io/amussis/exceptions/): dated rule
  exceptions in `exceptions.toml` and the checks that hold them.
- [Shared settings](https://plurano.github.io/amussis/shared-settings/): the
  toolchain pin, formatter and lint tables taken from the operating-system
  repository (`settings-source.json`).
- [Releases](https://plurano.github.io/amussis/releases/): what the release
  workflow files do from `v0.1.0` on.
- [Handover records](docs/handover/) and
  [Decision records](docs/adr/README.md).

## Contribute

```sh
make verify-all
```

One target, the same one CI runs: three jobs, on Linux, macOS and Windows,
share one step list in `.github/workflows/ci.yml`, and the rule set in
`.github/rulesets/main.json` requires all three. What the gate needs and checks
is on the [Verification gate](https://plurano.github.io/amussis/verification/)
page.

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## Support

Questions and ideas go to
[Discussions](https://github.com/plurano/amussis/discussions), defects to
[issues](https://github.com/plurano/amussis/issues), and security reports to
a [private advisory](https://github.com/plurano/amussis/security/advisories/new),
as [SECURITY.md](SECURITY.md) asks.

The maintainer's work on the Plurano crates can be sponsored on
[GitHub Sponsors](https://github.com/sponsors/lusoris),
[Ko-fi](https://ko-fi.com/lusoris) or
[Patreon](https://www.patreon.com/Lusoris), any amount; sponsors are thanked,
and no support or priority is sold.

<details>
<summary>Project checks, community and sponsorship</summary>

[![Praetor API Compatibility](https://img.shields.io/github/actions/workflow/status/plurano/amussis/praetor-api.yml?branch=main&event=push&style=for-the-badge&labelColor=111a35&label=API%20compatibility)](https://github.com/plurano/amussis/actions/workflows/praetor-api.yml)
[![REUSE](https://img.shields.io/github/actions/workflow/status/plurano/amussis/reuse.yml?branch=main&event=push&style=for-the-badge&labelColor=111a35&label=REUSE)](https://github.com/plurano/amussis/actions/workflows/reuse.yml)
[![Documentation site](https://img.shields.io/github/actions/workflow/status/plurano/amussis/pages.yml?branch=main&event=push&style=for-the-badge&labelColor=111a35&label=Documentation%20site)](https://github.com/plurano/amussis/actions/workflows/pages.yml)
[![Codacy](https://img.shields.io/badge/Analysis-Codacy-8b5cf6?style=for-the-badge&logo=codacy&logoColor=white&labelColor=111a35)](https://app.codacy.com/gh/plurano/amussis/dashboard)
[![CodeRabbit](https://img.shields.io/badge/Reviews-CodeRabbit-8b5cf6?style=for-the-badge&logo=coderabbit&logoColor=white&labelColor=111a35)](https://coderabbit.ai)
[![HISS-21](https://img.shields.io/badge/Standards-HISS--21-06b6d4?style=for-the-badge&logo=nasa&labelColor=111a35)](AGENTS.md)
[![Power of 10](https://img.shields.io/badge/NASA_JPL-Power_of_10-3b82f6?style=for-the-badge&logo=nasa&labelColor=111a35)](CONTRIBUTING.md#modernized-nasa-jpl-power-of-10-rules)
[![Conventional Commits](https://img.shields.io/badge/Commits-Conventional-8b5cf6?style=for-the-badge&logo=conventionalcommits&logoColor=white&labelColor=111a35)](CONTRIBUTING.md#commit-messages)
[![GitHub Sponsors](https://img.shields.io/badge/Sponsor-GitHub-8b5cf6?style=for-the-badge&logo=githubsponsors&logoColor=white&labelColor=111a35)](https://github.com/sponsors/lusoris)
[![Ko-fi](https://img.shields.io/badge/Support-Ko--fi-8b5cf6?style=for-the-badge&logo=kofi&logoColor=white&labelColor=111a35)](https://ko-fi.com/lusoris)
[![Discord](https://img.shields.io/badge/Discord-join-8b5cf6?style=for-the-badge&labelColor=111a35&logo=discord&logoColor=white)](https://discord.gg/xrNmh56vb7)

</details>

## Name

Latin *amussis*, the mason's levelling board; *ad amussim* means "exactly".
Pronounced ah-MOOS-sis.

A crate is named after what it does, with the family name in front:
`amussis-decision` is the decision engine. The deity names (Justitia, Minerva,
Vesta) stay the operating system's names for its components.

## Roadmap and releases

Public since 2026-10-11. The first release,
[`v0.1.0`](https://github.com/plurano/amussis/releases/tag/v0.1.0), brought a
decision engine (risk levels, second-person approval, tamper-evident log, kill
switch) here from the operating-system repository; its files are on the forge
only. From [`v0.2.0`](https://github.com/plurano/amussis/releases/tag/v0.2.0)
on, publishing a release also publishes both crates to crates.io and tags the
Go module; see [Releases](https://plurano.github.io/amussis/releases/).

A version tag builds, signs and attests the release files; the Releases page
says how to check them. Planned work is tracked in the
[milestones](https://github.com/plurano/amussis/milestones).

## Licence

EUPL-1.2, see [LICENSE](LICENSE). Source files carry an SPDX header; the gate
fails on a file that has neither a header nor an entry in `REUSE.toml`.
It also fails when `LICENSE` is not the text of `LICENSES/EUPL-1.2.txt`.

The WebAssembly module is a compiled file and holds more than this
repository's code: the registry crates it links and the Rust standard library
are part of it. Its licence is `EUPL-1.2 AND MIT AND Unicode-3.0`: MIT for
the crates and the standard library, where MIT is taken wherever a choice is
offered, and Unicode-3.0 for the Unicode tables of the standard library.
[`bindings/go/decision/THIRD-PARTY-NOTICES.txt`](bindings/go/decision/THIRD-PARTY-NOTICES.txt)
names each of them with its licence text, and a release ships it beside the
module. Whoever passes the module or the Go package on passes the notices on
with it.

The notices are generated, not written:

```sh
python3 tools/third_party_notices.py check    # what the gate runs; no network
python3 tools/third_party_notices.py update   # after a dependency change
```

The crates come from `cargo metadata` for the module's target: what the
module crate reaches through normal dependencies. Crates that only run at
build time, procedural macros among them, leave no code in the module and
are not listed. A linked crate that offers no MIT, or ships no `LICENSE-MIT`,
is refused, and so is a `REUSE.toml` that names another licence for the
module. The standard library part is one file per toolchain under
`tools/notices/`, written from the notice documents that toolchain ships
(`share/doc/rust/COPYRIGHT-library.html`); a toolchain update without its
file is refused.

A second check covers the whole locked graph, build-time crates included:
`cargo deny check licenses` on the list in `deny.toml`. The gate runs it once
more on `tools/notices/refused/`, a crate under a licence the list does not
name, and fails when that crate passes.

### Dependencies

`Cargo.lock` is committed and every cargo step runs with `--locked`;
`bindings/go/go.sum` is committed and every Go step runs with `-mod=readonly`.
A release of an outside dependency is taken up three days after its publication
at the earliest; releases of this workspace's own crates are taken up at once.

## Standards and governance

This repository follows the High-Integrity Systems Standards (HISS-21) and the
NASA/JPL Power of 10 rules; see [AGENTS.md](AGENTS.md) and
[CONTRIBUTING.md](CONTRIBUTING.md).

<!-- praetor:readme-governance:start -->
[![Documentation Governance][praetor-docs-badge]][praetor-docs-runs]

Praetor manages this repository's declared governance policy. This managed
block records adoption state; it is not a verification certificate.

**Verification**: `make verify-all` runs the repository's configured
verification cascade.

**HISS Audit**: `praetorctl audit` enforces policy, generated-surface
integrity, and the debt ratchet.

**Context Sync**: `praetorctl compile-context --verify` verifies every
generated agent context against `AGENTS.md`.

**Documentation**: `make docs-lint` enforces locked Markdown style and the
private scratch-link policy.

**Debt Baseline**: `.standards-baseline.json` anchors the debt ratchet at
1 recorded infraction; audit forbids growth.

[praetor-docs-badge]: https://github.com/plurano/amussis/actions/workflows/praetor-docs.yml/badge.svg
[praetor-docs-runs]: https://github.com/plurano/amussis/actions/workflows/praetor-docs.yml
<!-- praetor:readme-governance:end -->

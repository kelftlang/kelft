# Changelog

## v0.1.0-alpha.3

Windows x64 and Linux x86-64 packages include the Kelft Intent-authoring controller. It stages
proposals from Codex, Claude Code, Grok Build, OpenAI Responses and Anthropic Messages, executes registered native fixtures and supports hash-bound
acceptance and provider-free builds. The included requirement-reviewer example
exercises revision-sensitive evidence. See the installation guide for the
supported profile and commands. The live Codex proposal passed both registered fixtures,
received explicit human acceptance and rebuilt with the provider offline. Separate Windows x64 live proposals from OpenAI Responses, Anthropic Messages, Claude Code and Grok Build passed the two fixtures, received human acceptance and reproduced the reviewed executables on offline builds. Grok Build uses 1.0.46 as a minimum with capability and inventory checks for later versions. Native Claude Code supports the bounded-turn option on installations that omit it from help.

Linux x86-64 packages can use a root-owned receipt derived from authenticated
Ubuntu packages. An APT hook refreshes the receipt after package transactions.
The supervisor verifies the loader, resolved libraries and Bubblewrap at execution.
Doctor reports the qualification baseline separately from the observed Ubuntu release.
Ubuntu 26.04 compatibility was exercised under WSL2. Stock Ubuntu 26.04 verification remains pending.

## v0.1.0-alpha.2

- Workflow-managed version tags, verified source commits, and reusable native build artifacts.
- Installed release metadata for version reporting and evaluated alpha release eligibility.
- Native bootstrap launchers and a rebuild command producing a usable local compiler.
- Editable source builds without Node, Rust/C development tools, or manual hash arguments.

Initial compiler alpha, version **0.1.0-alpha.2**:

- Self-hosted Kelft compiler with source checking, diagnostics, and native object emission.
- Core language support for typed values, modules, aggregates, generics, and ownership-aware mutation.
- Intent declarations, constraints, and verification contracts.
- Native build and brokered execution commands with explicit capability and resource limits.
- Rust/C platform hosts, pinned build inputs, authenticated bootstrap seeds, and offline source-build tooling.
- Native package definitions for Linux, Windows, and macOS on x86-64 and ARM64.

Package definitions do not establish platform qualification. Published release
notes will identify available assets, supported baselines, and signing status.

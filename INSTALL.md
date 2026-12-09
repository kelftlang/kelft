# Kelft native compiler

Extract the package into a directory you own. Invoke `bin/kelft` directly, or
`bin/kelft.exe` on Windows. Adding `bin` to PATH is optional.

```text
kelft version
kelft doctor --json
kelft check main.kelft
kelft build main.kelft -o hello
kelft run main.kelft --project-root .
```

On Windows, use `hello.exe` as the build output. Run commands from your project
directory. The output directory must exist. Use `kelft run` to execute through
the supported native boundary.

Compilation uses the included native linker/runtime inputs and requires no
Node, Cargo, Rust compiler or C development tools. Linux also requires the
verified sandbox runtime inputs, Bubblewrap and a policy permitting its
user namespace. Consult the release notes for exact tested OS configurations.

## Installed Intent authoring

The Windows x64 and Ubuntu x86-64 authoring candidates adds the commands below. The published
alpha.2 predates this feature. Check `kelft capabilities --json` for `synth`
and `kelft help synth` for its invocation. A package that includes the feature
also includes `examples/requirement-reviewer`. Copy the example to a directory
you own and run these commands from that copy.

Install and authenticate the native Codex CLI separately. In `config.json`,
set `adapter.model` to an exact model your account can use. Optionally set
`adapter.executable` to the absolute native executable path. Confirm
`subscriptionConfirmed` only if you know the call is covered. To authorize a
local call whose cost is unknown, set `billing` to `needs-human` and
`allowLocalNeedsHuman` to `true`. That option has no enforceable dollar limit.
Keep credentials in the provider's existing login store.

The same workflow accepts five adapter IDs. Select the model explicitly in
each case. For `claude-code` or `grok-build`, use the same local billing fields
as Codex and configure the corresponding native executable. Grok Build requires
CLI 1.0.46 or later with empty hooks, plugins, MCP and LSP server lists.
The adapter can disable registered MCP servers in its private working directory
and re-inspects the result. Newer versions must confirm an empty tool inventory
on a separate headless readiness turn before the project prompt is supplied.
Both turns can consume local provider usage.

On Windows, install native Claude Code with `winget install Anthropic.ClaudeCode`.
Open a fresh terminal, run `claude auth login`, and confirm with `claude auth status`.
Use `(Get-Command claude.exe).Source` in PowerShell to find the native executable.
[Claude Code setup](https://code.claude.com/docs/en/setup)

For persistent Windows API credentials, open **Edit environment variables for your account**.
Under **User variables**, create `OPENAI_API_KEY` for OpenAI Responses and
`ANTHROPIC_API_KEY` for Anthropic Messages. Restart the terminal or IDE that
launches Kelft so the child process inherits the values. Keep keys out of project files.

For `openai-responses` or `claude-api`, replace the entire `adapter` object.
Supply `OPENAI_API_KEY` or `ANTHROPIC_API_KEY` in the environment. These
transports require system curl 8.3 or later. Set `model`, `billing` to
`metered`, `maxOutputTokens`, `promptOverheadTokens` (at least 1024) and
`maxCostUsd` (whole dollars from 1 to 25). Set `rates.asOf` to the date
of the applicable prices and set `rates.inputPerMillion` and
`rates.outputPerMillion` to USD per million tokens. Check your provider's
prices before dispatch. The tool rounds each rate up to the next whole dollar
per million tokens when reserving. It counts the serialized request bytes,
the configured overhead and maximum output. Each attempt reserves against the
project total before sending. The reservation stays in
`build/ai/intent-spending.json` pending billing reconciliation, including
when a response is malformed or interrupted.

```text
kelft synth reviewer.kelft --config config.json
kelft review PROPOSAL_DIRECTORY
kelft accept PROPOSAL_DIRECTORY --hash REVIEW_HASH
kelft build reviewer.kelft -o reviewer.exe
kelft run reviewer.kelft --project-root . -- 1 2
```

Use the directory printed by synthesis and the exact hash displayed by review.
Exit 2 indicates pending review or a human decision. Review lists the proposed
source, changed files, requirement IDs and trusted fixture outcomes. The example
returns `current` for arguments `1 1` and `stale` for `1 2`. Acceptance,
rebuilding and running work with the provider offline. After interrupted acceptance use
`kelft recover PROPOSAL_DIRECTORY --hash REVIEW_HASH`.

This first profile accepts source `app`, `intent` and `must` declarations, one
allowlisted Core output, empty context and capability grants, and trusted
command-line fixtures. Other declarations, provider-supplied bindings and test
registrations require a broader profile. Keep proposal directories private.
They contain project source and provider responses.

The Windows x64 candidate targets Windows 11 clients with the required native
isolation and loader features. Its installed LLD linker uses the host's
System32 DLLs and verifies the packaged tool and import libraries by hash.
Windows 11 x64 build 26300.9974 passed the local rehearsal. Earlier Windows
11 client builds still need a separate run.

Ubuntu 24.04 with glibc 2.39 is the Linux x86-64 qualification baseline.
Later Ubuntu releases can use the same archive when namespaces and the
sandbox runtime pass verification. On archives containing
`tools/prepare-ubuntu-boundary.py`, an administrator can enable Ubuntu-managed
Bubblewrap security updates. From the extracted installation run

```sh
sudo /usr/bin/python3 -I tools/prepare-ubuntu-boundary.py
kelft doctor --json
```

Preparation requires Ubuntu's python3-apt, gpgv, ubuntu-keyring, binutils, libc-bin and dpkg tools
and authenticated Ubuntu indexes covering the installed package versions.
It can download matching package archives if they are absent from APT's cache.
It verifies the Ubuntu archive signature, package index, package SHA-256 and installed-file contents and installs its receipt and
refresh helper under `/var/lib/kelft`. The APT hook at
`/etc/apt/apt.conf.d/95kelft-ubuntu-boundary` refreshes the receipt during
package transactions. Normal compiler operations verify the local runtime
offline. A failed refresh leaves the previous measurements in force. Resolve
the reported package or namespace issue and rerun preparation and doctor.
Published alpha.2 archives use their original dependency pins.

This is an experimental alpha. Trusted Windows signing and Apple notarization
are deferred; macOS images use ad-hoc signatures. Verify downloaded artifact
provenance and checksums before use.

Compiler sources and contribution instructions are at
[the Kelft repository](https://github.com/kelftlang/kelft).
The [public specification](https://www.kelft.com) describes the language.
First-party and dependency license texts accompany the package under
`licenses/kelft` and `licenses/dependencies`. Dependencies retain their own terms.

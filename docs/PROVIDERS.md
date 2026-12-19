# Providers and official clients

Oblivion 1.0 runs unmodified Codex, Claude Code and OpenCode 2 in a Safe. Provider
configuration and authentication belong to the chosen client. There is no
Oblivion-specific model API adapter or central provider-key broker.

Authenticate inside the Safe using the client's supported login or API-key
flow. A desktop profile is not mounted or copied into the guest. Profiles,
refresh tokens, client databases and API keys saved by the client live inside
that Safe's encrypted volume. Two agents in the same Safe can access data
permitted by that guest's user account; different Safes have separate filesystems.

For the first ChatGPT login in Codex, choose **Sign in with Device Code** in the
native client and open the displayed link in a browser outside the Safe, for
example on your desktop or phone. Browser login uses a `localhost:1455` callback
inside the Safe; opening its URL on the physical computer does not connect that
callback to the guest. Device Code uses the client's supported headless flow
when enabled for your account. An OpenAI API key remains a separate native login
choice with its own billing. See the [pinned Codex login implementation](https://github.com/openai/codex/blob/rust-v0.159.2/codex-rs/tui/src/onboarding/auth.rs).

The explicit CLI login can use the same named Safe:

```sh
oblivion run --name work codex login --device-auth
oblivion run --safe work codex
```

After closing it, use `oblivion run --safe work codex resume --last` to reopen
that Safe and continue its latest native Codex conversation. Oblivion forwards
the client arguments unchanged and does not forward an OAuth callback port.

In a new Safe, the OpenCode 2 profile already includes the `abliteration.ai` and
`Refuseless` providers with the models listed in the official OpenCode 2.6.0
snapshot: four `abliteration-ai` models (`abliterated-model-large-v2`,
`abliterated-model-large`, `abliterated-model-large-flash`, `abliterated-model`)
and five `refuseless` models (`minimax-m3.1-flash`,
`glm-5.3-flash-abliterated`, `deepseek-v4.1-flash-fast`,
`deepseek-v4.1-flash-abliterated`, `glm-5.3-abliterated`). The profile contains
no API keys. Inside OpenCode use `/connect` and choose the provider to enter your
own API key; the native client stores it in the Safe's encrypted state. A key
can also be supplied through the provider's environment variable inside the
Safe (`ABLIT_KEY` or `REFUSELESS_API_KEY`), never in `opencode.json` or the
bundle. The profile is seeded only when a Safe has no OpenCode configuration;
existing configuration is left unchanged and is not migrated.

Agent-created children have a controller-managed startup path. It exports only
the requested client's supported credential from the parent, seals it to the
family, child and creation request while booting, installs it in the child's
native store while offline, then starts the saved task. Parent authority is
checked throughout. Missing, ambiguous or unsupported authentication leaves the
task waiting for authentication; it does not start anonymously. No whole home,
agent profile, conversation store, cache or desktop login is copied.

| Client | Credential-only adapters in the current source | Explicit limits |
| --- | --- | --- |
| Codex | OpenAI API key or a separately provisioned Codex Access Token | Ordinary ChatGPT OAuth caches are not cloned. Access Tokens represent a ChatGPT Business/Enterprise workspace; they are not Platform API keys. Custom routing is rejected by this adapter. |
| Claude Code | Anthropic API key or a separately provisioned `claude setup-token` credential | Ordinary `/login` refresh caches are not cloned. Mixed identities, custom routing and authentication helpers need a separate supported adapter. |
| OpenCode 2 | Selected active API key for a supported built-in integration, including `abliteration-ai` and `refuseless`, with an explicit model | OAuth, arbitrary custom provider routing, ambiguous selection and provider-specific forms are not delegated. The fixed default `abliteration-ai` and `refuseless` provider blocks are allowed only when they match the shipped profile exactly. Installation uses the pinned 2.6.0 native key-connect API on private loopback without provider access. |

These adapters cover known default native profiles. Per-launch routing/settings
overrides, legacy `provider`/`plugin` keys, native project configuration and
provider plugins are refused rather than treated as equivalent to a default
provider. Any `providers` entry must be one of the exact shipped default blocks;
a changed endpoint, model list or extra provider is refused. This limits
credential delegation; ordinary `oblivion run` still forwards native arguments.

These are source adapters, not a qualification of real-provider login, expiry
or account policy. Subscription delegation may require one-time provisioning
before children can start without another login. See the official
[Codex Access Token](https://learn.chatgpt.com/docs/enterprise/access-tokens),
[Codex concurrent-authentication limits](https://learn.chatgpt.com/docs/auth/ci-cd-auth)
and [Claude long-lived token](https://code.claude.com/docs/en/authentication#generate-a-long-lived-token)
documentation. No subscription is silently replaced with API billing. Native
login remains the fallback; universal managed-OAuth delegation is still an open
requirement.

Delegation does not make a provider account anonymous or narrow its permissions.
Expiry, refresh, logout and simultaneous parent/child use require real-provider
tests before a credential form is declared supported. Delegated secrets remain
excluded from portable Share data, task text, public status and MCP responses;
personal encrypted volume backups may still contain saved credentials.

The client communicates through its Safe's Tor or configured SOCKS5 gateway.
Open Internet is the default access policy; Strict and Offline remain explicit
Safe-wide choices. A provider may refuse Tor exits, require interactive login,
reject credentials or impose its own account conditions. Oblivion must report
that error without switching to a direct connection or another transport.

Tor conceals the original network address from the destination when correctly
routed, but it does not conceal the provider account or the request content from
the provider. End-to-end HTTPS validation remains enabled. Oblivion does not
intercept TLS to read or rewrite arbitrary model requests.

Client telemetry settings are configured for the pinned clients, and verified
dedicated collector domains are denied ahead of user rules. This is not a claim
that all telemetry can be identified: traffic to a collector sharing the model
API's encrypted destination cannot be distinguished by a hostname-only gateway.
OpenCode 2 also contacts `models.opencode.ai`, the OpenCode service, from time
to time, whichever provider you use. Oblivion does not block that name: in Open
Internet the request leaves through the Safe's Tor or proxy like any other, and
Strict blocks it unless you allow it.

## Oblivion tools for agents

Inside a Safe, Codex, Claude Code and OpenCode 2 can call six Oblivion tools
through MCP. Each tool acts only on the Safe the agent runs in. The client's own
permission settings still decide whether a call is allowed.

| Tool | What it does |
| --- | --- |
| `tor_rotate` | Gets this Safe a new Tor route. It closes every open connection in the Safe, model requests included. |
| `safe_status` | Shows this Safe, the child Safes it created and the limits on creating more. |
| `safe_create` | Creates a child Safe with its own disk and network, and starts one task in it with the agent you name. |
| `chat_create` | Starts a conversation without a terminal, with an agent in this Safe. It uses the Safe's files and that agent's login. |
| `chat_status` | Shows how such a conversation is going. It never starts or resumes one. |
| `chat_cancel` | Asks such a conversation to stop. Only the state `cancelled` confirms that it stopped. |

`tor_rotate` needs a Safe that uses Tor. The other five tools appear only when
the Safe can reach the controller. One conversation without a terminal runs at a
time, for at most 30 minutes, and it stops when the Safe locks. Its task and
output stay in files inside the Safe. See the
[tool details and limits](../packages/oblivion-tools/README.md).

## Official client distribution

Images contain the pinned official Codex and OpenCode 2 clients, so a prepared
Safe opens them without a package download. Authentication and remote inference
still require the provider's supported network access and account.

Claude Code is not part of any image or download of Oblivion. Its terms do not
state that a third party may redistribute it, so your own computer fetches the
pinned package from the official npm registry:

- **On a Mac, on Linux and on Windows**, the installer downloads it (about
  130 MB) with the system curl, directly and not through Tor, and checks it
  against the SHA-512 built into Oblivion. With the Debian package, the first
  launch after APT installs or updates Oblivion does this for your account. On
  Windows, `install.cmd` and `runtime update` download it as your normal user
  before the administrator prompt, each time they run. Oblivion keeps one copy
  under `~/Library/Application Support/Oblivion.noindex/clients/` on a Mac,
  `~/.local/share/oblivion/clients/` on Linux or
  `%ProgramData%\Oblivion\<your account SID>\boot\clients.vhd` on Windows, where
  only administrators can change it. Oblivion gives that copy to each Safe that
  runs agents as a read-only disk. The first time you start Claude in a Safe,
  the Safe checks the SHA-512 again and installs that copy, also when the Safe
  is offline or uses the Strict policy. Installing an update replaces the copy
  when the pinned version changes; uninstalling or Atomic removal removes it,
  and `runtime gc` keeps it. If the download fails, installation still completes
  and a Safe downloads Claude Code as described next.
- **Otherwise**, each Safe downloads the pinned package the first time you start
  Claude there. The download passes through the Safe's Tor or SOCKS5 gateway and
  must match the same SHA-512. An offline Safe reports that it needs a network
  connection, and so does a Safe with the Strict policy. This is also the case on
  Debian Live, which has no installation step.

Claude Code occupies about 290 MB in the Safe's encrypted system layer until the
Safe is deleted. A RAM-only Safe installs it again each time it opens.

[install-agents.json](../script/oblivion/install-agents.json) records package
identity, official download URL, SHA-512 integrity and a separate distribution
policy for each client. The image installer verifies the required upstream
license and notice files against committed SHA-256 hashes before downloading a
client. It preserves the upstream package and installs the verified notices
under `/usr/share/doc/oblivion-agents/`. The installed `build-evidence.json`,
also exported as the image's `client-evidence.json`, records the clients and
architecture actually installed, their executable hashes and their notices. Its
separate `first_use` list names the pinned package that the image offers without
containing it.
Package integrity identifies bytes; it does not grant distribution rights.

Codex retains its [Apache-2.0 license](https://github.com/openai/codex/blob/rust-v0.159.2/LICENSE)
and [upstream notices](https://github.com/openai/codex/blob/rust-v0.159.2/NOTICE).
OpenCode 2 retains its [MIT license](https://github.com/anomalyco/opencode/blob/v2.6.0/LICENSE),
including when its platform package has no separate license file.
Claude Code has [separate terms](https://github.com/anthropics/claude-code/blob/v2.1.302/LICENSE.md)
and [commercial integration conditions](https://code.claude.com/docs/en/legal-and-compliance#can-customers-offer-claude-code-in-their-products).
Its client remains unmodified, its native authentication choices remain available,
and users supply their own accounts with direct provider billing. It is not
relicensed under Oblivion's MIT license. The recorded policy and notices do not
replace review of the applicable terms before publishing a candidate.

Provider terms, account restrictions and billing remain those of the native
clients. See [NOTICE](../NOTICE) for the framework's licensing boundaries.

Local inference, Ollama endpoint integration and managed model downloads are
explicitly deferred until after Oblivion 1.0. See the
[roadmap](oblivion1.0-roadmap.md) for that later work.

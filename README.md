<p align="center">
  <img src="images/logo.svg" width="112" alt="Logo of aumono Gateway: the letter A as a gate, crossed by an arrow">
</p>

<h1 align="center">aumono Gateway</h1>

aumono Gateway is a program for Linux that controls where AI programs connect to. Only destinations
you have allowed are reachable through it, every checked connection is logged, and a kill switch
closes all of them at once.

It is built for AI programs such as Claude Code. Other programs that support an HTTP proxy with a
password can use it too. You use it through an app, in English or German, or in the terminal.

<p align="center">
  <img src="images/overview.png" width="800" alt="The page Overview of the app: the gateway is active, on the right the red kill switch, below it the notice that a connection to Datadog (error reports) was blocked">
  <br><sub>Recorded with Claude Code 2.1.358 and an invalid API key</sub>
</p>

## How it works

- **Pass-through (recommended)**, for finished programs such as Claude Code: the program connects
  through the gateway, which checks the destination. The API key or sign-in stays in the program.
- **Vault (advanced)**, for your own programs: the program sends its AI request to the gateway, which
  checks it, adds the API key and sends it to the provider. The program does not need the key.

|                                               | Pass-through                | Vault |
| --------------------------------------------- | --------------------------- | ----- |
| Destination check, audit log, kill switch     | yes                         | yes   |
| Limits for connections and the amount of data | yes                         | yes   |
| Limits for AI models                          | no                          | yes   |
| Encrypted storage of the API key              | no, it stays in the program | yes   |

## What it does

- **Blocks by default.** No destination is reachable through the gateway until you allow it. The local
  network stays blocked until you open it separately.
- **Blocks more than AI requests.** Error reports, usage data and other background connections are
  blocked too, unless you allow their destination.
- **Kill switch.** It closes all connections through the gateway and blocks new ones, even after a
  restart.
- **Audit log.** Time, program, destination and result, never the contents. You can verify whether
  entries were changed or removed. A fingerprint kept elsewhere reveals a log that was replaced as a
  whole.
- **Guarded rules.** If something else changes the rule file, the change takes effect only after you
  confirm it.
- **Limits** for connections per minute and the amount of data, and with the vault for AI models.
- **Only for you.** Reachable only from this computer, with a password, from your user account.
- **Encrypted API keys.** In the vault, with AES-256-GCM, protected by your passphrase.
- **No log, no operation.** If the gateway cannot write its log, it stops.
- **Local.** No account, no cloud. It sends no usage data and runs without administrator rights.

In this example, Claude Code was asked to open `https://example.com` with `wget`. The destination was
not allowed: the gateway blocked the connection and logged it with the note “wget, started by claude”.

<p align="center">
  <img src="images/blocked.png" width="800" alt="The page Log of the app: at the top the blocked connection to example.com with the note wget, started by claude, below it a blocked connection to Datadog (error reports), at the bottom right the notice Connection Blocked">
  <br><sub>Recorded with Claude Code 2.1.358 on Ubuntu 24.04</sub>
</p>

## What it does not do

- **Stop programs that bypass it.** Using the gateway is voluntary: programs that do not use the proxy
  setting, such as `ssh`, connect directly, and so can a manipulated AI. Control of such programs is
  planned as the next major step.
- **Check contents.** With pass-through, it sees the destination, not what is sent there.
- **Recognize hidden instructions to the AI** (prompt injection). It does, however, limit which
  destinations can be reached through it.
- **Protect your files,** or protect against other programs of your user account.
- **Tell programs apart.** An allowed destination is open to every program that uses the gateway. The
  program name in the log is a hint, not proof.
- **Reserve the vault for one program.** Every program of your user account can use a service in the
  vault, without knowing the key.
- **Support `http://`.** Such connections are refused, and some programs send them past the gateway.
  Connections to `localhost` do not go through it either.

After the kill switch, an AI request already sent through the vault can still receive its response.

## Supported systems

For 64-bit PCs (x86-64):

- **Tested and supported:** Ubuntu 22.04, 24.04, 26.04 and 26.10 (interim release), Linux Mint 21.3,
  Debian 12 and 13
- **Not yet fully tested:** Fedora, Red Hat Enterprise Linux, Rocky Linux, AlmaLinux, openSUSE, SUSE
  Linux Enterprise, Amazon Linux, Arch Linux. Version 1.0 has no package for them. It is planned for a
  later version.
- **Not yet tested:** Linux Mint 22 and 27
- **Not supported:** Windows, macOS, ARM, Alpine Linux, glibc older than 2.28

## Installation

1. Download `aumono-gateway_<version>_amd64.deb` from the [releases page](../../releases/latest).
2. Compare its checksum with the one on that page: `sha256sum ~/Downloads/aumono-gateway_*_amd64.deb`.
   If both are the same, the file has arrived intact.
3. Double-click the file and install it, or run
   `sudo apt install ~/Downloads/aumono-gateway_*_amd64.deb`

Both commands are entered in a terminal and look for the file in the folder “Downloads”.

In Ubuntu 22.04 and Debian 12, right-click the file, choose “Open With Other Application” (Debian:
“Open With…”) and then “Software Install”. Some systems show a general notice during the installation.
It appears for programs that do not come from the store of the system.

## First steps

1. Open **aumono Gateway** from the application menu and follow the setup. Write the recovery key down
   on paper: it replaces a forgotten passphrase. If you lose both, nobody can open the vault again.
2. Choose **Allow Services**, then **Add Service** and **Pass-through**. Enter the destination your
   program needs, or select the template **Claude Code**.
3. In a terminal, put `gateway run` in front of the program, for example `gateway run claude`.

Good to know:

- If something does not work, the page **Log** shows what was blocked.
- After a restart or logout, open the app and start the gateway again.
- Background agents of Claude Code and Claude in VS Code bypass the gateway until you turn on their
  protection under **Connect AI**.

Tested with pass-through: Claude Code (most recently 2.1.358), `curl`, `wget`, Git over HTTPS, Python
and `pip`. Tested with the vault: the API of Anthropic. Other AI programs and providers are not tested
yet.

Everything in detail: [Manual](MANUAL.md)

## Updates, backup, removal

- **Updates** arrive with the updates of your system. The package sets up its own signed source for
  them: your system asks `updates.aumono.com`, which is hosted by GitHub. GitHub sees your IP address
  when this happens. The manual shows how to switch the updates off.
- **After an update,** stop the gateway and start it again; until then, the previous version keeps
  running. When you move to a new Ubuntu version, Ubuntu switches the updates of the gateway off. The
  app then offers **Switch On Again**.
- **Backup:** stop the gateway and copy the folder `~/.gateway`.
- **Removal:** first choose **Delete Everything** under **Settings**, then remove the package. Otherwise,
  entries left behind can keep Claude Code from starting. The manual shows how to keep your data.

## About this project

aumono Gateway is my first software project. I run it on my own and am not a programmer: an AI writes
the code, Claude Code by Anthropic. That is why I have set up a strict framework for development and
testing. It is meant to systematically reduce errors in AI-assisted development and to prevent
uncontrolled changes.

I define the framework and the range of features myself. Code, analysis and testing are done with AI,
but only within this framework. It determines whether decisions and changes are accepted, mine
included: a decision must fit its rules, and a change must also pass the defined checks. I approve
fundamental decisions and every release.

The framework is inspired by DO-178C, a standard for software in aviation. I take its rigor as an
example. The project is not certified and does not claim to comply with the standard. Requirements,
decisions, changes and test results are documented and linked to each other.

## Source code

This repository contains the source code of the gateway: the part that checks, blocks and logs the
connections and holds the keys. The source code of the app is not published. The gateway also works
without the app, in a terminal: `gateway --help`

You can compile the gateway from the unmodified source code yourself, for example to check it. Install
Rust with `rustup` and a C compiler, then run `cargo build --release` in the folder of this repository.
The program is then at `target/release/gateway`. Its checksum differs from the one in the package
because the package is built on another system.

Labels such as `I-15` or `POLICY_SPEC §5` in the source code refer to my internal requirements. These
and other documents are not published. What they are and how I work: [DEVELOPMENT.md](DEVELOPMENT.md)

## Security and contact

Please report vulnerabilities by email to [aumono@proton.me](mailto:aumono@proton.me), not in a public
issue: [SECURITY.md](SECURITY.md). I fix vulnerabilities on a best-effort basis. Questions, bugs and
ideas are welcome by email too. I do not accept code contributions.

## License

[PolyForm Strict License 1.0.0](LICENSE): free of charge for private and other noncommercial use. It
does not allow changing the software or passing it on, so this is not open source software. Commercial
use is permitted only with my written permission: [aumono@proton.me](mailto:aumono@proton.me)

The license does not cover the name “aumono” or the logo. Components of others: [NOTICE](NOTICE),
[THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt)

aumono is not affiliated with Anthropic, Datadog or the other providers of the programs, services and
systems named or shown here. Their names can be trademarks of their owners.

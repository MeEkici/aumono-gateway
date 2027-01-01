# Manual

What the gateway does and how to install it is in the [README](README.md).

1. [Setup](#1-setup)
2. [Connect programs](#2-connect-programs)
3. [Allow services](#3-allow-services)
4. [Log](#4-log)
5. [Kill switch and stopping](#5-kill-switch-and-stopping)
6. [Safe use](#6-safe-use)
7. [Troubleshooting](#7-troubleshooting)
8. [Updates, backup, removal](#8-updates-backup-removal)
9. [Terminal](#9-terminal)

## 1. Setup

When the app is opened for the first time, the setup starts. It has five steps:

| Step                   | What happens                                                                               |
| ---------------------- | ------------------------------------------------------------------------------------------ |
| 1. Scope of protection | The app shows what the gateway protects and what it does not.                              |
| 2. Passphrase          | Your own passphrase, 15 characters or more. Special characters and spaces are allowed.     |
| 3. Recovery key        | The app shows the key: eight groups of six digits. It stays hidden until **Show**.         |
| 4. Confirmation        | The passphrase is entered again, the recovery key once. **Set Up** starts the gateway.     |
| 5. Done                | The gateway is running. No destination is allowed yet.                                     |

### Passphrase and recovery key

- **The passphrase** starts the gateway and unlocks management.
- **The recovery key** replaces a forgotten passphrase.
- **If both are lost,** the vault can no longer be opened.

### Forgotten passphrase

**Forgot Passphrase?** is there when starting the gateway, when unlocking management and under
**Settings**. With the recovery key, a new passphrase is set. All data is kept. The gateway then starts
with the new passphrase, and running connections end.

Without the recovery key, **Set Up Again Without the Key** leads to a new setup. After a confirmation,
it deletes the vault, the rules and the log.

### Change the passphrase or the recovery key

**Change Passphrase** and **Replace Recovery Key** are under **Settings** while the gateway is running.
The previous one becomes invalid.

## 2. Connect programs

A program uses the gateway only once it has the **proxy setting**: address and password. **Connect AI**
offers three ways:

| Way                 | What happens                                                                                                                                      | For                         |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------- |
| **Start Command**   | `gateway run claude` starts Claude Code through the gateway. This also works with other programs that support a proxy with a password.            | Programs in the terminal    |
| **Automatic**       | The usual `claude` starts through the gateway, in newly opened terminals (Bash). For this, a line is added to `~/.bashrc`.                        | Claude Code in the terminal |
| **Set Up Manually** | The gateway shows the proxy setting once and keeps no copy. The program gets it as environment variables.                                         | Programs without a terminal |

In the app, the page **Connect AI** looks like this:

<p align="center">
  <img src="images/connect.png" width="900" alt="The page Connect AI of the app: the three ways Start Command, Automatic and Set Up Manually side by side, Start Command is selected, below it the command gateway run claude with a button to copy it">
</p>

While the gateway is stopped, `gateway run` starts no program. Started through the gateway, Claude Code
shows a link for the sign-in instead of opening the browser.

### Claude Code in the background and in VS Code

Both bypass the gateway until their protection is turned on under **Connect AI**.

|              | Background agents                                            | Claude in VS Code                    |
| ------------ | ------------------------------------------------------------ | ------------------------------------ |
| Button       | **Turn On Protection**                                       | **Turn On Protection for VS Code**   |
| Takes effect | for those already running after `claude daemon stop --any`   | after VS Code restarts               |
| Changes      | `~/.claude/settings.json`                                    | `~/.config/Code/User/settings.json`  |

- With the protection on, both start only while the gateway is running.
- The protection covers Claude, not VS Code itself. VS Code still connects directly.
- It needs **Start Command** or **Automatic**.

### New proxy setting and port

- A new proxy setting makes the previous one invalid. Programs that are running need a restart to
  connect again.
- A new one is also created when the port is changed, and when switching to or from **Set Up Manually**.
- The preset port is 3128.

## 3. Allow services

An allowed destination is exactly one address with one port. Subdomains are not included, and there are
no wildcards such as `*.example.com`. The README shows how [pass-through and vault](README.md#how-it-works)
differ.

### Pass-through

The template **Claude Code** allows three destinations:

| Destination               | Used for                   |
| ------------------------- | -------------------------- |
| `api.anthropic.com:443`   | Requests to the AI         |
| `platform.claude.com:443` | Sign-in                    |
| `downloads.claude.ai:443` | Check for updates, plugins |

- An allowed destination is open to every program that uses the gateway.
- A permission applies to everything that can be reached at the address. It is meant for addresses you
  trust.
- Which destinations another program needs can be seen on the page **Log**: it shows what was blocked.
- `http://` connections are refused and do not appear in the log.

### Vault

- **Programs:** The vault is for programs that send their requests directly to the gateway. **Connect
  Program** shows an example.
- **Access:** Every program of your user account can use a service in the vault without knowing the key.
- **Models:** At first, all models are allowed, because the service itself has already been allowed.
  **Change Models** limits them to a list. For a custom provider, the gateway checks the field entered as
  **Model field**.
- **Certificate:** The gateway connects only with TLS 1.3 and only if a publicly trusted authority issued
  the certificate for the address. It refuses self-signed certificates.
- **Pinning:** By default, a certificate is not pinned. After **Pin Certificate**, the gateway accepts only
  pinned certificates for the service. It then refuses a forged one even if a trusted authority issued
  it. When the provider changes its certificate, requests fail until the new one is pinned with
  **Renew Certificate**.

### Limits

The limits slow down a program that runs out of control. They do not prevent data from leaking. At
first, these values apply, and **Change Limits** adjusts them:

|            | Pass-through                               | Vault                   |
| ---------- | ------------------------------------------ | ----------------------- |
| Per minute | 600 connections, for all services together | 10 requests per service |
| Sent       | 10 GB per connection                       | 1 MB per request        |
| Received   | 10 GB per connection                       | 10 MB per response      |
| Duration   | unlimited                                  | 10 minutes per response |

When the gateway refuses or ends something because of one of these limits, the page **Log** shows which
limit it was and where to change it. A program whose request or connection is refused gets the limit in
the answer too. Whether it shows it depends on the program.

These limits cannot be changed in the app:

- **Without streaming,** a response through the vault is limited to about 10 MB and 10 minutes, even if
  the limits allow more.
- **Without data,** a pass-through connection ends after 5 minutes, a streamed response through the vault
  after 30 seconds.
- **At the same time,** 64 connections are possible with pass-through and 64 with the vault. Further ones
  are refused and do not appear in the log.

### Local network

A device on the local network is reachable only when **Local Network** is on under **Rules** and the
destination is allowed. `http://` is refused there too.

This also applies to your own AI model on such a device. With pass-through, it works over `https` if the
AI program trusts its certificate. A model on the same computer is reached at `localhost`, and that
connection does not go through the gateway.

## 4. Log

The page **Log** shows what went through the gateway, what it blocked and what was changed.

<p align="center">
  <img src="images/log.png" width="900" alt="The page Log of the app: a list of allowed and blocked connections with time, destination, result and program, on the right the details of the selected one">
  <br><sub>Recorded with Claude Code 2.1.358 and an invalid API key</sub>
</p>

### What it contains

|                       | Pass-through      | Vault                                               |
| --------------------- | ----------------- | --------------------------------------------------- |
| Time, program, result | yes               | yes                                                 |
| Destination           | address and port  | provider and model                                  |
| Amount of data        | sent and received | received, only with streaming                       |
| Duration              | yes               | only with streaming                                 |
| Tokens                | no                | only without streaming, in the format of Anthropic  |
| Contents              | never             | never                                               |

- With pass-through, an allowed connection has two lines: its beginning and its end. The amount of data
  and the duration are at the end.
- The log also contains changes, the kill switch, starts and stops, and wrong passphrases when unlocking
  management.
- Of an API key, it contains only the name and a check value from which the key cannot be recovered.

### What it does not contain

- Connections that bypass the gateway do not appear, including those to `localhost`.
- What the gateway refuses immediately does not appear either: connections without a valid password,
  `http://`, and more than 64 at the same time with pass-through or the vault.
- After a power failure or a crash, a request through the vault that was still running can be missing.

### Which program

- The name comes from Linux. It is a hint, not proof, because a program can give itself another name.
- “curl, started by claude” means that `curl` was started from Claude Code.
- “Program not recognized” means that the program had already closed the connection, or that Linux gave no
  information about it.

### Verification

The tab **Verification and Archive** offers two ways:

- **Verify Now** shows whether entries were changed or removed, with **Include archives** in the archives
  too.
- **Show Fingerprint** gives the number, time and check value of the latest entry. Only a copy kept
  outside this computer shows whether the whole gateway folder was replaced with an older one.

### Location and size

- The log is readable text in `~/.gateway/audit.json`. Programs of your user account can read it. It also
  contains the path of the gateway folder, and with it the name of your user account.
- Times in the file are in UTC. The app shows them in the time zone of your computer.
- When the log is full (about 104 MB), the gateway stores it in `~/.gateway/audit-archive` and continues
  with a new one. Under **Verification and Archive**, it can be set to stop instead.
- The gateway deletes archives only with **Delete Everything**. Until then, they add up.
- The app shows the newest 500 entries. Older ones and the archives are in the files.
- If the gateway cannot write its log, it stops.

### Example

In November 2026, VS Code 1.145 with Claude Code 2.1.332 ran through `gateway run`. Only Claude was
allowed. Among others, these destinations were blocked:

| Name in the log         | Destination                          |
| ----------------------- | ------------------------------------ |
| Datadog (error reports) | `http-intake.logs.us5.datadoghq.com` |
| Microsoft (usage data)  | `mobile.events.data.microsoft.com`   |
| VS Code (experiments)   | `default.exp-tas.com`                |
| GitHub Copilot          | `exp.individual.githubcopilot.com`   |
| Anthropic (MCP tools)   | `mcp-proxy.anthropic.com`            |

Claude answered anyway. One request of VS Code went past the gateway, to `redirector.gvt1.com`.

## 5. Kill switch and stopping

**Kill Switch** and **Stop Gateway** are on the page **Overview**. Both apply to all programs that use the
gateway, not to a single one:

|                     | Kill switch                                       | Stopping the gateway   |
| ------------------- | ------------------------------------------------- | ---------------------- |
| Running connections | closed immediately                                | closed                 |
| New connections     | blocked                                           | not possible           |
| The gateway         | keeps running and logging                         | is off                 |
| Passphrase          | only to release it, unless management is unlocked | only to start it again |
| After a restart     | still applies                                     | still off              |

### What neither of them stops

- **Programs that bypass the gateway.** Control of such programs is planned as the next major step.
- **The programs themselves.** They only lose their connections through the gateway.

### Requests through the vault

- **Kill switch:** An AI request already sent can still receive its response. With streaming, the
  response breaks off.
- **Stopping:** If a request is still running, stopping can take up to 30 seconds.

### Stopping the gateway

- Closing the app does not stop the gateway.
- AI programs that are still running keep using the port of the gateway. Another program can then take
  over the port and receive their destinations and the password of the proxy setting.
- **End Gateway** is for a gateway that no longer responds. It breaks off running connections.

## 6. Safe use

### When the passphrase is needed

| With the passphrase                     | Without it                                           |
| --------------------------------------- | ---------------------------------------------------- |
| Start the gateway                       | Stop the gateway                                     |
| Change destinations, rules and API keys | Trigger the kill switch while the gateway is running |
| Release the kill switch                 | View services, rules and the log                     |
|                                         | Delete everything                                    |

- **In the app,** entering it once unlocks management. While it is unlocked, only **Change Passphrase**
  and **Replace Recovery Key** ask for it again.
- **In the terminal,** every command that changes destinations, rules or API keys asks for it.
- **An AI program** cannot allow a destination without it, except under X11 while management is unlocked
  (see below). It can, however, stop the gateway or delete everything.

### Locking management

- Management is locked again after **Lock**, when the app is closed and when the gateway stops.
- **Automatic Lock After 15 Minutes of Inactivity** is under **Settings**. It is off at first and applies
  until the app is closed.
- Connections of AI programs continue while management is locked.

### What other programs can see

This is not specific to the gateway. It also affects other programs with a password.

- **Keyboard and mouse:** Under X11, an older window system, other programs can read what is typed,
  including the passphrase, and click in the unlocked app, for example to allow a destination. Wayland
  keeps programs apart. `echo $XDG_SESSION_TYPE` shows which one is in use.
- **Clipboard:** The app removes a copied recovery key or proxy setting after 45 seconds. Until then,
  other programs can read it.
- **AI programs:** An AI program that knows the passphrase, for example from its chat, can allow
  destinations itself.

### Encryption

- **Vault:** AES-256-GCM. Argon2id makes guessing the passphrase slow. The passphrase itself is not stored.
- **Requests through the vault:** only TLS 1.3, with a quantum-safe key exchange if the provider supports
  it.
- **Not encrypted:** the log, the rules and the stored proxy setting. Programs of your user account can
  read them.
- **Administrators:** The gateway does not protect against someone with administrator rights on your
  computer.

## 7. Troubleshooting

For most problems, the app itself says what helps, usually on the page **Overview**.

### An AI program does not connect

| Message                                              | Cause                                                        | What helps                                                         |
| ---------------------------------------------------- | ------------------------------------------------------------ | ------------------------------------------------------------------ |
| `the gateway is not running` or `Connection refused` | The gateway is stopped, for example after a restart          | Starting it in the app                                             |
| `403`                                                | Destination not allowed, limit reached or kill switch active | The page **Log** shows the reason                                  |
| `405`                                                | `http://` is not supported                                   | An address with `https://`                                         |
| `407`                                                | The program uses an old proxy setting                        | Restarting the program; after **Set Up Manually**, the new setting |
| `502`                                                | The destination cannot be reached                            | Checking the internet connection and the address                   |
| `503`                                                | More than 64 connections at the same time                    | Trying again later                                                 |

- **Vault:** If the API key is missing or the certificate is not the pinned one, **Overview** shows this
  after the first failed request, with a link to the service.
- **`--tmux` and `--desktop`:** `gateway run` does not start Claude Code with these options, because the
  session would then bypass the gateway.
- **VS Code:** The protection works only if the settings of VS Code are in `~/.config/Code/User`. If the
  file `settings.json` contains comments, the app shows the entry to add by hand.

### The gateway does not start

- **Port in use:** Another program uses the port of the gateway. Quitting it helps, or another port under
  **Connect AI**.
- **Rules changed outside the app:** The gateway starts again after **Confirm Changed Rules** on the page
  **Rules**.
- **Gateway folder open to other user accounts,** for example after copying: **Restrict Access** on the
  page **Overview** corrects this.
- **Log full:** The gateway starts again once the log is archived, on the page **Log** under
  **Verification and Archive**.

### The gateway does not respond

**End Gateway** on the page **Overview** ends it. If the button is missing, restarting the computer helps.

### The kill switch cannot be saved

This happens, for example, when the drive is full. The gateway then blocks all connections and stops.
After the next start, the kill switch applies only if it was saved with the passphrase.

### A new passphrase is not accepted

It is shorter than 15 characters, commonly used, or a simple pattern such as a repetition or a sequence.

### The log is damaged

- **With a backup:** The current gateway folder is renamed, not deleted, and the folder from the backup
  takes its place.
- **Without a backup, entries changed:** The gateway does not start and keeps the damaged log as
  `audit.corrupted.json`. Three commands in the terminal bring it back, and the API keys are kept:

  ```
  gateway audit reanchor
  gateway policy confirm
  gateway kill-switch on
  ```

  After that, it starts in the app with the kill switch active, which can then be released.
- **Without a backup, file deleted or unreadable:** Only **Delete Everything** and a new setup remain.

## 8. Updates, backup, removal

### Updates

- Updates arrive with the updates of the system. The app and the gateway keep running in the previous
  version until they are restarted.
- Every update is signed. The system rejects an update without a valid signature. The key for the updates has
  this fingerprint: `F0FE 7468 AA5A A088 4CE1 43C9 C7D0 1764 7CE8 C3BA`
- To look for updates, the system asks `updates.aumono.com`, which is hosted by GitHub. GitHub logs the IP
  address when this happens.
- This command switches the updates off. **Switch On Again** on the page **Overview** switches them on again:
  `sudo sed -i 's/^Enabled: yes$/Enabled: no/' /etc/apt/sources.list.d/aumono.sources`
- When moving to a new version, Ubuntu switches off the updates of aumono Gateway. **Overview** shows this, and
  **Switch On Again** asks for the password of the computer.

### Backup

- The gateway is stopped, then the folder `~/.gateway` is copied. It contains the services, API keys, rules
  and the log. **Open Folder** under **Settings** shows it.
- A copy opens with the passphrase or the recovery key of that time, even if both have been changed since.

### Restore

- With the gateway stopped, the current folder is renamed, and the copy takes its place as `~/.gateway`.
- **Everything is then as it was at the time of the copy,** including the rules, the passphrase and the kill
  switch.
- **From a USB drive that does not store access rights:** **Restrict Access** on the page **Overview** corrects
  this. The protection for VS Code then has to be turned on again.
- **On another computer:** **Automatic** and the protection have to be turned on again there. If the user
  account has a different number, the app says what to replace.

### Removal

|                 | Before removing the package                                                                       |
| --------------- | ------------------------------------------------------------------------------------------------- |
| Delete the data | **Delete Everything** under **Settings**                                                          |
| Keep the data   | Under **Connect AI**, turn off the protection and choose **Start Command**, then stop the gateway |

- Without these steps, Claude Code may no longer start, because it still looks for the gateway.
- The package is removed in the software manager of the system or with `sudo apt remove aumono-gateway`.
- Data that was kept applies again after a new installation.
- **Delete Everything** leaves copies of the folder in place. Deleted files are not overwritten, so traces can
  remain on the drive.

## 9. Terminal

The gateway can also be used without the app. Both use the same folder. `gateway --help` lists all
commands.

### Setup in the terminal

```
gateway init
gateway door on --port 3128 --keep
gateway tunnel allow api.anthropic.com:443
gateway start
```

- After that, `gateway run claude` starts Claude Code through the gateway, in a second terminal.
- Each destination is allowed with a command of its own. Claude Code uses the [three from section 3](#pass-through).
- In the terminal, the proxy is called `door` and pass-through `tunnel`.

### Everyday commands

| Command                                  | Purpose                                       | Passphrase                                                  |
| ---------------------------------------- | --------------------------------------------- | ----------------------------------------------------------- |
| `gateway start`, `gateway stop`          | Start, stop the gateway                       | only to start it                                            |
| `gateway status`                         | Is it running, and is the kill switch active? | no                                                          |
| `gateway kill-switch on`, `off`          | Trigger, release the kill switch              | to release it; to trigger it only if the gateway is stopped |
| `gateway tunnel allow`, `remove`, `list` | Allow, remove, view destinations              | not to view them                                            |
| `gateway add`, `gateway remove`          | Add, remove a service in the vault            | yes                                                         |
| `gateway wrapper on claude`              | Turn on the protection for background agents  | no                                                          |
| `gateway vscode on`                      | Turn on the protection for Claude in VS Code  | no                                                          |
| `gateway audit verify`                   | Verify the log                                | yes                                                         |

What the protection covers is in [section 2](#claude-code-in-the-background-and-in-vs-code).

### Differences from the app

- **`gateway start` stays open in the terminal.** Ctrl+C stops the gateway. If only the window is closed, it
  keeps running, even if the terminal says otherwise.
- **Changes to destinations, services, the proxy, the passphrase or the recovery key stop the gateway.** The
  command says so beforehand. `gateway start` starts it again.
- **Limits, models and the local network** have no command of their own. They are in
  `~/.gateway/policy.json`. After a change, `gateway policy confirm` and `gateway reload` put them into effect
  without a restart.
- **The log** is not shown in the terminal. It can be read in `~/.gateway/audit.json`.

### API keys and scripts

- The gateway asks for an API key itself. A key entered as a name in a command ends up readable in the log.
- In scripts, `--confirm` replaces the question, and the passphrase comes from standard input. Other programs
  can read a passphrase in a script, including AI programs.
- An AI program can also read a passphrase typed into a terminal that it controls.

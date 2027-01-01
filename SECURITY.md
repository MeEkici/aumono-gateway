# Security

## Report a vulnerability

Please write to [aumono@proton.me](mailto:aumono@proton.me), not in a public issue. It helps to include
the version, your Linux system and the steps to reproduce the problem. Please do not send your
passphrase, your recovery key or any API keys.

## What happens then

I usually reply within 7 days. I fix vulnerabilities on a best-effort basis, in the latest version.
Please publish details only once the vulnerability is fixed.

## What counts as a vulnerability

Anything that defeats the protection of the gateway. For example:

- A destination that is not allowed can be reached through the gateway.
- The kill switch lets a new connection through.
- An API key from the vault or the passphrase is exposed.
- Individual log entries can be changed without being noticed.

Not sure whether it is a vulnerability? Please report it anyway.

## Known limits

These are not vulnerabilities:

- everything in the README under [What it does not do](README.md#what-it-does-not-do), such as programs
  that bypass the gateway, or other programs of your user account
- another service at an allowed address, because a permission applies to the whole address
- someone who knows your passphrase or your recovery key
- someone with administrator rights on your computer

# How aumono Gateway is developed

I set the rules, make the fundamental decisions and approve every release. An AI writes the code, Claude
Code by Anthropic. I am not a programmer.

## The framework

Fixed rules for developing, checking and deciding. They apply to me and to the AI I work with. The
framework is meant to reduce errors on both sides, human errors and those of the AI.

It is inspired by DO-178C, a standard for software in aviation. I take its rigor as an example. The
project is not certified and does not claim to comply with the standard.

- **Mandatory points** that the code must meet
- **Stop the line:** If there is an error, a gap or a contradiction, work stops until the cause is
  found. Fundamental questions are discussed and decided first. Only then does work continue.
- **Yes, no or unclear:** In checks, words such as “could”, “possible”, “should” or “perhaps” are not
  allowed. Anything unclear must be resolved.
- **Evidence, not claims:** What has not been checked is labeled as unchecked.
- **Exceptions** require a strict justification and proof.

This is an excerpt. The framework contains further rules and sections, including on levels of proof,
attack surface, follow-up checks and approvals.

## How the program is changed

This applies to every change in how the program behaves. Each step is a checkpoint. The next one
follows only when it is passed.

1. **Understand:** read code and documents, find the cause
2. **Requirement:** define what must hold
3. **Red run:** Without the change, the new test must fail.
4. **Implement:** check every changed function against the mandatory points
5. **Blind spots:** The AI reads the code itself to look for what tools and tests do not see.
6. **Green run:** With the change, the test must pass.
7. **Counter-check:** The code is damaged on purpose. The tests must notice.
8. **Live test** with the finished build
9. **Final check:** automated code analysis, affected tests and further checks
10. **Commit**

**Prediction:** Before important runs, the expected result is written down. If the actual result
differs, the cause is determined.

## Internal documents

They are updated as soon as a change affects them, and they are not published. The most important ones:

- **Threat model:** possible attacks, protection and limits
- **Security rules:** what must always hold in the program
- **Trace matrix:** links requirements, code and tests
- **Specifications:** how the individual parts are meant to behave
- **Deviations:** where and why the code differs from them
- **Test method:** how to recognize an effective test
- **Dependencies:** which third-party components are included and why
- **Audit plan (single source of truth):** decisions, work steps and evidence
- **Findings index:** errors and limits found, with their status
- **Commit history:** every change to the code
- **Test evidence:** results of test runs and live tests

## No guarantee

I run this project on my own and ask for your understanding. Despite all care, there is no such thing as
one hundred percent security. This approach is meant to reduce errors, but it cannot rule them out.

My approach to this project is based on my own experience. It is therefore not absolute and can be
proven wrong at any time.

The AI that writes the code also checks it. There has been no independent review by third parties so
far. If you find a vulnerability, please report it as described in [SECURITY.md](SECURITY.md).

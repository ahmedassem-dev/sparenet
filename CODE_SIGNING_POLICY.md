# Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org).

> **Status:** this project has applied to the SignPath Foundation open-source
> programme. Until the application is approved, release builds are unsigned.
> This page states the rules signed releases will follow.

## What is signed

Only `SpareNet.exe`, the Windows program attached to this repository's
[Releases](../../releases). Nothing else is signed with the project's certificate.

Every signed file is:

- built by GitHub Actions ([`.github/workflows/release.yml`](.github/workflows/release.yml))
  on GitHub's own Windows machines, directly from the tagged source in this
  repository — never on a personal computer;
- submitted to SignPath only from that workflow;
- signed only after a person in the **Approver** role manually approves that
  specific signing request;
- published with a `SHA256SUMS.txt` and a GitHub build-provenance attestation,
  so anyone can check which commit produced it.

The program uses only Python's standard library — no third-party code is
bundled apart from the Python runtime that PyInstaller packs into the `.exe`.

## Team roles

| Role | Members | What they may do |
|---|---|---|
| Authors (committers) | [@ahmedassem-dev](https://github.com/ahmedassem-dev) | Change the source code without additional review |
| Reviewers | [@ahmedassem-dev](https://github.com/ahmedassem-dev) | Review every change from anyone who is not an author, such as pull requests |
| Approvers | [@ahmedassem-dev](https://github.com/ahmedassem-dev) | Approve each signing request |

All members use multi-factor authentication on GitHub and SignPath.

## Privacy policy

The program sends no personal data anywhere and has no telemetry, analytics or
accounts. Its only network traffic is the connectivity testing it exists to do:
small checks to public DNS, time and connectivity-test servers, listed in full
in the [README's Privacy section](README.md#privacy). If the user turns on the
optional daily update check, it also asks GitHub's public API for the latest
release once a day. Nothing is uploaded; the log file stays on the user's
computer.

Those checks reach services run by third parties, whose own policies apply:
[Google](https://policies.google.com/privacy),
[Cloudflare](https://www.cloudflare.com/privacypolicy/),
[Quad9](https://quad9.net/privacy/policy/),
[Microsoft](https://privacy.microsoft.com/) and, for the optional update
check, [GitHub](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement).

## Changes to the user's system

The program needs administrator rights, which Windows asks the user to grant
at every launch, unless the user turns on "Start with Windows" in its settings
panel. That creates one scheduled task, named SpareNet, which the same switch
removes. Every change it makes to network settings is listed in the
README under [Changes it makes to your system](README.md#changes-it-makes-to-your-system),
together with whether it is reverted on exit. Removal steps are in
[Uninstall](README.md#uninstall).

## Reporting a problem

Security problems: see [SECURITY.md](SECURITY.md). Anything else, including a
concern about a signed release: [open an issue](../../issues).

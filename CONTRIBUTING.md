# Contributing

Thanks for looking. This is a small project maintained by one person, so the
process is deliberately light.

## The most useful thing you can do

**Report what happens on hardware I don't have.** The adapter-detection logic
meets Wi-Fi chipsets, USB dongles, docks and tethering phones I've never tested
against. If yours is misdetected, that's a real bug and I want to know.

A useful report includes:

1. What you expected and what happened instead.
2. The relevant section of `sparenet.log` (it explains each decision in words).
   Run with `--debug` for full detail.
3. Your adapters, as Windows lists them: run `Get-NetAdapter` in PowerShell and
   paste the output.

`sparenet_settings.json` is also helpful — it shows which device was assigned to which
role. **Check it for anything you'd rather not publish before pasting it**; it
contains hardware addresses and your dongle's remembered network name.

## Reporting a bug

[Open an issue](../../issues/new). There's no template; plain prose is fine.

## Suggesting a change

Open an issue before writing code, so neither of us wastes an afternoon. I'm
likely to be conservative about new features — the tool does one thing and the
failure modes are well understood, which is worth more than breadth.

## Pull requests

- One change per pull request.
- Explain **why** in the description, not just what.
- Keep the comment style. This codebase explains its reasoning, deliberately.
  Several of the checks look redundant until you read the comment saying which
  bug they exist to prevent. If you remove one, say why in the PR.
- No new third-party dependencies without discussion. It runs on a stock Python
  install today and that's a feature.

### Testing

There is no test suite yet, because most of the code talks to Windows APIs that
can't be meaningfully faked. What you can do:

- Run it and watch `sparenet.log` for anything unexpected.
- Exercise the failure paths — pull the cable, disable Wi-Fi, unplug the phone —
  and confirm it moves you and moves you back.
- Confirm a clean exit restores your adapters and your location setting.

If you're changing the pure decision functions (`_call_verdict`, `_health_level`,
`_speed_text`, `_tile_status`), those *are* testable in isolation and a small
test with your change would be very welcome.

## Project roles

Currently one maintainer, who is author, reviewer and approver. If the project
grows this section will list the teams — it's also required by the code-signing
policy, so it will be kept accurate.

## Code of conduct

Be decent. Disagree about the code, not about the person. I'll remove anyone who
can't manage that.

## Licence

Contributions are accepted under the [GPL-3.0](LICENSE), the same licence as the
project. By opening a pull request you agree your contribution is licensed that
way.

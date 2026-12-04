# Contributing

Contributions to SUF2's specification, host tools, firmware, tests and
documentation are welcome. Many changes can be developed without hardware;
board builds, host tests and hardware validation provide different kinds of
evidence.

This guide uses the practical contribution flow of the related
[PicoUart project](https://github.com/djwinter29-oss/PicoUart) as a reference.
The requirements and limitations below are specific to SUF2.

## Before you start

- Read the root [README](README.md) and the [documentation index](docs/README.md).
- For format, cryptography or receiver work, read the
  [specification](docs/spec/suf2-specification.md), the relevant
  [conformance cases](docs/spec/conformance.md), and the
  [security design](docs/security/security-design.md).
- Check the [support and validation page](docs/project/support-and-validation.md)
  before relying on a feature or making a compatibility claim.
- For a substantial format, security, API or integration change, open an issue
  first to agree on the problem and scope. Small fixes and documentation
  corrections can go directly to a pull request.

## Make and validate a change

Keep changes focused and follow the existing patterns. Add regression tests
for changed behavior where appropriate; keep tests for the portable firmware
library in `firmware/suf2/tests/`, and system-level firmware checks in
`tests/firmware/`. Board bootloaders are demo integrations, not unit-test
targets.

Run the smallest relevant checks first. From the repository root:

| Change | Suggested check |
| --- | --- |
| Python host tools | `PYTHONPATH=host/python/src python3 -m unittest discover -s host/python/tests -v` |
| .NET host tools | `dotnet test host/dotnet/suf2.slnx -c Release` |
| Python/.NET/dashboard functional interoperability | `dotnet test host/dotnet/suf2.slnx -c Release` followed by `python3 tests/host/check_cli_interop.py --dashboard` (requires Node.js, OpenSSL 3 and Python `cryptography`) |
| Browser dashboard | `npm --prefix host/direct run checks` and `npm --prefix host/direct test` |
| Portable firmware library | `tools/firmware/build.sh --test-only` |
| Board firmware build | `tools/firmware/build.sh <target>` |
| Shell scripts | `tests/runner/syntax-check-shell.sh` |
| Documentation | `git diff --check` |

Use the repository's existing scripts and pinned dependencies. Do not edit
downloaded third-party sources in `firmware/lib/` or change their revisions as a side effect of
another change. Builds, dry runs and library tests are not hardware validation;
state clearly which checks you ran and what they do not establish.

The change-specific commands above are not a complete reproduction of PR
Check. Host CI also runs a multi-OS matrix, Python type and lint checks,
browser tests, package-consumer checks, a wheel smoke test and a Windows
desktop-startup check; see
[host validation](.github/workflows/host-validation.yml) for their exact
commands and platform requirements. Firmware CI adds resource, allocation,
consumer, fuzz and build-artifact checks; see
[firmware validation](.github/workflows/firmware-validation.yml). None of
these CI checks exercises bootloader runtime behavior on hardware.

Do not flash attached hardware or provision irreversible security settings
without explicit authorization for the target and operation. Never automate
OTP, eFuse, option-byte or readout-protection changes. Follow the relevant
[board guide](firmware/boards/) and do not flash the ESP32-S3 blink project's
generated bootloader.

## Pull requests

Describe the problem, the change and any compatibility impact. Link a related
issue when useful, list the checks you ran, and call out checks you could not
run. Distinguish host or simulated results from checks performed on hardware.

Do not include private or production keys, generated secret headers, or other
sensitive data. The committed keys in `secret/` are public test fixtures and
must never be used for products.

For suspected vulnerabilities, do not open a public issue with technical
details; follow [SECURITY.md](SECURITY.md). This project follows its
[Code of Conduct](CODE_OF_CONDUCT.md).

# Agent guidance

SUF2 is an authenticated UF2 profile with a stable format and prototype host
tools and firmware. Do not describe it as production-ready, independently security
reviewed or hardware-validated without evidence.

Before making a change:

- Read [`.github/copilot-instructions.md`](.github/copilot-instructions.md)
  for repository conventions, test boundaries, security requirements and
  validation commands.
- Use the [documentation index](docs/README.md) to find the authoritative
  design or implementation guide for the area you are changing.
- For format or receiver work, consult the
  [specification](docs/spec/suf2-specification.md) and
  [support and validation](docs/project/support-and-validation.md).

Preserve mandatory authentication and established cryptographic libraries.
Never commit private or production keys, use the public test keys in `secret/`
for products, edit downloaded third-party sources in `firmware/lib/` as a side effect, or claim that
a build or library test proves hardware behavior.

Do not flash attached hardware or provision irreversible security settings
without explicit user authorization for the target and operation. In
particular, do not automate OTP, eFuse, option-byte or readout-protection
changes. Report the exact checks run and distinguish build/test results from
manual hardware validation.

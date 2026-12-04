# Security

SUF2 is an authenticated UF2 profile with a stable format and prototype host
tools and firmware. It has not had an independent security review, and the demo
bootloaders are not product-qualified. See the
[support and validation](docs/project/support-and-validation.md) for current
support and evidence.

## What to report

Please report implementation defects that could weaken package
authentication, cause an unauthorized image to be accepted or booted, expose
private keys or firmware, compromise host tools, or cause release workflows to
publish artifacts that do not match reviewed source. This includes issues in
the packers, dashboard, portable firmware library, board integrations and
release tooling.

Some limitations are already part of the design: SUF2 does not provide
platform secure boot, anti-rollback or encryption at rest. The demo hardware
has not been fully validated. These limitations alone are not vulnerabilities,
but report an implementation that exceeds its documented trust boundaries or
makes stronger claims than its evidence supports. See the
[security design](docs/security/security-design.md) and
[platform integration notes](docs/implementers/platform-integration.md).

The keys in [`secret/`](secret/) are intentionally public development test
fixtures. Their presence is not a secret leak. An artifact that unexpectedly
trusts those keys, or contains an AES secret, is a security concern.

There is no formal security-support matrix or response-time commitment.
Maintainers will assess reports affecting the current source and published
artifacts as resources allow. Releases and demo builds are not evidence of
product security.

## Report privately

If GitHub private vulnerability reporting is available, use
[Report a vulnerability](https://github.com/djwinter29-oss/suf2/security/advisories/new).
Do not publish vulnerability details, exploit steps or proof-of-concept code
in an issue, pull request or discussion.

If private reporting is unavailable, [open a minimal issue](https://github.com/djwinter29-oss/suf2/issues/new)
asking maintainers for a private reporting channel. Do not include technical
details, reproduction steps or sensitive data in that issue. Once a private
channel is provided, include the affected component and commit or artifact,
relevant board and configuration, expected and observed behavior, impact, and
reproduction steps in the private report. Never include private signing keys,
production secrets or data you do not have permission to share.

Do not test against devices or systems without authorization. Please
coordinate public disclosure with maintainers after a fix or mitigation is
available; there is no fixed disclosure or response schedule.

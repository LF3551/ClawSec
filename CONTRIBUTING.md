# Contributing to ClawSec

Thank you for your interest in contributing to ClawSec!

Please follow the [Code of Conduct](CODE_OF_CONDUCT.md). Report security issues
privately as described in [SECURITY.md](SECURITY.md), not in public issues.

## Development Setup

1. Fork the repository and clone your fork
2. Install the dependencies:
   - Debian/Ubuntu: `sudo apt-get install build-essential libssl-dev libargon2-dev zlib1g-dev`
   - macOS: `brew install openssl@3 argon2`
3. Build:

```bash
cd src
make linux        # or: make macos
```

## Running Tests

```bash
cd src
make werror       # Linux build + unit tests with warnings as errors (what CI runs)
make test         # unit tests (Linux)
make test-macos   # unit tests (macOS)
make test-asan    # unit tests under AddressSanitizer + UndefinedBehaviorSanitizer
make e2e          # end-to-end tests against ./clawsec (Linux)
sudo make e2e-vpn # TUN VPN end-to-end tests in network namespaces (Linux, root)
make fuzz         # libFuzzer harnesses (needs clang)
```

Please make sure `make werror` and `make e2e` pass before opening a pull request.

## Code Style

- Follow existing C/C++ code style
- Use meaningful variable names
- Comment security-critical sections
- Keep functions focused and small

## Security Guidelines

- Never commit hardcoded passwords
- Always test encryption/decryption
- Validate all user inputs
- Use secure memory handling
- Document cryptographic changes

## Pull Request Process

1. Create a feature branch
2. Make your changes
3. Test thoroughly
4. Update documentation
5. Submit pull request with clear description

## Reporting Security Issues

**Do not** open public issues for security vulnerabilities. Use a
[private vulnerability report](https://github.com/LF3551/ClawSec/security/advisories/new)
or the email address in [SECURITY.md](SECURITY.md).

## License

By contributing, you agree that your contributions will be licensed under the same license as the project.

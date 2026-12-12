# Contributing to Gatewyn

Thanks for your interest. Gatewyn is deliberately small: a first service needs two fields (domain, target), and anything that complicates that is dropped or tucked away. Please read the scope in [AGENTS.md](AGENTS.md) before proposing a feature.

## Before you start

- **Questions and ideas**: open a [discussion](https://github.com/jogit/gatewyn/discussions) or an idea issue. For anything beyond a small fix, agree on the approach first.
- **Bugs**: open a bug issue with the Gatewyn version, what you did and what you expected.
- **Vulnerabilities**: do not open a public issue, follow [SECURITY.md](SECURITY.md).

## Pull requests

1. Fork, then branch from `main`.
2. Keep the change small and focused, with the simplest solution that meets the need. A new dependency, table or page must be justified by a real need.
3. Run the checks CI runs: `gofmt -l .` (must print nothing), `go vet ./...` and `go test ./...`.
4. Open a pull request. The `test` and `image` checks must pass before it can be merged.

## Rules that tests enforce

- **Caddy configuration and authentication are tested.** A change there comes with tests.
- **Translations**: templates and code messages are written in French (the reference language). Every new visible text needs its English entry in `internal/i18n`, or `internal/web/i18n_test.go` fails. Write messages as one complete sentence with `fmt.Sprintf`, never by concatenating pieces.
- **No Caddy package in shipped code**: never import `github.com/caddyserver/caddy`. The configuration is built from local structs in `internal/caddyconf/model.go`.

## Never in the repository

- Any secret, token, password or private URL, in code, tests, logs or examples. Sample data is fictional: `example.com`, `192.0.2.x`.
- Any domain name, IP address or service specific to one installation.

Never test against a production NPM, Caddy or CrowdSec: use a throwaway instance.

By contributing, you agree that your contribution is released under the [MIT license](LICENSE).

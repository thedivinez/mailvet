# Contributing to mailvet

Thank you for helping. Contributions of every size are welcome.

## Report a domain

- **A throwaway service mailvet lets through.** Open an issue with the domain and a link that shows it hands out throwaway inboxes. Most belong on the [community list](https://github.com/disposable-email-domains/disposable-email-domains), which every mailvet user fetches daily; until it is there, mailvet can carry it in `extra.txt`.
- **A real provider mailvet refuses by mistake.** Open an issue with the domain. A real provider wrongly listed refuses everyone at it, so these come first: it goes into the never-refused list, and upstream is asked to remove it. Until then, `Options.Allow` lets it through in your own program.

## Change the code

- Run, before you push: `gofmt -l .` (prints nothing), `go vet ./...`, `go test -race ./...` and [staticcheck](https://staticcheck.dev). CI runs them, with govulncheck, on the two supported Go releases.
- Tests never touch the network: use the fake resolver in `mailvet_test.go` and `httptest` for a list download, as the existing tests do.
- Keep mailvet small: the standard library plus `golang.org/x/text` and `golang.org/x/net`. A new dependency needs a good reason.
- A check must never refuse a real person because something failed: a DNS timeout, or a list that does not look right, refuses no one.
- One change per pull request. Say what it fixes and how you tested it.

## Licence

By contributing you agree that your contribution is licensed under the MIT licence (see `LICENSE`).

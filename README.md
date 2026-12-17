<p align="center">
  <img src=".github/logo.svg" width="112" height="112" alt="">
</p>

<h1 align="center">mailvet</h1>

<p align="center">Tells a person's email address from a throwaway or a fake one, before you open an account for it.</p>

It is a Go library, not a service: the checks run inside your program, and the list of throwaway domains keeps itself fresh in the background. Nothing about an address leaves your server.

```sh
go get github.com/thedivinez/mailvet
```

## Use

```go
// Once, at start: one Checker for the whole program.
vet := mailvet.New(mailvet.Options{Resolver: net.DefaultResolver, Logger: slog.Default()})
vet.Start(ctx) // keeps the list fresh until ctx ends

// At sign-up.
if err := vet.Check(ctx, address); err != nil {
	// errors.Is(err, mailvet.ErrInvalid): not an address at all.
	// Otherwise a *mailvet.Refusal: log err (it says why), and tell the person
	// one thing whatever the reason, such as "use a permanent email address".
}
```

`Check` is two halves you can call apart: `CheckAddress` costs a map lookup and asks nothing of the network (run it before your rate limits), and `CheckDomain` asks DNS (run it after them, so a flood of sign-ups cannot make it ask).

`Normalize` gives the one spelling of an address (Unicode NFKC, lower case), for use as an account key: `Ann@Example.COM` and `ａnn@example.com` are one address. It strips nothing else: dropping dots or `+tags` is one provider's rule, not a universal one.

## What it refuses

| Reason | Without the network | |
|---|---|---|
| `listed` | yes | A throwaway domain on the list, or any subdomain of one |
| `role_mailbox` | yes | `abuse@`, `postmaster@`, `noreply@` and other upkeep addresses: never a person |
| `not_public` | yes | A domain that is not a public one: an IP address, odd characters, a top level that is not a word |
| `reserved_tld` | DNS check | `.test`, `.local`, `.invalid`, `.example` …: they take no mail |
| `no_mail` | DNS check | The domain says it takes no mail (a null MX, RFC 7505) |
| `no_mail_server` | DNS check | No mail server and no address: mail cannot arrive |
| `throwaway_mx` | DNS check | The domain's mail goes to a throwaway service's servers |

The last one catches what no list can: new throwaway domains appear every day, but they point their mail at the same few services. Every MX host is checked against the same list, so a domain registered this morning that sends its mail to `mx.yopmail.com` is refused today.

The DNS check is on when you give a `Resolver`. It fails open (a timeout or a DNS failure refuses no one), never asks about the big free providers (Gmail, Outlook, Yahoo, iCloud, Proton …: their answer never changes), and keeps each answer for an hour. Leave it off in development if your test addresses use `example.test`.

It does not prove that a mailbox exists or belongs to the person: nothing can, short of sending it something. Send a code or a link; mailvet keeps the throwaways from getting that far.

## Fresh, and safe against a bad list

The list is built in, so a `Checker` works from its first call and offline. `Start` fetches the [community list](https://github.com/disposable-email-domains/disposable-email-domains) again at once and then every day (give or take a tenth, so a fleet does not fetch at the same instant); an unchanged list costs one small request. A weekly workflow refreshes the built-in copy too.

A fetched list is taken only if it still looks like the list: at most 8 MiB, at least 1,000 domains, almost every line a domain, and between half and twice as many domains as the list in use. Whatever a list says, it can never refuse:

- the big free providers,
- the domains you name in `Options.Allow`,
- a public suffix (`com`, `co.uk` …), which would refuse a whole country's addresses.

A list that fails is logged and ignored; the one in use stays. `Stats` reports which list is in use, when it was fetched, and how the last fetch went.

```go
mailvet.Options{
	Resolver: net.DefaultResolver,     // the DNS check; nil leaves it off
	Extra:    []string{"burner.example"}, // more domains to refuse
	Allow:    []string{"partner.example"}, // never refused
	Source:   "",                       // the list's URL; the community list when ""
	Every:    0,                        // how often Start fetches; a day when 0
	Client:   nil,                      // for the fetch; 30-second timeout when nil
	Logger:   slog.Default(),           // every fetch: taken, unchanged, refused and why
}
```

## Logo

`.github/logo.svg` (and `logo.png`, 512 px) is mailvet's mark: an envelope whose flap is a check mark. `.github/social-preview.jpg` is the repository's link preview (1280 × 640).

## Contributing

Contributions are welcome: a throwaway domain we miss, a real provider we refuse by mistake, or code. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

The code is MIT (see `LICENSE`). The built-in list is the community list, which is CC0 1.0 (public domain); thanks to its maintainers. `extra.txt` holds mailvet's own few additions.

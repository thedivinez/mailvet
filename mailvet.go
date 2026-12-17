// Package mailvet tells a person's email address from a throwaway or a fake
// one, before an account is opened for it.
//
// Without the network, a Checker refuses:
//   - a domain that is not a public one: a label of anything but letters,
//     digits and '-', or a top level that is not a word (an IP address);
//   - a listed throwaway domain, or any subdomain of one: the community list
//     (github.com/disposable-email-domains/disposable-email-domains, CC0), a
//     few more of mailvet's own, and any the caller adds;
//   - a role mailbox (abuse@, postmaster@, noreply@ ...): a domain's upkeep
//     addresses, never a person opening an account.
//
// With a Resolver it also asks DNS, and refuses:
//   - a reserved top level (.test, .local, .invalid ...), which takes no mail;
//   - a domain that says it takes no mail (a null MX, RFC 7505), or that has
//     no mail host at all;
//   - a domain whose mail goes to a throwaway service's servers. New throwaway
//     domains appear daily and no list keeps up, but they point their MX at
//     the same few services, so every MX host is checked against the list:
//     fresh-domain.xyz → mx.yopmail.com is refused on the day it appears.
//
// The DNS check fails open: a timeout or a server failure refuses no one. It
// never asks about the big free providers (gmail.com, outlook.com ...), whose
// answer never changes, and it keeps each answer for an hour.
//
// The list is built in, so a Checker works from the first call, offline.
// Start keeps it fresh: it fetches the community list again every day, in the
// background, and takes a new one only if it still looks like the list (see
// Refresh). The big free providers, and any domain in Options.Allow, are never
// refused, whatever a downloaded list says.
//
// Nothing about an address leaves the program: the checks run in it, DNS is
// asked about the domain only, and the list is downloaded, never queried.
package mailvet

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// ErrInvalid: the text is not a plausible email address.
var ErrInvalid = errors.New("mailvet: not a valid email address")

// maxLength is the longest address taken (RFC 5321's limit on a path).
const maxLength = 254

// Normalize returns the one spelling of an address: Unicode NFKC, then lower
// case, surrounding space trimmed. Nothing else is rewritten: dropping dots or
// "+tags" is one provider's rule, not a universal one, and guessing wrong
// would make two people one. Use it as the key of an account, so that
// "Ann@Example.COM" and "ａnn@example.com" (a full-width a) are one address.
// ErrInvalid for anything that is not a plausible address.
func Normalize(raw string) (string, error) {
	s := strings.ToLower(norm.NFKC.String(strings.TrimSpace(raw)))
	if s == "" || len(s) > maxLength || !utf8.ValidString(s) {
		return "", ErrInvalid
	}
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == '<' || r == '>' || r == '"' || r == '\\' {
			return "", ErrInvalid
		}
	}
	local, domain, ok := strings.Cut(s, "@")
	if !ok || local == "" || len(local) > 64 || strings.Contains(domain, "@") || !validDomain(domain) {
		return "", ErrInvalid
	}
	return s, nil
}

// validDomain: the shape of a domain name (RFC 1035 lengths, no empty label,
// no label starting or ending with '-').
func validDomain(d string) bool {
	if len(d) < 3 || len(d) > 253 || !strings.Contains(d, ".") {
		return false
	}
	for _, label := range strings.Split(d, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
	}
	return true
}

// publicDomain: every label letters, digits and '-' (any script: NFKC already
// ran), and a top level that is a word, not a number.
func publicDomain(d string) bool {
	labels := strings.Split(d, ".")
	for _, l := range labels {
		for _, r := range l {
			if r != '-' && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
				return false
			}
		}
	}
	top := labels[len(labels)-1]
	if strings.HasPrefix(top, "xn--") {
		return true
	}
	for _, r := range top {
		if !unicode.IsLetter(r) {
			return false
		}
	}
	return utf8.RuneCountInString(top) >= 2
}

// Reason is why an address was refused.
type Reason string

const (
	NotPublic    Reason = "not_public"     // the domain is not a public one
	Listed       Reason = "listed"         // a listed throwaway domain, or under one
	RoleMailbox  Reason = "role_mailbox"   // abuse@, postmaster@, noreply@ ...
	ReservedTLD  Reason = "reserved_tld"   // .test, .local, .invalid ... (DNS check)
	NoMail       Reason = "no_mail"        // the domain says it takes no mail (a null MX)
	NoMailServer Reason = "no_mail_server" // no MX and no address: mail cannot arrive
	ThrowawayMX  Reason = "throwaway_mx"   // the domain's mail goes to a throwaway service
)

// Refusal is an address mailvet refuses, and why. Its text is for your logs,
// not for the person signing up: tell them one thing whatever the reason,
// such as "use a permanent email address", so the answer teaches nothing.
type Refusal struct {
	Reason Reason
	Domain string // the address's domain
	Detail string // RoleMailbox: the mailbox ("abuse"); ThrowawayMX: the MX host
}

func (r *Refusal) Error() string {
	switch r.Reason {
	case NotPublic:
		return "not a public domain (" + r.Domain + ")"
	case Listed:
		return "a listed throwaway domain (" + r.Domain + ")"
	case RoleMailbox:
		return "a role mailbox (" + r.Detail + "@)"
	case ReservedTLD:
		return "a reserved domain (" + r.Domain + ")"
	case NoMail:
		return "the domain takes no mail (" + r.Domain + ")"
	case NoMailServer:
		return "the domain has no mail server (" + r.Domain + ")"
	case ThrowawayMX:
		return "mail goes to a throwaway service (" + r.Domain + " → " + r.Detail + ")"
	}
	return string(r.Reason) + " (" + r.Domain + ")"
}

// Resolver is the DNS the check asks. *net.Resolver is one (net.DefaultResolver).
type Resolver interface {
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// Options configure a Checker. The zero value is a working one: the built-in
// list, no DNS, a daily refresh once Start is called.
type Options struct {
	// Resolver turns the DNS check on (net.DefaultResolver, or your own). Nil
	// leaves it off: development, where sign-ups use example.test, and tests.
	Resolver Resolver
	// Extra are more domains to refuse, beside the list. A subdomain of one is
	// refused too.
	Extra []string
	// Allow are domains never refused, beside the big free providers: not by
	// the list, not by DNS. For a provider the community list lists by mistake.
	Allow []string
	// Source is where Start and Refresh fetch the list (one domain per line,
	// '#' comments): DefaultSource when "".
	Source string
	// Every is how often Start fetches it: a day when 0.
	Every time.Duration
	// Client fetches the list: one with a 30-second timeout when nil.
	Client *http.Client
	// Logger hears about every fetch (taken, unchanged, refused and why). Nil
	// is silent.
	Logger *slog.Logger
}

// Checker vets addresses. It is safe for concurrent use; make one per program
// and share it.
type Checker struct {
	list   atomic.Pointer[domainSet] // what is refused now: swapped whole by Refresh
	allow  map[string]bool           // never refused: the big providers and Options.Allow
	extra  []string                  // mailvet's own and Options.Extra
	dns    Resolver
	answer dnsCache

	source string
	every  time.Duration
	client *http.Client
	log    *slog.Logger
	now    func() time.Time

	started   atomic.Bool
	refreshMu sync.Mutex // one fetch at a time
	mu        sync.Mutex // guards what follows
	upstream  map[string]struct{}
	etag      string
	stats     Stats
}

// New makes a Checker with the built-in list. It asks nothing of the network
// until it is used with a Resolver, or Start or Refresh is called.
func New(o Options) *Checker {
	c := &Checker{dns: o.Resolver, source: o.Source, every: o.Every, client: o.Client, log: o.Logger, now: time.Now,
		allow: map[string]bool{}}
	if c.source == "" {
		c.source = DefaultSource
	}
	if c.every <= 0 {
		c.every = defaultEvery
	}
	if c.client == nil {
		c.client = &http.Client{Timeout: fetchTimeout}
	}
	if c.log == nil {
		c.log = slog.New(slog.DiscardHandler)
	}
	for d := range bigProviders {
		c.allow[d] = true
	}
	for _, d := range o.Allow {
		if d = cleanDomain(d); d != "" {
			c.allow[d] = true
		}
	}
	own, _ := parseList(builtinExtra)
	for _, d := range append(own, o.Extra...) {
		if d = cleanDomain(d); d != "" {
			c.extra = append(c.extra, d)
		}
	}
	upstream, _ := parseList(builtinList)
	c.take(upstream, "built-in", time.Time{})
	c.answer.known = map[string]dnsAnswer{}
	return c
}

// Check is the whole check for a sign-up: CheckAddress, then CheckDomain.
// nil, ErrInvalid, or a *Refusal.
func (c *Checker) Check(ctx context.Context, address string) error {
	if err := c.CheckAddress(address); err != nil {
		return err
	}
	return c.CheckDomain(ctx, address)
}

// CheckAddress checks an address without the network: nil, ErrInvalid, or a
// *Refusal (NotPublic, Listed, RoleMailbox). It costs a map lookup per label:
// run it before your rate limits.
func (c *Checker) CheckAddress(address string) error {
	email, err := Normalize(address)
	if err != nil {
		return err
	}
	local, domain, _ := strings.Cut(email, "@")
	if !publicDomain(domain) {
		return &Refusal{Reason: NotPublic, Domain: domain}
	}
	if c.Listed(domain) {
		return &Refusal{Reason: Listed, Domain: domain}
	}
	if box, _, _ := strings.Cut(local, "+"); roleMailboxes[box] {
		return &Refusal{Reason: RoleMailbox, Domain: domain, Detail: box}
	}
	return nil
}

// CheckDomain asks DNS about a domain (or about an address's domain): nil, or
// a *Refusal (ReservedTLD, NoMail, NoMailServer, ThrowawayMX). Without a
// Resolver it is always nil, and so it is for the big providers, the allowed
// domains, and whenever DNS cannot say. It can take up to 3 seconds: run it
// after your rate limits, so that a flood cannot make it ask.
func (c *Checker) CheckDomain(ctx context.Context, domain string) error {
	if i := strings.LastIndex(domain, "@"); i >= 0 {
		domain = domain[i+1:]
	}
	domain = cleanDomain(domain)
	if c.dns == nil || domain == "" || c.allow[domain] {
		return nil
	}
	labels := strings.Split(domain, ".")
	if reservedTLDs[labels[len(labels)-1]] {
		return &Refusal{Reason: ReservedTLD, Domain: domain}
	}
	now := c.now()
	if r, ok := c.answer.get(domain, now); ok {
		return refusalOrNil(r)
	}
	r, sure := c.ask(ctx, domain)
	if sure {
		c.answer.put(domain, r, now.Add(dnsCacheFor))
	}
	return refusalOrNil(r)
}

// refusalOrNil keeps a nil *Refusal from becoming a non-nil error.
func refusalOrNil(r *Refusal) error {
	if r == nil {
		return nil
	}
	return r
}

// Listed reports whether a domain, or a host name, is a listed throwaway one
// or under one. An allowed domain is never listed.
func (c *Checker) Listed(domain string) bool {
	domain = cleanDomain(domain)
	if c.allow[domain] {
		return false
	}
	return c.list.Load().listed(domain)
}

// cleanDomain is a domain as the lists keep it: NFKC, lower case, no spaces
// or trailing dot.
func cleanDomain(d string) string {
	return strings.TrimSuffix(strings.ToLower(norm.NFKC.String(strings.TrimSpace(d))), ".")
}

// ---- DNS -------------------------------------------------------------------

const (
	dnsTimeout  = 3 * time.Second
	dnsCacheFor = time.Hour
	dnsCacheMax = 10_000 // answers kept; past this the cache starts again
)

// reservedTLDs never receive mail (RFC 2606, RFC 6761 and the private-use
// names people configure).
var reservedTLDs = map[string]bool{"localhost": true, "local": true, "internal": true, "invalid": true, "test": true,
	"example": true, "lan": true, "home": true, "corp": true, "onion": true, "arpa": true}

// roleMailboxes are a domain's or a mail system's upkeep addresses.
var roleMailboxes = map[string]bool{"abuse": true, "postmaster": true, "hostmaster": true, "webmaster": true,
	"noreply": true, "no-reply": true, "donotreply": true, "do-not-reply": true, "mailer-daemon": true, "root": true,
	"nobody": true, "spam": true, "devnull": true}

// bigProviders are the free mail services most people use: real inboxes,
// never refused, and never looked up (their DNS answer does not change).
var bigProviders = map[string]bool{"gmail.com": true, "googlemail.com": true, "outlook.com": true, "hotmail.com": true,
	"live.com": true, "msn.com": true, "yahoo.com": true, "ymail.com": true, "icloud.com": true, "me.com": true,
	"mac.com": true, "aol.com": true, "proton.me": true, "protonmail.com": true, "pm.me": true, "gmx.com": true,
	"gmx.de": true, "gmx.net": true, "mail.com": true, "zoho.com": true, "yandex.com": true, "yandex.ru": true,
	"mail.ru": true, "qq.com": true, "163.com": true, "126.com": true, "web.de": true, "fastmail.com": true}

// ask is one look in DNS. sure is false when DNS could not say (a timeout, a
// server failure): then nobody is refused and nothing is kept.
func (c *Checker) ask(ctx context.Context, domain string) (r *Refusal, sure bool) {
	ctx, cancel := context.WithTimeout(ctx, dnsTimeout)
	defer cancel()
	var dnsErr *net.DNSError
	mx, err := c.dns.LookupMX(ctx, domain)
	switch {
	case err == nil:
		if len(mx) == 1 && strings.TrimSuffix(mx[0].Host, ".") == "" {
			return &Refusal{Reason: NoMail, Domain: domain}, true // a null MX (RFC 7505)
		}
		for _, m := range mx {
			host := cleanDomain(m.Host)
			if c.Listed(host) {
				return &Refusal{Reason: ThrowawayMX, Domain: domain, Detail: host}, true
			}
		}
		return nil, true
	case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
		// No MX: mail goes to the domain's own address, when it has one.
		_, err := c.dns.LookupHost(ctx, domain)
		switch {
		case err == nil:
			return nil, true
		case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
			return &Refusal{Reason: NoMailServer, Domain: domain}, true
		}
	}
	return nil, false
}

// dnsCache keeps DNS answers (a refusal, or nil for a good domain) for an hour.
type dnsCache struct {
	mu    sync.Mutex
	known map[string]dnsAnswer
}

type dnsAnswer struct {
	refusal *Refusal
	until   time.Time
}

func (d *dnsCache) get(domain string, now time.Time) (*Refusal, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	a, ok := d.known[domain]
	if !ok || !now.Before(a.until) {
		return nil, false
	}
	return a.refusal, true
}

func (d *dnsCache) put(domain string, r *Refusal, until time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.known) >= dnsCacheMax {
		d.known = map[string]dnsAnswer{}
	}
	d.known[domain] = dnsAnswer{refusal: r, until: until}
}

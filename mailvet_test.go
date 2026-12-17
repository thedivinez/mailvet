package mailvet

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

func TestNormalizeGivesOneSpellingPerAddress(t *testing.T) {
	for _, in := range []string{"alice@example.com", "Alice@Example.COM", "  alice@example.com ", "ａｌｉｃｅ@ｅｘａｍｐｌｅ.ｃｏｍ", "ALICE@EXAMPLE.COM"} {
		if got, err := Normalize(in); err != nil || got != "alice@example.com" {
			t.Errorf("%q → %q %v", in, got, err)
		}
	}
	// Nothing else is stripped: dots and +tags are a provider's rule.
	for _, in := range []string{"a.lice@example.com", "alice+x@example.com"} {
		if got, _ := Normalize(in); got == "alice@example.com" {
			t.Errorf("%q must not become alice@example.com", in)
		}
	}
	for _, bad := range []string{"", "alice", "@example.com", "alice@", "alice@localhost", "al ice@example.com",
		"alice@@example.com", "alice@example..com", "alice@-example.com", "<alice@example.com>", "alice@example.com\x00",
		"a\"b@example.com", string(make([]byte, 250)) + "@example.com"} {
		if _, err := Normalize(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestCheckAddressWithoutTheNetwork(t *testing.T) {
	c := New(Options{})
	for in, want := range map[string]Reason{
		"x@mailinator.com":       Listed,
		"x@inbox.mailinator.com": Listed, // a subdomain of a listed one
		"x@yopmail.fr":           Listed,
		"x@burnermail.io":        Listed, // mailvet's own
		"abuse@company.com":      RoleMailbox,
		"Postmaster@company.com": RoleMailbox,
		"no-reply@company.com":   RoleMailbox,
		"noreply+x@company.com":  RoleMailbox,
		"x@192.0.2.1":            NotPublic,
		"x@company.c0m":          NotPublic,
		"x@exa_mple.com":         NotPublic,
		"x@company.x":            NotPublic,
	} {
		var r *Refusal
		if err := c.CheckAddress(in); !errors.As(err, &r) || r.Reason != want {
			t.Errorf("%s: %v, want %s", in, err, want)
		}
	}
	for _, good := range []string{"ann@gmail.com", "ann.smith+shop@company.co.za", "admin@company.com", "ann@bücher.de",
		"ann@xn--bcher-kva.de", "ann@example.test", "ann@example.com", "ann@notmailinator-but-close.com"} {
		if err := c.CheckAddress(good); err != nil {
			t.Errorf("%s refused: %v", good, err)
		}
	}
	if err := c.CheckAddress("not an address"); !errors.Is(err, ErrInvalid) {
		t.Errorf("an invalid address: %v", err)
	}
	// The reasons read as the log lines they are.
	for in, text := range map[string]string{
		"x@mailinator.com":  "a listed throwaway domain (mailinator.com)",
		"abuse@company.com": "a role mailbox (abuse@)",
		"x@192.0.2.1":       "not a public domain (192.0.2.1)",
	} {
		if err := c.CheckAddress(in); err == nil || err.Error() != text {
			t.Errorf("%s: %v", in, err)
		}
	}
}

// The built-in list is the community list, whole, plus mailvet's own; none of
// the providers people use is on it.
func TestTheBuiltInListIsWholeAndSparesRealProviders(t *testing.T) {
	c := New(Options{})
	if s := c.Stats(); s.Domains < 10_000 || s.From != "built-in" || !s.TakenAt.IsZero() {
		t.Fatalf("stats: %+v", s)
	}
	for _, real := range []string{"gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "icloud.com", "proton.me",
		"aol.com", "gmx.de", "mail.ru", "qq.com", "21cn.com", "example.com", "com", "co.uk"} {
		if c.Listed(real) {
			t.Errorf("%s is listed", real)
		}
	}
	for _, own := range []string{"33mail.com", "burnermail.io", "tempmail.dev"} {
		if !c.Listed(own) {
			t.Errorf("%s (mailvet's own) is not listed", own)
		}
	}
}

func TestExtraAndAllow(t *testing.T) {
	c := New(Options{Extra: []string{" Sneaky-Inbox.NET ", ""}, Allow: []string{"mailinator.com"}})
	if !c.Listed("sneaky-inbox.net") || !c.Listed("a.sneaky-inbox.net") {
		t.Error("an extra domain is not refused")
	}
	if c.Listed("mailinator.com") || c.CheckAddress("x@mailinator.com") != nil {
		t.Error("an allowed domain is refused")
	}
	if !c.Listed("yopmail.com") {
		t.Error("allowing one domain let another through")
	}
}

// fakeDNS answers from tables; a name in neither is "no such domain".
type fakeDNS struct {
	mu    sync.Mutex
	mx    map[string][]*net.MX
	hosts map[string]bool
	fail  map[string]bool // a server failure: DNS cannot say
	asked int
}

func (f *fakeDNS) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked++
	if f.fail[name] {
		return nil, &net.DNSError{Err: "server misbehaving", Name: name, IsTemporary: true}
	}
	if mx, ok := f.mx[name]; ok {
		return mx, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (f *fakeDNS) LookupHost(_ context.Context, host string) ([]string, error) {
	if f.hosts[host] {
		return []string{"192.0.2.10"}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (f *fakeDNS) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.asked
}

func TestCheckDomainAsksDNS(t *testing.T) {
	dns := &fakeDNS{
		mx: map[string][]*net.MX{
			"company.com":     {{Host: "mx1.company.com.", Pref: 10}, {Host: "mx2.company.com.", Pref: 20}},
			"nomail.com":      {{Host: ".", Pref: 0}},
			"fresh-inbox.xyz": {{Host: "MX.Yopmail.com.", Pref: 10}},
			"burner.io":       {{Host: "in.mail.tm.", Pref: 10}},
		},
		hosts: map[string]bool{"barehost.org": true},
		fail:  map[string]bool{"flaky.net": true},
	}
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	c := New(Options{Resolver: dns, Allow: []string{"partner.org"}})
	c.now = func() time.Time { return now }
	ctx := context.Background()
	for domain, want := range map[string]Reason{
		"company.com":     "",
		"barehost.org":    "", // no MX, but the domain has an address: mail goes there
		"flaky.net":       "", // DNS cannot say: nobody is refused
		"partner.org":     "", // allowed: never asked
		"nomail.com":      NoMail,
		"gone.org":        NoMailServer,
		"fresh-inbox.xyz": ThrowawayMX, // a new domain on a throwaway service's servers
		"burner.io":       ThrowawayMX,
		"example.test":    ReservedTLD,
		"site.local":      ReservedTLD,
	} {
		err := c.CheckDomain(ctx, "ann@"+domain)
		var r *Refusal
		switch {
		case want == "" && err != nil:
			t.Errorf("%s refused: %v", domain, err)
		case want != "" && (!errors.As(err, &r) || r.Reason != want):
			t.Errorf("%s: %v, want %s", domain, err, want)
		}
	}
	if err := c.CheckDomain(ctx, "fresh-inbox.xyz"); err == nil || err.Error() != "mail goes to a throwaway service (fresh-inbox.xyz → mx.yopmail.com)" {
		t.Errorf("the reason: %v", err)
	}
	// The big providers are never asked; answers are kept an hour; a DNS
	// failure is not kept.
	asked := dns.count()
	for _, d := range []string{"gmail.com", "company.com", "fresh-inbox.xyz", "Company.COM"} {
		_ = c.CheckDomain(ctx, d)
	}
	if dns.count() != asked {
		t.Fatalf("asked DNS again %d times", dns.count()-asked)
	}
	_ = c.CheckDomain(ctx, "flaky.net")
	if dns.count() != asked+1 {
		t.Fatal("a failed look must be asked again")
	}
	now = now.Add(dnsCacheFor + time.Second)
	_ = c.CheckDomain(ctx, "company.com")
	if dns.count() != asked+2 {
		t.Fatal("an answer must be asked again after an hour")
	}
	// Without a resolver nothing is asked and nothing refused.
	if err := New(Options{}).CheckDomain(ctx, "gone.org"); err != nil {
		t.Fatalf("off, it refused: %v", err)
	}
}

func TestCheckIsBothChecks(t *testing.T) {
	dns := &fakeDNS{mx: map[string][]*net.MX{"company.com": {{Host: "mx.company.com.", Pref: 10}}}}
	c := New(Options{Resolver: dns})
	ctx := context.Background()
	if err := c.Check(ctx, "Ann@Company.com"); err != nil {
		t.Fatalf("a good address: %v", err)
	}
	if err := c.Check(ctx, "x@mailinator.com"); err == nil || dns.count() != 1 {
		t.Fatalf("a listed address must be refused before DNS is asked (%v, asked %d)", err, dns.count())
	}
	var r *Refusal
	if err := c.Check(ctx, "ann@gone.org"); !errors.As(err, &r) || r.Reason != NoMailServer {
		t.Fatalf("DNS: %v", err)
	}
	if err := c.Check(ctx, "nope"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid: %v", err)
	}
}

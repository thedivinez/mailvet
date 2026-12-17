package mailvet

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// listOf is a list of n made-up throwaway domains, plus the lines given.
func listOf(n int, more ...string) string {
	var b strings.Builder
	b.WriteString("# a list\n")
	for i := range n {
		fmt.Fprintf(&b, "throwaway-%d.example.net\n", i)
	}
	for _, m := range more {
		b.WriteString(m + "\n")
	}
	return b.String()
}

// upstream serves the body set last, with an ETag, and answers 304 to it.
type upstream struct {
	body    atomic.Value // string
	status  atomic.Int32 // 0: 200
	fetches atomic.Int32
}

func (u *upstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u.fetches.Add(1)
	if s := u.status.Load(); s != 0 {
		w.WriteHeader(int(s))
		return
	}
	body := u.body.Load().(string)
	tag := fmt.Sprintf(`"%d"`, len(body))
	if r.Header.Get("If-None-Match") == tag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("ETag", tag)
	_, _ = w.Write([]byte(body))
}

func serve(t *testing.T, body string) (*upstream, string) {
	t.Helper()
	u := &upstream{}
	u.body.Store(body)
	srv := httptest.NewServer(u)
	t.Cleanup(srv.Close)
	return u, srv.URL
}

// A fetched list replaces the built-in one, and mailvet's own and Extra stay;
// an unchanged one (304) changes nothing.
func TestRefreshTakesAGoodList(t *testing.T) {
	builtIn, _ := parseList(builtinList)
	u, url := serve(t, listOf(len(builtIn), "brand-new-throwaway.com", "Mixed-Case.ORG  # a comment"))
	c := New(Options{Source: url, Extra: []string{"mine.example"}})
	if c.Listed("brand-new-throwaway.com") || !c.Listed("mailinator.com") {
		t.Fatal("the built-in list is not the one in use")
	}
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !c.Listed("brand-new-throwaway.com") || !c.Listed("x.mixed-case.org") || c.Listed("mailinator.com") {
		t.Fatal("the fetched list is not the one in use")
	}
	if !c.Listed("mine.example") || !c.Listed("burnermail.io") {
		t.Fatal("Extra and mailvet's own were lost")
	}
	s := c.Stats()
	if s.From != url || s.TakenAt.IsZero() || s.Err != nil || s.Domains != len(builtIn)+2+8 {
		t.Fatalf("stats: %+v", s)
	}
	if err := c.Refresh(context.Background()); err != nil || u.fetches.Load() != 2 || c.Stats().TakenAt != s.TakenAt {
		t.Fatalf("an unchanged list: %v, %d fetches", err, u.fetches.Load())
	}
}

// What a fetched list is checked for: a list that fails stays out, and the
// one in use stays.
func TestRefreshRefusesWhatDoesNotLookLikeTheList(t *testing.T) {
	builtIn, _ := parseList(builtinList)
	n := len(builtIn)
	for name, body := range map[string]string{
		"an HTML page":   "<html>\n<body>rate limited</body>\n</html>\n" + strings.Repeat("<p>oops</p>\n", 50) + listOf(n)[:200],
		"too short":      listOf(999),
		"shrunk by half": listOf(n/2 - 1),
		"doubled":        listOf(2*n + 1),
		"too large":      strings.Repeat("#"+strings.Repeat("x", 1023)+"\n", 8*1024+1),
	} {
		t.Run(name, func(t *testing.T) {
			_, url := serve(t, body)
			c := New(Options{Source: url})
			if err := c.Refresh(context.Background()); err == nil {
				t.Fatal("taken")
			}
			if s := c.Stats(); s.From != "built-in" || s.Err == nil || s.CheckedAt.IsZero() || !c.Listed("mailinator.com") {
				t.Fatalf("the built-in list must stay: %+v", s)
			}
		})
	}
	u, url := serve(t, listOf(n))
	u.status.Store(http.StatusServiceUnavailable)
	if err := New(Options{Source: url}).Refresh(context.Background()); err == nil {
		t.Fatal("a 503 was taken")
	}
}

// Whatever a list says, the big providers, the allowed domains and the public
// suffixes are never refused.
func TestAListCannotRefuseRealProviders(t *testing.T) {
	builtIn, _ := parseList(builtinList)
	_, url := serve(t, listOf(len(builtIn), "gmail.com", "outlook.com", "com", "co.uk", "partner.org"))
	c := New(Options{Source: url, Allow: []string{"partner.org"}})
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"gmail.com", "outlook.com", "example.com", "shop.co.uk", "partner.org"} {
		if c.Listed(d) || c.CheckAddress("ann@"+d) != nil {
			t.Errorf("%s is refused", d)
		}
	}
	if !c.Listed("throwaway-1.example.net") {
		t.Fatal("the rest of the list was not taken")
	}
}

// Start fetches at once and keeps working on the list it has; it stops with
// its context, and a second Start does nothing.
func TestStartRefreshesInTheBackground(t *testing.T) {
	builtIn, _ := parseList(builtinList)
	u, url := serve(t, listOf(len(builtIn), "started-throwaway.com"))
	c := New(Options{Source: url, Every: time.Hour})
	ctx, cancel := context.WithCancel(context.Background())
	c.Start(ctx)
	c.Start(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for !c.Listed("started-throwaway.com") {
		if time.Now().After(deadline) {
			t.Fatal("Start did not fetch the list")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	time.Sleep(50 * time.Millisecond)
	if n := u.fetches.Load(); n != 1 {
		t.Fatalf("%d fetches: a second Start must not start a second loop", n)
	}
}

// The built-in list passes the checks a fetched one must pass: the weekly
// refresh of blocklist.txt runs this.
func TestTheBuiltInListPassesTheChecks(t *testing.T) {
	domains, bad := parseList(builtinList)
	if bad != 0 || len(domains) < minListSize {
		t.Fatalf("%d domains, %d bad lines", len(domains), bad)
	}
	own, bad := parseList(builtinExtra)
	if bad != 0 || len(own) == 0 {
		t.Fatalf("extra.txt: %d domains, %d bad lines", len(own), bad)
	}
	c := New(Options{})
	for _, d := range append(domains, own...) {
		if c.allow[d] || isPublicSuffix(d) {
			t.Errorf("%s is on the built-in list but is never refused", d)
		}
	}
}

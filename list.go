package mailvet

import (
	"bufio"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

// The list: built in, kept fresh by Start.
//
// blocklist.txt is the community list as it stood at the last release (a
// workflow refreshes it weekly); extra.txt is mailvet's own additions. Both are
// one domain per line, '#' starts a comment.
//
// A fetched list is taken only if it still looks like the list: at most 8 MiB,
// at least 1,000 domains, almost every line a domain, and between half and
// twice as many domains as the list in use. Whatever it says, the big free
// providers and Options.Allow are never refused, and neither is a public suffix
// (com, co.uk ...): a list that names one would otherwise refuse a whole
// country's or a whole top level's addresses. A list that fails is logged and
// ignored, and the one in use stays.

//go:embed blocklist.txt
var builtinList string

//go:embed extra.txt
var builtinExtra string

// DefaultSource is the community list's raw file.
const DefaultSource = "https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/main/disposable_email_blocklist.conf"

const (
	defaultEvery = 24 * time.Hour
	retryAfter   = time.Hour // after a failed fetch, the next try comes at most this late
	fetchTimeout = 30 * time.Second
	maxListBytes = 8 << 20
	minListSize  = 1000
)

// Stats is the state of a Checker's list, for health pages and metrics.
type Stats struct {
	Domains   int       // domains refused now (the list, mailvet's own and Extra, less the allowed)
	From      string    // "built-in", or the source of the list in use
	TakenAt   time.Time // when the list in use was fetched (zero: built-in)
	CheckedAt time.Time // the last fetch, whatever came of it
	Err       error     // the last fetch's error, or nil
}

// Stats says which list the Checker uses and how the last fetch went.
func (c *Checker) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stats
}

// Start keeps the list fresh in the background until ctx ends: a fetch at
// once, then every Options.Every (a day, give or take a tenth so a fleet does
// not fetch at the same instant), and an hour after a failed one. Calling it
// again does nothing. The Checker works the whole time, on the list it has.
func (c *Checker) Start(ctx context.Context) {
	if !c.started.CompareAndSwap(false, true) {
		return
	}
	go func() {
		wait := time.Duration(0)
		for {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
			// #nosec G404 -- a jitter on a schedule, not a secret.
			wait = c.every + time.Duration(rand.Int64N(int64(c.every)/5+1)) - c.every/10
			if err := c.Refresh(ctx); err != nil {
				wait = min(c.every, retryAfter)
			}
		}
	}()
}

// Refresh fetches the list now and takes it if it passes the checks above.
// An unchanged list (HTTP 304) is a success that changes nothing. On an error
// the list in use stays. Start calls it on its own schedule; call it yourself
// only to refresh at a time of your choosing.
func (c *Checker) Refresh(ctx context.Context) error {
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	err := c.fetch(ctx)
	c.mu.Lock()
	c.stats.CheckedAt, c.stats.Err = c.now(), err
	c.mu.Unlock()
	if err != nil {
		c.log.Warn("mailvet: the list was not refreshed; the one in use stays", "source", c.source, "err", err)
	}
	return err
}

func (c *Checker) fetch(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.source, nil)
	if err != nil {
		return err
	}
	c.mu.Lock()
	if c.etag != "" {
		req.Header.Set("If-None-Match", c.etag)
	}
	c.mu.Unlock()
	res, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotModified {
		c.log.Debug("mailvet: the list is unchanged", "source", c.source)
		return nil
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("mailvet: %s answered %s", c.source, res.Status)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxListBytes+1))
	if err != nil {
		return err
	}
	if len(body) > maxListBytes {
		return errors.New("mailvet: the list is larger than 8 MiB")
	}
	domains, bad := parseList(string(body))
	c.mu.Lock()
	inUse := len(c.upstream)
	c.mu.Unlock()
	switch {
	case bad > len(domains)/100:
		return fmt.Errorf("mailvet: not a domain list (%d of %d lines are not domains)", bad, bad+len(domains))
	case len(domains) < minListSize:
		return fmt.Errorf("mailvet: the list is too short (%d domains)", len(domains))
	case len(domains) < inUse/2 || len(domains) > inUse*2:
		return fmt.Errorf("mailvet: the list changed too much at once (%d domains, %d in use)", len(domains), inUse)
	}
	added, removed, ignored := c.take(domains, c.source, c.now())
	c.mu.Lock()
	c.etag = res.Header.Get("ETag")
	c.mu.Unlock()
	if len(ignored) > 0 {
		c.log.Warn("mailvet: the list names domains that are never refused; they were left out", "domains", ignored)
	}
	c.log.Info("mailvet: list refreshed", "source", c.source, "domains", len(domains), "added", added, "removed", removed)
	return nil
}

// take makes the set the Checker refuses from an upstream list, adds
// mailvet's own and Extra, leaves out what is never refused, and swaps it in.
// It reports how the upstream list moved, and what it named that was left out.
func (c *Checker) take(upstream []string, from string, at time.Time) (added, removed int, ignored []string) {
	set := make(domainSet, len(upstream)+len(c.extra))
	fresh := make(map[string]struct{}, len(upstream))
	for _, list := range [][]string{upstream, c.extra} {
		for _, d := range list {
			if c.allow[d] || isPublicSuffix(d) {
				ignored = append(ignored, d)
				continue
			}
			set[d] = struct{}{}
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, d := range upstream {
		fresh[d] = struct{}{}
		if _, ok := c.upstream[d]; !ok {
			added++
		}
	}
	removed = len(c.upstream) + added - len(fresh)
	c.upstream = fresh
	c.list.Store(&set)
	c.stats.Domains, c.stats.From, c.stats.TakenAt = len(set), from, at
	return added, removed, ignored
}

// isPublicSuffix: a top level or a registry's suffix (com, co.uk, gov.za), on
// the ICANN part of the public suffix list. Under one live everyone's domains.
func isPublicSuffix(d string) bool {
	ps, icann := publicsuffix.PublicSuffix(d)
	return icann && ps == d
}

// parseList reads one domain per line ('#' comments and blank lines skipped),
// as cleanDomain keeps them; bad counts the lines that are not a domain.
func parseList(text string) (domains []string, bad int) {
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		d := cleanDomain(line)
		switch {
		case d == "":
		case validDomain(d) && publicDomain(d):
			domains = append(domains, d)
		default:
			bad++
		}
	}
	return domains, bad
}

// domainSet is the list in use.
type domainSet map[string]struct{}

// listed reports whether a domain or host is in the set, or under one in it.
func (s *domainSet) listed(d string) bool {
	for d != "" {
		if _, ok := (*s)[d]; ok {
			return true
		}
		_, rest, found := strings.Cut(d, ".")
		if !found {
			break
		}
		d = rest
	}
	return false
}

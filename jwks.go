package seamlessauth

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"sync"
	"time"
)

const (
	// A kid the cached key set does not know triggers at most one refetch per this
	// interval, so a stream of forged kids cannot turn into a stream of fetches.
	jwksRefetchInterval = 30 * time.Second
	// A key set older than this is fetched again, so a key the API retires stops
	// verifying.
	jwksMaxAge = 10 * time.Minute
	// A key set fetched longer ago than this verifies nothing, even while the API
	// cannot be reached: a key the API retired must not outlive it for good.
	jwksStaleLimit = time.Hour
	// With no usable key set, how long a failed fetch holds off the next.
	jwksFailureBackoff = 5 * time.Second
	jwksFetchTimeout   = 5 * time.Second
	maxJWKSBytes       = 256 << 10
)

type jwksCache struct {
	url    string
	client *http.Client
	logf   func(string, ...any)

	// mu guards the fields below and is never held across a fetch, so a slow
	// JWKS endpoint cannot hold up a token whose key is already cached.
	mu          sync.Mutex
	keys        map[string]publishedKey
	fetchedAt   time.Time
	attemptedAt time.Time
	// flight is the fetch in progress, if any.
	flight *jwksFlight
}

// jwksFlight is one fetch. done closes when it ends, after err is set.
type jwksFlight struct {
	done chan struct{}
	err  error
}

// publishedKey is an RSA key from a key set, with the use and alg members it was
// published with, raw so that a member of the wrong type stays visible.
type publishedKey struct {
	pub *rsa.PublicKey
	use json.RawMessage
	alg json.RawMessage
}

func newJWKSCache(url string, client *http.Client, logf func(string, ...any)) *jwksCache {
	return &jwksCache{url: url, client: client, logf: logf}
}

func (c *jwksCache) key(ctx context.Context, kid string) (publishedKey, error) {
	c.mu.Lock()
	now := time.Now()
	age := now.Sub(c.fetchedAt)
	usable := c.keys != nil && age < jwksStaleLimit
	key, known := c.keys[kid]
	known = known && usable
	if known && age < jwksMaxAge {
		c.mu.Unlock()
		return key, nil
	}

	// A cached key is served while a fetch runs, the caller that starts it
	// included; only an unknown kid waits for the fetch.
	f := c.flight
	if f != nil && known {
		c.mu.Unlock()
		return key, nil
	}
	if f == nil {
		backoff := jwksFailureBackoff
		if usable {
			backoff = jwksRefetchInterval
		}
		if !c.attemptedAt.IsZero() && now.Sub(c.attemptedAt) < backoff {
			c.mu.Unlock()
			return c.settle(kid, nil)
		}
		c.attemptedAt = now
		f = &jwksFlight{done: make(chan struct{})}
		c.flight = f
		go c.refresh(ctx, f)
		if known {
			c.mu.Unlock()
			return key, nil
		}
	}
	c.mu.Unlock()

	// Every caller, the one that started the fetch included, takes that one
	// fetch's outcome and stops waiting when its own request ends.
	select {
	case <-f.done:
	case <-ctx.Done():
		return publishedKey{}, ctx.Err()
	}
	return c.settle(kid, f.err)
}

// settle answers from the cache after a fetch, or within the backoff with
// fetchErr nil.
func (c *jwksCache) settle(kid string, fetchErr error) (publishedKey, error) {
	c.mu.Lock()
	hasKeys := c.keys != nil
	usable := hasKeys && time.Since(c.fetchedAt) < jwksStaleLimit
	key, known := c.keys[kid]
	c.mu.Unlock()

	switch {
	case usable && known:
		return key, nil
	case fetchErr != nil && !usable:
		return publishedKey{}, fetchErr
	case hasKeys && !usable:
		return publishedKey{}, errors.New("the cached key set is too old to verify with and could not be refreshed")
	}
	return publishedKey{}, fmt.Errorf("unknown key id %q", kid)
}

// refresh runs one fetch and stores what it brings. It ends the flight
// whatever happens, or every caller waiting on it would wait for good.
func (c *jwksCache) refresh(ctx context.Context, f *jwksFlight) {
	var keys map[string]publishedKey
	err := errors.New("jwks: the fetch did not complete")
	defer func() {
		// This runs on its own goroutine, where a panic would end the process.
		if p := recover(); p != nil {
			err = fmt.Errorf("jwks: the fetch panicked: %v", p)
		}
		c.mu.Lock()
		if err == nil {
			c.keys = keys
			c.fetchedAt = time.Now()
		}
		// The backoff counts from the end of an attempt, so a fetch that runs
		// to its timeout is not followed at once by another.
		c.attemptedAt = time.Now()
		c.flight = nil
		f.err = err
		c.mu.Unlock()
		close(f.done)
		if err != nil {
			// A stale key set keeps verifying while the API cannot be reached,
			// up to jwksStaleLimit, rather than signing every user out.
			c.logf("[seamless-auth] Could not refresh the JWKS (%v).", err)
		}
	}()
	keys, err = c.fetch(ctx)
}

type jwk struct {
	Kty string          `json:"kty"`
	Kid string          `json:"kid"`
	N   string          `json:"n"`
	E   string          `json:"e"`
	Use json.RawMessage `json:"use"`
	Alg json.RawMessage `json:"alg"`
}

// fetch runs detached from the request that asks for it: a failed fetch holds
// off every caller for a while, so one caller going away must not fail it.
func (c *jwksCache) fetch(ctx context.Context) (map[string]publishedKey, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), jwksFetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return nil, err
	}
	res, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("jwks: %w", upstreamError(err))
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks: HTTP %d", res.StatusCode)
	}
	if res.ContentLength > maxJWKSBytes {
		return nil, errors.New("jwks: response too large")
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxJWKSBytes+1))
	if err != nil {
		return nil, fmt.Errorf("jwks: %w", upstreamError(err))
	}
	if len(data) > maxJWKSBytes {
		return nil, errors.New("jwks: response too large")
	}

	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, err
	}

	keys := make(map[string]publishedKey, len(set.Keys))
	for _, k := range set.Keys {
		if k.Kty != "RSA" {
			continue
		}
		n, err := b64.DecodeString(k.N)
		if err != nil {
			continue
		}
		e, err := b64.DecodeString(k.E)
		if err != nil || len(e) > 4 {
			continue
		}
		exponent := 0
		for _, b := range e {
			exponent = exponent<<8 | int(b)
		}
		keys[k.Kid] = publishedKey{
			pub: &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: exponent},
			use: k.Use,
			alg: k.Alg,
		}
	}

	return keys, nil
}

// verifyAuthToken checks a token the auth API signed: RS256 under a key it
// publishes, issued by issuer for audience, and in date.
func (c *jwksCache) verifyAuthToken(ctx context.Context, token, issuer, audience string) (map[string]any, error) {
	// An empty expectation would match a token that omits the claim.
	if issuer == "" || audience == "" {
		return nil, errors.New("no expected issuer or audience")
	}
	parsed, err := parseJWT(token)
	if err != nil {
		return nil, err
	}
	key, err := c.key(ctx, parsed.header.Kid)
	if err != nil {
		return nil, err
	}
	if !jwkMemberIs(key.use, "sig") || !jwkMemberIs(key.alg, "RS256") {
		return nil, errors.New("key is not for RS256 signatures")
	}
	if err := verifyRS256(parsed, key.pub); err != nil {
		return nil, err
	}
	if stringClaim(parsed.claims, "iss") != issuer {
		return nil, errors.New("unexpected issuer")
	}
	if !audienceMatches(parsed.claims, audience) {
		return nil, errors.New("unexpected audience")
	}
	if err := checkTimes(parsed.claims, time.Now()); err != nil {
		return nil, err
	}
	return parsed.claims, nil
}

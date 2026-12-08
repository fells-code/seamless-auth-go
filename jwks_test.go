package seamlessauth

import (
	"context"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const jwksTestIssuer = "https://auth.example.com"

// jwksServer publishes the test key under kid k1 with the given members, and can
// be told to fail or to hold its responses.
type jwksServer struct {
	server  *httptest.Server
	fetches atomic.Int32
	failing atomic.Bool
	mu      sync.Mutex
	members map[string]any
	hold    chan struct{}
}

func newJWKSServer(t *testing.T, members map[string]any) *jwksServer {
	t.Helper()
	s := &jwksServer{members: members}
	s.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.fetches.Add(1)
		s.mu.Lock()
		hold := s.hold
		s.mu.Unlock()
		if hold != nil {
			<-hold
		}
		if s.failing.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		pub := rsaKey(t).PublicKey
		key := map[string]any{
			"kty": "RSA", "kid": "k1",
			"n": b64.EncodeToString(pub.N.Bytes()),
			"e": b64.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		}
		for k, v := range s.members {
			key[k] = v
		}
		writeJSON(w, http.StatusOK, map[string]any{"keys": []any{key}})
	}))
	t.Cleanup(s.server.Close)
	return s
}

func (s *jwksServer) cache() *jwksCache {
	return newJWKSCache(s.server.URL, s.server.Client(), func(string, ...any) {})
}

func jwksTestToken(t *testing.T) string {
	return signRS256(t, map[string]any{"sub": "u1", "iss": jwksTestIssuer, "aud": jwksTestIssuer})
}

func verifyWith(c *jwksCache, token string) error {
	_, err := c.verifyAuthToken(context.Background(), token, jwksTestIssuer, jwksTestIssuer)
	return err
}

// age makes the cached key set look fetched, and last tried, d ago.
func (c *jwksCache) age(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fetchedAt = time.Now().Add(-d)
	c.attemptedAt = c.fetchedAt
}

func TestAKeySetPastTheStaleLimitStopsVerifying(t *testing.T) {
	s := newJWKSServer(t, map[string]any{"use": "sig", "alg": "RS256"})
	cache := s.cache()
	token := jwksTestToken(t)
	if err := verifyWith(cache, token); err != nil {
		t.Fatal(err)
	}
	s.failing.Store(true)

	cache.age(jwksStaleLimit - time.Minute)
	if err := verifyWith(cache, token); err != nil {
		t.Fatalf("a key set inside the stale limit stopped verifying: %v", err)
	}

	cache.age(jwksStaleLimit + time.Second)
	if err := verifyWith(cache, token); err == nil {
		t.Fatal("a key set past the stale limit still verifies while the API is down")
	}
	// Inside the backoff, with no fetch to try, it still refuses.
	if err := verifyWith(cache, token); err == nil {
		t.Fatal("a key set past the stale limit verified inside the backoff")
	}

	s.failing.Store(false)
	cache.mu.Lock()
	cache.attemptedAt = time.Now().Add(-jwksFailureBackoff - time.Second)
	cache.mu.Unlock()
	if err := verifyWith(cache, token); err != nil {
		t.Fatalf("did not recover once the API answered: %v", err)
	}
}

func TestAKnownKeyVerifiesWhileAFetchIsInFlight(t *testing.T) {
	s := newJWKSServer(t, nil)
	cache := s.cache()
	token := jwksTestToken(t)
	if err := verifyWith(cache, token); err != nil {
		t.Fatal(err)
	}

	hold := make(chan struct{})
	var release sync.Once
	t.Cleanup(func() { release.Do(func() { close(hold) }) })
	s.mu.Lock()
	s.hold = hold
	s.mu.Unlock()
	cache.age(jwksRefetchInterval + time.Second)

	unknown := make(chan error, 1)
	go func() {
		_, err := cache.key(context.Background(), "forged")
		unknown <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for s.fetches.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatal("the refetch never started")
		}
		time.Sleep(time.Millisecond)
	}

	verified := make(chan error, 1)
	go func() { verified <- verifyWith(cache, token) }()
	select {
	case err := <-verified:
		if err != nil {
			t.Fatalf("a known key failed while a fetch was in flight: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a known key waited on the fetch in flight")
	}

	release.Do(func() { close(hold) })
	if err := <-unknown; err == nil {
		t.Fatal("found a forged kid")
	}
}

func TestUnknownKidsShareOneFetch(t *testing.T) {
	s := newJWKSServer(t, nil)
	cache := s.cache()
	hold := make(chan struct{})
	s.mu.Lock()
	s.hold = hold
	s.mu.Unlock()

	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := cache.key(context.Background(), "k1")
			errs <- err
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(hold)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := s.fetches.Load(); n != 1 {
		t.Fatalf("%d fetches for one key set", n)
	}
}

func TestAWaiterGivesUpWithItsRequest(t *testing.T) {
	s := newJWKSServer(t, nil)
	cache := s.cache()
	hold := make(chan struct{})
	t.Cleanup(func() { close(hold) })
	s.mu.Lock()
	s.hold = hold
	s.mu.Unlock()

	go func() { _, _ = cache.key(context.Background(), "k1") }()
	deadline := time.Now().Add(5 * time.Second)
	for s.fetches.Load() < 1 {
		if time.Now().After(deadline) {
			t.Fatal("the fetch never started")
		}
		time.Sleep(time.Millisecond)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := cache.key(ctx, "k1"); err == nil {
		t.Fatal("a waiter whose request ended got a key")
	}
}

func TestFirstPartyVerificationChecksTheKeyUseAndAlg(t *testing.T) {
	token := jwksTestToken(t)
	for name, members := range map[string]map[string]any{
		"use enc":         {"use": "enc"},
		"alg RS512":       {"alg": "RS512"},
		"use not string":  {"use": 1},
		"alg not string":  {"alg": []string{"RS256"}},
		"use null":        {"use": nil},
		"sig with RS512":  {"use": "sig", "alg": "RS512"},
		"enc with RS256":  {"use": "enc", "alg": "RS256"},
		"alg none string": {"alg": "none"},
	} {
		t.Run(name, func(t *testing.T) {
			if err := verifyWith(newJWKSServer(t, members).cache(), token); err == nil {
				t.Fatal("verified under a key not published for RS256 signatures")
			}
		})
	}
	for name, members := range map[string]map[string]any{
		"no use or alg": nil,
		"sig and RS256": {"use": "sig", "alg": "RS256"},
		"sig only":      {"use": "sig"},
		"RS256 only":    {"alg": "RS256"},
	} {
		t.Run(name, func(t *testing.T) {
			if err := verifyWith(newJWKSServer(t, members).cache(), token); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestTheCallerThatStartsAFetchGivesUpWithItsRequest(t *testing.T) {
	s := newJWKSServer(t, nil)
	cache := s.cache()
	hold := make(chan struct{})
	t.Cleanup(func() { close(hold) })
	s.mu.Lock()
	s.hold = hold
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	started := time.Now()
	if _, err := cache.key(ctx, "k1"); err == nil {
		t.Fatal("got a key from a fetch that never answered")
	}
	if waited := time.Since(started); waited > time.Second {
		t.Fatalf("waited %v past the request's deadline", waited)
	}
}

func TestTheBackoffCountsFromTheEndOfAFailedFetch(t *testing.T) {
	s := newJWKSServer(t, nil)
	s.failing.Store(true)
	cache := s.cache()
	hold := make(chan struct{})
	s.mu.Lock()
	s.hold = hold
	s.mu.Unlock()

	result := make(chan error, 1)
	go func() {
		_, err := cache.key(context.Background(), "k1")
		result <- err
	}()
	time.Sleep(50 * time.Millisecond)
	ended := time.Now()
	close(hold)
	if err := <-result; err == nil {
		t.Fatal("got a key from a failed fetch")
	}
	cache.mu.Lock()
	attempted := cache.attemptedAt
	cache.mu.Unlock()
	if attempted.Before(ended) {
		t.Fatalf("backoff counts from %v, before the fetch ended at %v", attempted, ended)
	}
}

type panickingTransport struct{}

func (panickingTransport) RoundTrip(*http.Request) (*http.Response, error) { panic("boom") }

func TestAPanickingFetchFailsWithoutCrashing(t *testing.T) {
	cache := newJWKSCache("http://jwks.invalid", &http.Client{Transport: panickingTransport{}}, func(string, ...any) {})
	if _, err := cache.key(context.Background(), "k1"); err == nil {
		t.Fatal("got a key from a fetch that panicked")
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.flight != nil || cache.keys != nil {
		t.Fatal("a panicking fetch left the cache changed")
	}
}

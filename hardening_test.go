package seamlessauth

import (
	"net/http"
	"testing"
	"time"
)

func expiredAccessCookie(t *testing.T, api *fakeAPI) *http.Cookie {
	t.Helper()
	v, err := signHS256(map[string]any{kindClaim: kindAccess, "sub": "u1", "token": apiToken(t, api, "u1", "access")}, testSecret, -time.Minute, "")
	if err != nil {
		t.Fatal(err)
	}
	return &http.Cookie{Name: "seamless-access", Value: v}
}

func TestLogoutSpendsTheRefreshCookieWhenTheAccessCookieIsUnreadable(t *testing.T) {
	for name, access := range map[string]func(*testing.T, *fakeAPI) *http.Cookie{
		"altered": func(*testing.T, *fakeAPI) *http.Cookie { return &http.Cookie{Name: "seamless-access", Value: "a.b.c"} },
		"expired": expiredAccessCookie,
	} {
		t.Run(name, func(t *testing.T) {
			api := newFakeAPI(t)
			api.on("DELETE", "/logout", respond(200, map[string]any{"message": "ok"}))
			refreshingAPI(t, api)
			a := newTestAdapter(t, api)
			refresh := withCookie(signedCookie(t, "seamless-refresh", map[string]any{"sub": "u1", "refreshToken": "refresh-0"}))

			r := do(t, a, "DELETE", "/logout", "", withCookie(access(t, api)), refresh)

			if r.status != http.StatusNoContent {
				t.Fatalf("status %d body %v", r.status, r.body)
			}
			if len(api.callsTo("POST", "/refresh")) != 1 {
				t.Fatal("the refresh cookie was not spent")
			}
			calls := api.callsTo("DELETE", "/logout")
			if len(calls) != 1 || calls[0].header.Get("Authorization") == "" {
				t.Fatalf("logout calls %+v", calls)
			}
			for _, cookie := range []string{"seamless-access", "seamless-ephemeral", "seamless-refresh"} {
				if c := r.cookies[cookie]; c == nil || c.MaxAge >= 0 {
					t.Fatalf("%s not cleared: %+v", cookie, c)
				}
			}
		})
	}
}

func TestLogoutWithAnUnreadableAccessCookieAndAFailedRefreshStillClears(t *testing.T) {
	api := newFakeAPI(t)
	api.on("POST", "/refresh", respond(401, map[string]any{"error": "invalid_refresh_token"}))
	a := newTestAdapter(t, api)

	r := do(t, a, "DELETE", "/logout", "",
		withCookie(&http.Cookie{Name: "seamless-access", Value: "a.b.c"}),
		withCookie(signedCookie(t, "seamless-refresh", map[string]any{"sub": "u1", "refreshToken": "refresh-0"})))

	if r.status != http.StatusUnauthorized {
		t.Fatalf("status %d", r.status)
	}
	for _, cookie := range []string{"seamless-access", "seamless-ephemeral", "seamless-refresh"} {
		if c := r.cookies[cookie]; c == nil || c.MaxAge >= 0 {
			t.Fatalf("%s not cleared", cookie)
		}
	}
	if len(api.callsTo("DELETE", "/logout")) != 0 {
		t.Fatal("logged out upstream without a credential")
	}
}

func TestStreamedBodiesAreNotSniffed(t *testing.T) {
	api := newFakeAPI(t)
	api.on("GET", "/admin/auth-events/export", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("<html><script></script></html>"))
	})

	r := do(t, newTestAdapter(t, api), "GET", "/admin/auth-events/export", "",
		withCookie(signedCookie(t, "seamless-access", map[string]any{"sub": "u1", "token": "t"})))

	if r.status != 200 || r.raw.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("status %d headers %v", r.status, r.raw.Header())
	}
}

func TestAnInvalidUpstreamSessionKeepsTheSilentRefreshCookies(t *testing.T) {
	api := newFakeAPI(t)
	refreshingAPI(t, api)
	api.on("POST", "/organizations/o1/switch", func(w http.ResponseWriter, _ *http.Request) {
		s := session(t, api, "u1")
		s["token"] = "not-a-token"
		writeJSON(w, 200, s)
	})
	a := newTestAdapter(t, api)

	r := do(t, a, "POST", "/organizations/o1/switch", `{}`,
		withCookie(signedCookie(t, "seamless-refresh", map[string]any{"sub": "u1", "refreshToken": "refresh-0"})))

	if r.status != http.StatusBadGateway || r.body["error"] != "invalid_upstream_session" {
		t.Fatalf("status %d body %v", r.status, r.body)
	}
	if len(api.callsTo("POST", "/refresh")) != 1 {
		t.Fatal("no silent refresh")
	}
	for _, cookie := range []string{"seamless-access", "seamless-refresh"} {
		if c := r.cookies[cookie]; c == nil || c.MaxAge <= 0 {
			t.Fatalf("%s from the silent refresh was dropped: %+v", cookie, c)
		}
	}
}

func TestLogoutDropsTheRotationItKeptForOtherTabs(t *testing.T) {
	api := newFakeAPI(t)
	api.on("DELETE", "/logout", respond(200, map[string]any{"message": "ok"}))
	refreshes := refreshingAPI(t, api)
	a := newTestAdapter(t, api)
	refresh := withCookie(signedCookie(t, "seamless-refresh", map[string]any{"sub": "u1", "refreshToken": "refresh-0"}))

	if r := do(t, a, "DELETE", "/logout", "", withCookie(&http.Cookie{Name: "seamless-access", Value: "a.b.c"}), refresh); r.status != http.StatusNoContent {
		t.Fatalf("logout status %d", r.status)
	}

	// Another tab replays the same refresh cookie just after the logout.
	r := do(t, a, "POST", "/refresh", "", refresh)
	if refreshes.Load() != 2 {
		t.Fatalf("the replay was answered from the rotation logout spent (%d refreshes, status %d)", refreshes.Load(), r.status)
	}
}

package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// cookieNamed returns the Set-Cookie a response carries under name, or nil.
func cookieNamed(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// TestSecureCookiesUseHostPrefix verifies an HTTPS deployment names its
// cookies with the __Host- prefix, which browsers only accept from this exact
// host over HTTPS: a sibling subdomain or a plain-HTTP attacker cannot plant
// a session or CSRF cookie. The names used before the prefix are not honoured.
func TestSecureCookiesUseHostPrefix(t *testing.T) {
	h := newHarness(t)
	h.cfg.Server.CookieSecure = true
	handler := h.s.Handler()
	anna, _ := h.account("anna", "admin", "")

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest("GET", "/admin/login", nil))
	csrf := cookieNamed(rec, "__Host-mp_csrf")
	if csrf == nil || !csrf.Secure || csrf.Path != "/" || csrf.Domain != "" {
		t.Fatalf("sign-in page cookies: %v", rec.Result().Cookies())
	}

	tok, err := h.s.Sessions.Create(context.Background(), anna.ID, "", "", true)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]int{"__Host-mp_session": http.StatusOK, "mp_session": http.StatusFound} {
		req := httptest.NewRequest("GET", "/admin/account", nil)
		req.AddCookie(&http.Cookie{Name: name, Value: tok})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("request with cookie %s: status %d, want %d", name, rec.Code, want)
		}
	}

	req := httptest.NewRequest("POST", "/admin/logout", nil)
	req.AddCookie(&http.Cookie{Name: "__Host-mp_session", Value: tok})
	sess, _, err := h.s.Sessions.Lookup(context.Background(), tok)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-CSRF-Token", sess.CSRF)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	cleared := cookieNamed(rec, "__Host-mp_session")
	if cleared == nil || cleared.MaxAge >= 0 || !cleared.Secure || cleared.Path != "/" {
		t.Fatalf("sign-out cookies: %v", rec.Result().Cookies())
	}
}

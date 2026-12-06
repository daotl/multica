package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestOIDCFlowCookieRoundTrip(t *testing.T) {
	t.Setenv("FRONTEND_ORIGIN", "https://app.example.com")
	flow, err := NewOIDCFlow("next:/invite/123", "pkce-verifier")
	if err != nil {
		t.Fatalf("NewOIDCFlow: %v", err)
	}
	w := httptest.NewRecorder()
	if err := SetOIDCFlowCookie(w, flow); err != nil {
		t.Fatalf("SetOIDCFlowCookie: %v", err)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("cookies: want 1, got %d", len(cookies))
	}
	if !cookies[0].HttpOnly || !cookies[0].Secure {
		t.Fatalf("OIDC flow cookie must be HttpOnly and Secure: %#v", cookies[0])
	}
	if _, err := jwt.Parse(cookies[0].Value, func(*jwt.Token) (any, error) { return JWTSecret(), nil }); err == nil {
		t.Fatal("flow cookie must not verify under the session signing key")
	}
	req := httptest.NewRequest(http.MethodPost, "/auth/oidc", nil)
	req.AddCookie(cookies[0])
	got, err := ReadOIDCFlowCookie(req, flow.State)
	if err != nil {
		t.Fatalf("ReadOIDCFlowCookie: %v", err)
	}
	if got.State != flow.State || got.Nonce != flow.Nonce || got.CodeVerifier != flow.CodeVerifier || got.AppState != flow.AppState {
		t.Fatalf("flow round trip mismatch: got %#v, want %#v", got, flow)
	}
}

func TestOIDCFlowCookiesKeepConcurrentAttemptsSeparate(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/auth/oidc", nil)
	var states []string
	for _, appState := range []string{"next:/first", "next:/second"} {
		flow, err := NewOIDCFlow(appState, "pkce-verifier")
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		if err := SetOIDCFlowCookie(w, flow); err != nil {
			t.Fatal(err)
		}
		req.AddCookie(w.Result().Cookies()[0])
		states = append(states, flow.State)
	}
	for i, want := range []string{"next:/first", "next:/second"} {
		flow, err := ReadOIDCFlowCookie(req, states[i])
		if err != nil || flow.AppState != want {
			t.Fatalf("flow %d: %v", i, err)
		}
	}
	w := httptest.NewRecorder()
	ClearOIDCFlowCookie(w, states[0])
	if cookies := w.Result().Cookies(); len(cookies) != 1 || cookies[0].Name != oidcFlowCookieName(states[0]) || cookies[0].MaxAge != -1 {
		t.Fatal("clearing one attempt must not remove the other")
	}
}

func TestOIDCFlowCookieRejectsTampering(t *testing.T) {
	flow, err := NewOIDCFlow("", "pkce-verifier")
	if err != nil {
		t.Fatalf("NewOIDCFlow: %v", err)
	}
	w := httptest.NewRecorder()
	if err := SetOIDCFlowCookie(w, flow); err != nil {
		t.Fatalf("SetOIDCFlowCookie: %v", err)
	}
	cookie := w.Result().Cookies()[0]
	cookie.Value += "tampered"
	req := httptest.NewRequest(http.MethodPost, "/auth/oidc", nil)
	req.AddCookie(cookie)
	if _, err := ReadOIDCFlowCookie(req, flow.State); err == nil {
		t.Fatal("ReadOIDCFlowCookie accepted a tampered cookie")
	}
}

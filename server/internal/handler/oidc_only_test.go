package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestOIDCOnlyRejectsLegacyLogin(t *testing.T) {
	t.Setenv("OIDC_ONLY", "true")
	var h *Handler
	for _, f := range []http.HandlerFunc{h.SendCode, h.VerifyCode, h.GoogleLogin} {
		w := httptest.NewRecorder()
		f(w, httptest.NewRequest("POST", "/", nil))
		if w.Code != http.StatusForbidden {
			t.Fatalf("unexpected status %d", w.Code)
		}
	}
	t.Setenv("OIDC_ONLY", "")
	if rejectNonOIDCLogin(httptest.NewRecorder()) {
		t.Fatal("default must allow existing login methods")
	}
}

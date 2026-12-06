package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	OIDCFlowCookiePrefix = "multica_oidc_flow_"
	oidcFlowAudience     = "multica-oidc-flow"
	oidcFlowTTL          = 10 * time.Minute
)

var ErrInvalidOIDCFlow = errors.New("invalid or expired OIDC flow")

type OIDCFlow struct {
	State        string `json:"state"`
	Nonce        string `json:"nonce"`
	CodeVerifier string `json:"code_verifier"`
	AppState     string `json:"app_state,omitempty"`
	jwt.RegisteredClaims
}

func NewOIDCFlow(appState, codeVerifier string) (OIDCFlow, error) {
	state, err := randomURLToken(32)
	if err != nil {
		return OIDCFlow{}, err
	}
	nonce, err := randomURLToken(32)
	if err != nil {
		return OIDCFlow{}, err
	}
	now := time.Now()
	return OIDCFlow{
		State:        "oidc." + state,
		Nonce:        nonce,
		CodeVerifier: codeVerifier,
		AppState:     appState,
		RegisteredClaims: jwt.RegisteredClaims{
			Audience:  jwt.ClaimStrings{oidcFlowAudience},
			Subject:   "oidc-flow",
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(oidcFlowTTL)),
		},
	}, nil
}

// A pre-login credential must never verify as an application session.
func oidcFlowSigningKey() []byte {
	mac := hmac.New(sha256.New, JWTSecret())
	mac.Write([]byte("multica:oidc-flow:v1"))
	return mac.Sum(nil)
}

// Each attempt gets its own cookie; finishing one tab cannot cancel another.
func oidcFlowCookieName(state string) string {
	id, ok := strings.CutPrefix(state, "oidc.")
	if !ok || len(id) != base64.RawURLEncoding.EncodedLen(32) {
		return ""
	}
	if _, err := base64.RawURLEncoding.Strict().DecodeString(id); err != nil {
		return ""
	}
	return OIDCFlowCookiePrefix + id
}

func SetOIDCFlowCookie(w http.ResponseWriter, flow OIDCFlow) error {
	name := oidcFlowCookieName(flow.State)
	if name == "" {
		return ErrInvalidOIDCFlow
	}
	value, err := jwt.NewWithClaims(jwt.SigningMethodHS256, flow).SignedString(oidcFlowSigningKey())
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/auth/oidc",
		Domain:   cookieDomain(),
		MaxAge:   int(oidcFlowTTL.Seconds()),
		Expires:  time.Now().Add(oidcFlowTTL),
		HttpOnly: true,
		Secure:   isSecureCookie(),
		SameSite: http.SameSiteLaxMode,
	})
	return nil
}

func ReadOIDCFlowCookie(r *http.Request, state string) (OIDCFlow, error) {
	name := oidcFlowCookieName(state)
	if name == "" {
		return OIDCFlow{}, ErrInvalidOIDCFlow
	}
	cookie, err := r.Cookie(name)
	if err != nil {
		return OIDCFlow{}, ErrInvalidOIDCFlow
	}
	claims := OIDCFlow{}
	token, err := jwt.ParseWithClaims(cookie.Value, &claims, func(token *jwt.Token) (any, error) {
		return oidcFlowSigningKey(), nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), jwt.WithAudience(oidcFlowAudience), jwt.WithExpirationRequired())
	if err != nil || !token.Valid || claims.State != state || claims.Nonce == "" || claims.CodeVerifier == "" {
		return OIDCFlow{}, ErrInvalidOIDCFlow
	}
	return claims, nil
}

func ClearOIDCFlowCookie(w http.ResponseWriter, state string) {
	name := oidcFlowCookieName(state)
	if name == "" {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/auth/oidc",
		Domain:   cookieDomain(),
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		Secure:   isSecureCookie(),
		SameSite: http.SameSiteLaxMode,
	})
}

func randomURLToken(size int) (string, error) {
	b := make([]byte, size)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

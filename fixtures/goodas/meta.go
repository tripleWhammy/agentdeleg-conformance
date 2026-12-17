package goodas

import (
	"net/http"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/jwtutil"
)

// Client authentication methods the token, introspection and revocation endpoints accept.
var authMethods = []string{"client_secret_basic", "client_secret_post"}

// serveJWKS is GET PathJWKS: the JWK Set of the server's one public key.
func (s *Server) serveJWKS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		getOnly(w)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.jwks)
}

// serveMetadata is GET PathMetadata: the RFC 8414 authorization server metadata.
func (s *Server) serveMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		getOnly(w)
		return
	}
	iss := s.opts.Issuer
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                iss,
		"token_endpoint":                        iss + PathToken,
		"jwks_uri":                              iss + PathJWKS,
		"introspection_endpoint":                iss + PathIntrospect,
		"revocation_endpoint":                   iss + PathRevoke,
		"grant_types_supported":                 []string{grantPassword, grantClientCredentials, grantTokenExchange},
		"token_endpoint_auth_methods_supported": authMethods,
	})
}

// getOnly answers a request to a GET-only path with any other method.
func getOnly(w http.ResponseWriter) {
	w.Header().Set("Allow", http.MethodGet)
	writeJSON(w, http.StatusMethodNotAllowed, map[string]string{
		"error": errInvalidRequest, "error_description": "only GET is allowed",
	})
}

// tokenForm runs the part introspection and revocation share: the token endpoint's steps 1 to 4,
// then a non-empty token parameter.
func (s *Server) tokenForm(r *http.Request) (string, *Client, *oauthError) {
	f, c, e := s.authenticatedForm(r)
	if e != nil {
		return "", nil, e
	}
	tok := f.get("token")
	if tok == "" {
		return "", nil, badRequest(errInvalidRequest, "token is missing")
	}
	return tok, c, nil
}

// introspectedClaims are the claims introspection copies from an active token, when present.
var introspectedClaims = []string{"iss", "sub", "aud", "client_id", "exp", "iat", "jti", "scope", "act"}

// serveIntrospect is POST PathIntrospect (RFC 7662). It never says why a token is inactive.
func (s *Server) serveIntrospect(w http.ResponseWriter, r *http.Request) {
	tok, _, e := s.tokenForm(r)
	if e != nil {
		writeError(w, e)
		return
	}
	claims, err := jwtutil.Verify(tok, s.publicKeys())
	if err != nil || expired(claims, s.now()) || s.revoked(stringClaim(claims, "jti")) {
		writeJSON(w, http.StatusOK, map[string]any{"active": false})
		return
	}
	body := map[string]any{"active": true, "token_type": "Bearer"}
	for _, name := range introspectedClaims {
		if v, ok := claims[name]; ok {
			body[name] = v
		}
	}
	writeJSON(w, http.StatusOK, body)
}

// serveRevoke is POST PathRevoke (RFC 7009). After the common part the answer is always 200: only
// a token this server signed for the calling client is revoked, anything else changes nothing.
func (s *Server) serveRevoke(w http.ResponseWriter, r *http.Request) {
	tok, c, e := s.tokenForm(r)
	if e != nil {
		writeError(w, e)
		return
	}
	if claims, err := jwtutil.Verify(tok, s.publicKeys()); err == nil && stringClaim(claims, "client_id") == c.ID {
		if jti := stringClaim(claims, "jti"); jti != "" {
			s.revokedMu.Lock()
			s.revokedJTI[jti] = struct{}{}
			s.revokedMu.Unlock()
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

// revoked reports whether the token with this jti has been revoked. The token endpoint calls it in
// steps 5 and 6 unless MutIgnoreRevocation is on; introspection always calls it.
func (s *Server) revoked(jti string) bool {
	if jti == "" {
		return false
	}
	s.revokedMu.Lock()
	defer s.revokedMu.Unlock()
	_, ok := s.revokedJTI[jti]
	return ok
}

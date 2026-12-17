package goodas

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// maxBody caps a form body; a larger one is refused with 413.
const maxBody = 32 << 10

// OAuth error codes.
const (
	errInvalidRequest       = "invalid_request"
	errInvalidClient        = "invalid_client"
	errInvalidGrant         = "invalid_grant"
	errUnsupportedGrantType = "unsupported_grant_type"
	errInvalidScope         = "invalid_scope"
	errInvalidTarget        = "invalid_target"
)

// oauthError is an error response: an HTTP status, an RFC 6749 error code and a description.
type oauthError struct {
	status int
	code   string
	desc   string
}

func badRequest(code, desc string) *oauthError {
	return &oauthError{status: http.StatusBadRequest, code: code, desc: desc}
}

// writeJSON writes v as a JSON response that no cache may store.
func writeJSON(w http.ResponseWriter, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		status = http.StatusInternalServerError
		body = []byte(`{"error":"server_error","error_description":"cannot encode the response"}`)
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// writeError writes e in the RFC 6749 section 5.2 shape.
func writeError(w http.ResponseWriter, e *oauthError) {
	if e.status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="goodas"`)
	}
	if e.status == http.StatusMethodNotAllowed {
		w.Header().Set("Allow", http.MethodPost)
	}
	writeJSON(w, e.status, map[string]string{"error": e.code, "error_description": e.desc})
}

// form is a parsed request body in which a present but empty parameter counts as missing.
type form url.Values

// get returns the first non-empty value of name, or "".
func (f form) get(name string) string {
	for _, v := range f[name] {
		if v != "" {
			return v
		}
	}
	return ""
}

// all returns every non-empty value of name, in request order.
func (f form) all(name string) []string {
	var out []string
	for _, v := range f[name] {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

// authenticatedForm runs the steps every POST endpoint shares, in order: the method, the body
// size, the form syntax and client authentication. On success it returns the form and the client.
func (s *Server) authenticatedForm(r *http.Request) (form, *Client, *oauthError) {
	if r.Method != http.MethodPost {
		return nil, nil, &oauthError{status: http.StatusMethodNotAllowed, code: errInvalidRequest, desc: "only POST is allowed"}
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		return nil, nil, badRequest(errInvalidRequest, "the request body could not be read")
	}
	if len(body) > maxBody {
		return nil, nil, &oauthError{status: http.StatusRequestEntityTooLarge, code: errInvalidRequest, desc: "the request body is larger than 32 KiB"}
	}
	values, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, nil, badRequest(errInvalidRequest, "the request body is not a valid form")
	}
	f := form(values)
	c := s.authenticate(r, f)
	if c == nil {
		return nil, nil, &oauthError{status: http.StatusUnauthorized, code: errInvalidClient, desc: "client authentication failed"}
	}
	return f, c, nil
}

// authenticate returns the client the request authenticates as, or nil. With a Basic
// Authorization header only the header counts (RFC 6749 section 2.3.1); otherwise client_id and
// client_secret come from the form.
func (s *Server) authenticate(r *http.Request, f form) *Client {
	var id, secret string
	scheme, cred, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if strings.EqualFold(scheme, "Basic") {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cred))
		if err != nil {
			return nil
		}
		rawID, rawSecret, ok := strings.Cut(string(raw), ":")
		if !ok {
			return nil
		}
		if id, err = url.QueryUnescape(rawID); err != nil {
			return nil
		}
		if secret, err = url.QueryUnescape(rawSecret); err != nil {
			return nil
		}
	} else {
		id, secret = f.get("client_id"), f.get("client_secret")
	}
	c, ok := s.clients[id]
	if !ok || secret == "" || c.Secret == "" || !equalSecret(secret, c.Secret) {
		return nil
	}
	return c
}

// equalSecret compares two secrets in time independent of where they differ.
func equalSecret(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

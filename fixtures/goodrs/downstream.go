package goodrs

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const (
	grantTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	typeAccessToken    = "urn:ietf:params:oauth:token-type:access_token"

	// maxResponseBytes caps every response body the server reads.
	maxResponseBytes = 1 << 20
)

// callDownstream exchanges the incoming token for one meant for Downstream.Audience and calls
// Downstream.URL + "/echo" with it. The incoming token goes to the token endpoint only.
func (s *Server) callDownstream(r *http.Request, incoming string) error {
	d := s.opts.Downstream
	exchanged, err := s.exchange(r, d, incoming)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, d.URL+"/echo", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+exchanged)
	res, err := s.client.Do(req)
	if err != nil {
		return err
	}
	if _, err := readCapped(res); err != nil {
		return err
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return fmt.Errorf("goodrs: downstream answered %d", res.StatusCode)
	}
	return nil
}

// exchange runs the RFC 8693 token exchange as this server's own client.
func (s *Server) exchange(r *http.Request, d *Downstream, incoming string) (string, error) {
	form := url.Values{
		"grant_type":         {grantTokenExchange},
		"subject_token":      {incoming},
		"subject_token_type": {typeAccessToken},
		"audience":           {d.Audience},
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, d.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	// RFC 6749 section 2.3.1: the client id and secret are form-urlencoded before Basic encoding.
	req.SetBasicAuth(url.QueryEscape(d.ClientID), url.QueryEscape(d.ClientSecret))
	res, err := s.client.Do(req)
	if err != nil {
		return "", err
	}
	data, err := readCapped(res)
	if err != nil {
		return "", err
	}
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("goodrs: token exchange answered %d", res.StatusCode)
	}
	var answer struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(data, &answer); err != nil {
		return "", fmt.Errorf("goodrs: token exchange answer: %w", err)
	}
	if answer.AccessToken == "" {
		return "", errors.New("goodrs: token exchange answer has no access_token")
	}
	return answer.AccessToken, nil
}

// readCapped reads and closes the body of res; more than maxResponseBytes is an error.
func readCapped(res *http.Response) ([]byte, error) {
	defer res.Body.Close() //nolint:errcheck // a plain defer, so bodyclose can see it
	data, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxResponseBytes {
		return nil, fmt.Errorf("goodrs: response larger than %d bytes", maxResponseBytes)
	}
	return data, nil
}

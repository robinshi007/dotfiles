// Package strict implements the bounded response policy for the pinned trial.
package strict

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const maxResponseBytes = 32 * 1024

// DirectHeadersOK rejects upgrade and proxy identity metadata in the direct
// HTTP/1 trial. Header.Get can't distinguish absence from empty and reads
// only the first value; iterating also covers noncanonical map keys.
func DirectHeadersOK(headers http.Header) bool {
	for key, values := range headers {
		name := strings.ToLower(key)
		switch name {
		case "upgrade", "http2-settings", "forwarded", "x-real-ip",
			"client-ip", "x-client-ip", "x-cluster-client-ip", "true-client-ip",
			"cf-connecting-ip", "cf-connecting-ipv6", "x-envoy-external-address",
			"x-original-forwarded-for", "x-crowdsec-appsec-ip":
			return false
		case "connection":
			for _, value := range values {
				for token := range strings.SplitSeq(value, ",") {
					switch strings.ToLower(strings.Trim(token, " \t")) {
					case "upgrade", "http2-settings":
						return false
					}
				}
			}
		default:
			if strings.HasPrefix(name, "x-forwarded-") || strings.HasPrefix(name, "sec-websocket-") {
				return false
			}
		}
	}
	return true
}

// LocalEndpoint deliberately excludes DNS, userinfo, alternate schemes and
// paths. The operator must still ensure this port belongs to AppSec.
func LocalEndpoint(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() != "127.0.0.1" {
		return false
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	return err == nil && port > 0 && raw == "http://127.0.0.1:"+u.Port()+"/"
}

// Client uses neither a proxy nor redirects, and bounds the whole exchange.
func Client(timeout time.Duration) *http.Client {
	if timeout <= 0 || timeout > 2*time.Second {
		timeout = 2 * time.Second
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DisableCompression:     true,
			MaxResponseHeaderBytes: maxResponseBytes,
			MaxIdleConns:           32,
			MaxIdleConnsPerHost:    16,
			IdleConnTimeout:        30 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Status returns 200 only for the explicit documented allow envelope, 403
// for a known denial, and 503 otherwise. No AppSec reply is relayed.
func Status(client *http.Client, req *http.Request) int {
	resp, err := client.Do(req)
	if err != nil {
		return http.StatusServiceUnavailable
	}
	defer func() { _ = resp.Body.Close() }()
	if req.Context().Err() != nil ||
		(resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusForbidden) ||
		len(resp.Header.Values("Content-Encoding")) != 0 || resp.ContentLength > maxResponseBytes {
		return http.StatusServiceUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || req.Context().Err() != nil || len(raw) > maxResponseBytes || !utf8.Valid(raw) {
		return http.StatusServiceUnavailable
	}
	return envelope(resp.StatusCode, raw)
}

func envelope(status int, body []byte) int {
	invalid := http.StatusServiceUnavailable
	d := json.NewDecoder(bytes.NewReader(body))
	if opening, err := d.Token(); err != nil || opening != json.Delim('{') {
		return invalid
	}
	fields := make(map[string]bool)
	var action string
	var userStatus *int
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return invalid
		}
		name := key.(string) // Decoder returns only strings for object keys.
		if fields[name] {
			return invalid
		}
		fields[name] = true
		switch name {
		case "action":
			err = d.Decode(&action)
		case "http_status":
			err = d.Decode(&userStatus)
			if userStatus == nil {
				return invalid
			}
		case "user_body_content":
			var ignored *string
			err = d.Decode(&ignored)
			if ignored == nil {
				return invalid
			}
		case "user_cookies":
			var ignored []string
			err = d.Decode(&ignored)
			if ignored == nil {
				return invalid
			}
		case "user_headers":
			var ignored map[string][]string
			err = d.Decode(&ignored)
			if ignored == nil {
				return invalid
			}
		default:
			return invalid
		}
		if err != nil {
			return invalid
		}
	}
	if end, err := d.Token(); err != nil || end != json.Delim('}') {
		return invalid
	}
	if _, err := d.Token(); err != io.EOF {
		return invalid
	}

	hasChallenge := fields["user_body_content"] || fields["user_cookies"] || fields["user_headers"]
	if status == http.StatusOK && action == "allow" && !hasChallenge &&
		(userStatus == nil || *userStatus == http.StatusOK) {
		return http.StatusOK
	}
	if status == http.StatusForbidden {
		switch action {
		case "ban", "captcha":
			if !hasChallenge && userStatus != nil && *userStatus == http.StatusForbidden {
				return http.StatusForbidden
			}
		case "challenge":
			if userStatus == nil || (*userStatus >= 200 && *userStatus <= 599) {
				return http.StatusForbidden
			}
		}
	}
	return invalid
}

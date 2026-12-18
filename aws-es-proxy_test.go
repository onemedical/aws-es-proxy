package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const (
	testAccessKey    = "AKIDEXAMPLE"
	testSecretKey    = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
	testSessionToken = "test-session-token"
)

func TestParseEndpoint(t *testing.T) {
	tests := []struct {
		name      string
		endpoint  string
		nosign    bool
		scheme    string
		host      string
		region    string
		service   string
		expectErr bool
	}{
		{name: "public es domain", endpoint: "https://search-logs-abc123.us-east-1.es.amazonaws.com",
			scheme: "https", host: "search-logs-abc123.us-east-1.es.amazonaws.com", region: "us-east-1", service: "es"},
		{name: "vpc es domain", endpoint: "https://vpc-logs-abc123.us-west-2.es.amazonaws.com",
			scheme: "https", host: "vpc-logs-abc123.us-west-2.es.amazonaws.com", region: "us-west-2", service: "es"},
		{name: "opensearch serverless", endpoint: "https://abc123.eu-west-1.aoss.amazonaws.com",
			scheme: "https", host: "abc123.eu-west-1.aoss.amazonaws.com", region: "eu-west-1", service: "aoss"},
		{name: "china partition", endpoint: "https://search-logs-abc123.cn-north-1.es.amazonaws.com.cn",
			scheme: "https", host: "search-logs-abc123.cn-north-1.es.amazonaws.com.cn", region: "cn-north-1", service: "es"},
		{name: "govcloud", endpoint: "https://search-logs-abc123.us-gov-west-1.es.amazonaws.com",
			scheme: "https", host: "search-logs-abc123.us-gov-west-1.es.amazonaws.com", region: "us-gov-west-1", service: "es"},
		{name: "non-aws endpoint is not signed for a region", endpoint: "http://es.internal.example.com:9200",
			scheme: "http", host: "es.internal.example.com:9200"},
		{name: "unknown scheme falls back to http", endpoint: "ftp://search-logs-abc123.us-east-1.es.amazonaws.com",
			scheme: "http", host: "search-logs-abc123.us-east-1.es.amazonaws.com", region: "us-east-1", service: "es"},
		{name: "unsigned single-label host", endpoint: "http://localhost:9200", nosign: true,
			scheme: "http", host: "localhost:9200"},
		{name: "missing scheme is rejected", endpoint: "search-logs-abc123.us-east-1.es.amazonaws.com", expectErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := &proxy{endpoint: tc.endpoint, nosignreq: tc.nosign}
			err := p.parseEndpoint()
			if tc.expectErr {
				if err == nil {
					t.Fatalf("expected an error for %q", tc.endpoint)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseEndpoint(%q): %v", tc.endpoint, err)
			}
			if p.scheme != tc.scheme || p.host != tc.host || p.region != tc.region || p.service != tc.service {
				t.Errorf("got scheme=%q host=%q region=%q service=%q, want scheme=%q host=%q region=%q service=%q",
					p.scheme, p.host, p.region, p.service, tc.scheme, tc.host, tc.region, tc.service)
			}
		})
	}
}

func TestProxySignsAndForwardsRequests(t *testing.T) {
	setStaticEnvCredentials(t, testAccessKey, testSecretKey, testSessionToken)

	tests := []struct {
		name   string
		method string
		target string
		body   string
	}{
		{name: "search with body", method: http.MethodPost, target: "/logs-2026.12.18/_search?size=1",
			body: `{"query":{"match_all":{}}}`},
		{name: "node stats with comma path", method: http.MethodGet, target: "/_nodes/stats/indices,os,jvm"},
		{name: "wildcard index stats", method: http.MethodGet, target: "/logs-*/_stats?level=indices&filter_path=a,b"},
		{name: "cluster health", method: http.MethodGet, target: "/_cluster/health?level=indices"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			backend := newRecordingBackend(t, http.StatusCreated)
			p := newTestProxy(t, backend.URL)

			req := httptest.NewRequest(tc.method, tc.target, strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			p.ServeHTTP(rec, req)

			if rec.Code != http.StatusCreated {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusCreated)
			}
			if got := rec.Body.String(); got != "backend-ok" {
				t.Errorf("client body = %q, want %q", got, "backend-ok")
			}
			if got := rec.Header().Get("X-Backend"); got != "yes" {
				t.Errorf("X-Backend header = %q, want %q", got, "yes")
			}
			if got := rec.Header().Get("Authorization"); got != "" {
				t.Errorf("backend Authorization header leaked to client: %q", got)
			}

			got := backend.last(t)
			wantURL, _ := url.Parse(tc.target)
			if got.method != tc.method {
				t.Errorf("backend method = %q, want %q", got.method, tc.method)
			}
			if got.path != wantURL.Path {
				t.Errorf("backend path = %q, want %q", got.path, wantURL.Path)
			}
			if gotQ, wantQ := got.query.Encode(), wantURL.Query().Encode(); gotQ != wantQ {
				t.Errorf("backend query = %q, want %q", gotQ, wantQ)
			}
			if string(got.body) != tc.body {
				t.Errorf("backend body = %q, want %q", got.body, tc.body)
			}
			if ct := got.header.Get("Content-Type"); ct != "application/json" {
				t.Errorf("backend Content-Type = %q, want application/json", ct)
			}
			if tok := got.header.Get("X-Amz-Security-Token"); tok != testSessionToken {
				t.Errorf("X-Amz-Security-Token = %q, want %q", tok, testSessionToken)
			}
			assertValidSigV4(t, got, testAccessKey, testSecretKey, "us-east-1", "es")
		})
	}
}

func TestProxyReusesCredentialsBetweenRequests(t *testing.T) {
	setStaticEnvCredentials(t, testAccessKey, testSecretKey, "")
	backend := newRecordingBackend(t, http.StatusOK)
	p := newTestProxy(t, backend.URL)

	serve(p, http.MethodGet, "/_cluster/health")
	setStaticEnvCredentials(t, "AKIDROTATED", "rotated-secret", "")
	serve(p, http.MethodGet, "/_cluster/health")

	assertValidSigV4(t, backend.last(t), testAccessKey, testSecretKey, "us-east-1", "es")
}

func TestProxyRefreshesCredentialsAfter403(t *testing.T) {
	setStaticEnvCredentials(t, testAccessKey, testSecretKey, "")
	backend := newRecordingBackend(t, http.StatusForbidden)
	p := newTestProxy(t, backend.URL)

	rec := serve(p, http.MethodGet, "/_cluster/health")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}

	setStaticEnvCredentials(t, "AKIDROTATED", "rotated-secret", "")
	backend.setStatus(http.StatusOK)
	serve(p, http.MethodGet, "/_cluster/health")

	assertValidSigV4(t, backend.last(t), "AKIDROTATED", "rotated-secret", "us-east-1", "es")
}

func TestProxyWithoutSigningForwardsClientAuthorization(t *testing.T) {
	backend := newRecordingBackend(t, http.StatusOK)
	p := newProxy(backend.URL, false, false, false, true, 5, false, "", "", "", false, "")
	if err := p.parseEndpoint(); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/_cat/indices", nil)
	req.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
	p.ServeHTTP(httptest.NewRecorder(), req)

	got := backend.last(t)
	if auth := got.header.Get("Authorization"); auth != "Basic dXNlcjpwYXNz" {
		t.Errorf("backend Authorization = %q, want the client's header unchanged", auth)
	}
	if got.header.Get("X-Amz-Date") != "" {
		t.Errorf("request was signed even though signing is disabled")
	}
}

func TestNewRequestIDIsUniqueHex(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		id := newRequestID()
		if len(id) != 24 {
			t.Fatalf("newRequestID() = %q, want 24 hex characters", id)
		}
		if _, err := hex.DecodeString(id); err != nil {
			t.Fatalf("newRequestID() = %q is not hex: %v", id, err)
		}
		if seen[id] {
			t.Fatalf("newRequestID() returned duplicate %q", id)
		}
		seen[id] = true
	}
}

// --- helpers ---

type recordedRequest struct {
	method      string
	host        string
	path        string
	escapedPath string
	query       url.Values
	header      http.Header
	contentLen  int64
	body        []byte
}

type recordingBackend struct {
	*httptest.Server
	mu       sync.Mutex
	status   int
	requests []recordedRequest
}

func newRecordingBackend(t *testing.T, status int) *recordingBackend {
	t.Helper()
	b := &recordingBackend{status: status}
	b.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		b.mu.Lock()
		b.requests = append(b.requests, recordedRequest{
			method:      r.Method,
			host:        r.Host,
			path:        r.URL.Path,
			escapedPath: r.URL.EscapedPath(),
			query:       r.URL.Query(),
			header:      r.Header.Clone(),
			contentLen:  r.ContentLength,
			body:        body,
		})
		status := b.status
		b.mu.Unlock()
		w.Header().Set("X-Backend", "yes")
		w.Header().Set("Authorization", "backend-secret")
		w.WriteHeader(status)
		_, _ = w.Write([]byte("backend-ok"))
	}))
	t.Cleanup(b.Close)
	return b
}

func (b *recordingBackend) setStatus(status int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.status = status
}

func (b *recordingBackend) last(t *testing.T) recordedRequest {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.requests) == 0 {
		t.Fatal("backend received no requests")
	}
	return b.requests[len(b.requests)-1]
}

// newTestProxy points a signing proxy at backendURL and signs for us-east-1/es,
// the way it would for a real domain endpoint.
func newTestProxy(t *testing.T, backendURL string) *proxy {
	t.Helper()
	p := newProxy(backendURL, false, false, false, false, 5, false, "", "", "", false, "")
	if err := p.parseEndpoint(); err != nil {
		t.Fatal(err)
	}
	p.region, p.service = "us-east-1", "es"
	return p
}

func serve(p *proxy, method, target string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	return rec
}

// setStaticEnvCredentials isolates the AWS credential chain to environment
// variables so tests never read the developer's AWS config or call IMDS.
func setStaticEnvCredentials(t *testing.T, accessKey, secretKey, sessionToken string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "credentials"))
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_ROLE_ARN", "")
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", "")
	t.Setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "")
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", "")
	t.Setenv("AWS_ACCESS_KEY_ID", accessKey)
	t.Setenv("AWS_SECRET_ACCESS_KEY", secretKey)
	t.Setenv("AWS_SESSION_TOKEN", sessionToken)
}

// assertValidSigV4 recomputes the SigV4 signature from the request as the
// backend received it, independently of the AWS SDK, and compares it with the
// signature in the Authorization header.
func assertValidSigV4(t *testing.T, r recordedRequest, accessKey, secretKey, region, service string) {
	t.Helper()

	auth := r.header.Get("Authorization")
	const algorithm = "AWS4-HMAC-SHA256"
	if !strings.HasPrefix(auth, algorithm+" ") {
		t.Fatalf("Authorization = %q, want a %s signature", auth, algorithm)
	}
	fields := map[string]string{}
	for _, part := range strings.Split(strings.TrimPrefix(auth, algorithm+" "), ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		fields[k] = v
	}

	credential := strings.Split(fields["Credential"], "/")
	if len(credential) != 5 {
		t.Fatalf("malformed Credential %q", fields["Credential"])
	}
	if credential[0] != accessKey || credential[2] != region || credential[3] != service || credential[4] != "aws4_request" {
		t.Fatalf("Credential = %q, want %s/<date>/%s/%s/aws4_request", fields["Credential"], accessKey, region, service)
	}
	scope := strings.Join(credential[1:], "/")

	amzDate := r.header.Get("X-Amz-Date")
	if !strings.HasPrefix(amzDate, credential[1]) {
		t.Fatalf("X-Amz-Date %q does not match credential scope date %q", amzDate, credential[1])
	}

	signedHeaders := strings.Split(fields["SignedHeaders"], ";")
	var canonicalHeaders strings.Builder
	for _, name := range signedHeaders {
		var value string
		switch name {
		case "host":
			value = r.host
		case "content-length":
			value = strconv.FormatInt(r.contentLen, 10)
		default:
			values := r.header.Values(name)
			for i, v := range values {
				values[i] = strings.Join(strings.Fields(v), " ")
			}
			value = strings.Join(values, ",")
		}
		canonicalHeaders.WriteString(name + ":" + value + "\n")
	}

	canonicalRequest := strings.Join([]string{
		r.method,
		sigV4Escape(r.escapedPath, false),
		canonicalQueryString(r.query),
		canonicalHeaders.String(),
		fields["SignedHeaders"],
		sha256Hex(r.body),
	}, "\n")
	stringToSign := strings.Join([]string{algorithm, amzDate, scope, sha256Hex([]byte(canonicalRequest))}, "\n")

	key := hmacSHA256([]byte("AWS4"+secretKey), credential[1])
	key = hmacSHA256(key, region)
	key = hmacSHA256(key, service)
	key = hmacSHA256(key, "aws4_request")
	want := hex.EncodeToString(hmacSHA256(key, stringToSign))

	if fields["Signature"] != want {
		t.Errorf("signature mismatch\n got: %s\nwant: %s\ncanonical request:\n%s", fields["Signature"], want, canonicalRequest)
	}
}

func canonicalQueryString(q url.Values) string {
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var pairs []string
	for _, k := range keys {
		values := append([]string(nil), q[k]...)
		sort.Strings(values)
		for _, v := range values {
			pairs = append(pairs, sigV4Escape(k, true)+"="+sigV4Escape(v, true))
		}
	}
	return strings.Join(pairs, "&")
}

// sigV4Escape percent-encodes everything except RFC 3986 unreserved
// characters, and '/' unless encodeSlash is set.
func sigV4Escape(s string, encodeSlash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'A' <= c && c <= 'Z', 'a' <= c && c <= 'z', '0' <= c && c <= '9',
			c == '-', c == '_', c == '.', c == '~':
			b.WriteByte(c)
		case c == '/' && !encodeSlash:
			b.WriteByte(c)
		default:
			b.WriteString("%" + strings.ToUpper(hex.EncodeToString([]byte{c})))
		}
	}
	return b.String()
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

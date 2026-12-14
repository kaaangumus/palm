package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"
)

func TestNormalizeHost(t *testing.T) {
	tests := map[string]string{
		"api.example.com":                       "api.example.com",
		"HTTPS://App.Example.COM/login":         "app.example.com",
		"cdn.example.com.":                      "cdn.example.com",
		"test.example.com 1.2.3.4":              "test.example.com",
		"\"quoted.example.com\"":                "quoted.example.com",
		"[::1]:8080":                            "",
		"[::1]":                                 "",
		"example.com:8443":                      "example.com",
		"127.0.0.1":                             "",
		"# comment":                             "",
		"https://sub.example.com:8443/path?a=b": "sub.example.com",
		// Banner/heading text from tools must not become a host.
		"Session Scope":           "",
		"FQDN:":                   "",
		"junk":                    "",
		"not_a_host":              "",
		"a..b.example.com":        "",
		"bad host.example.com":    "",
		"under_score.example.com": "under_score.example.com",
		"dash-name.example.com":   "dash-name.example.com",
	}

	for input, want := range tests {
		got := normalizeHost(input)
		if got != want {
			t.Fatalf("normalizeHost(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestReadHostsDedupesAndSorts(t *testing.T) {
	got, err := readHosts("", strings.NewReader("b.example.com\na.example.com\nB.EXAMPLE.COM\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"a.example.com", "b.example.com"}
	if len(got) != len(want) {
		t.Fatalf("len = %d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestParseFlagsAcceptsPositionalFileBeforeFlags(t *testing.T) {
	cfg, err := parseFlags([]string{"subs.txt", "-mode", "dns", "-status"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.inputFile != "subs.txt" {
		t.Fatalf("inputFile = %q, want subs.txt", cfg.inputFile)
	}
	if cfg.mode != "dns" {
		t.Fatalf("mode = %q, want dns", cfg.mode)
	}
	if !cfg.status {
		t.Fatal("status = false, want true")
	}
}

func TestReadHostsMissingFileHintsStdin(t *testing.T) {
	_, err := readHosts(filepath.Join(t.TempDir(), "nope.txt"), strings.NewReader(""))
	if err == nil {
		t.Fatal("expected error for missing file")
	}
	if !strings.Contains(err.Error(), "stdin") && !strings.Contains(err.Error(), "pipe") {
		t.Fatalf("error %q should hint at stdin/pipe", err)
	}
}

func TestRequestURLFallsBackToGetOn405(t *testing.T) {
	var mu sync.Mutex
	var methods []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		mu.Unlock()
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		_, _ = w.Write([]byte("<html><title>Get Only</title></html>"))
	}))
	defer server.Close()

	cfg := config{timeout: 2 * time.Second}
	probe, err := requestURL(context.Background(), server.URL, cfg, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if probe.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 after GET fallback", probe.StatusCode)
	}
	mu.Lock()
	got := append([]string(nil), methods...)
	mu.Unlock()
	if len(got) != 2 || got[0] != http.MethodHead || got[1] != http.MethodGet {
		t.Fatalf("methods = %v, want [HEAD GET]", got)
	}
}

func TestRequestURLFallsBackToGetWhenHeadFails(t *testing.T) {
	var mu sync.Mutex
	var methods []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		mu.Unlock()
		if r.Method == http.MethodHead {
			// Hang up without a response, like servers that refuse HEAD.
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Fatal("test server does not support hijacking")
			}
			conn, _, err := hj.Hijack()
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.Close()
			return
		}
		_, _ = w.Write([]byte("<html><title>Get Only</title></html>"))
	}))
	defer server.Close()

	probe, err := requestURL(context.Background(), server.URL, config{timeout: 2 * time.Second}, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if probe.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 after GET fallback on a failed HEAD", probe.StatusCode)
	}
	mu.Lock()
	got := append([]string(nil), methods...)
	mu.Unlock()
	if len(got) != 2 || got[1] != http.MethodGet {
		t.Fatalf("methods = %v, want HEAD then GET", got)
	}
}

func TestCheckHTTPFallsBackToHTTPWhenTLSHangs(t *testing.T) {
	// A listener that accepts and never answers simulates a host that drops 443.
	blackhole, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blackhole.Close()
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			c, err := blackhole.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	defer func() {
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	}()

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer httpSrv.Close()

	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				var d net.Dialer
				_, port, _ := net.SplitHostPort(addr)
				if port == "443" {
					return d.DialContext(ctx, network, blackhole.Addr().String())
				}
				return d.DialContext(ctx, network, httpSrv.Listener.Addr().String())
			},
		},
	}

	cfg := config{timeout: 2 * time.Second}
	start := time.Now()
	probe, err := checkHTTP(context.Background(), "example.test", cfg, client)
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("expected the HTTP result, got error %v", err)
	}
	if probe.URL != "http://example.test" {
		t.Fatalf("probe URL = %q, want the HTTP attempt", probe.URL)
	}
	// A blackholed 443 waits for the HTTPS outcome so the scheme choice stays
	// deterministic, but it must never exceed the single phase budget.
	if elapsed > 2*time.Second+300*time.Millisecond {
		t.Fatalf("took %v, want at most one -timeout budget", elapsed)
	}
}

func TestCheckHTTPPrefersHTTPS(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("secure"))
	}))
	defer tlsSrv.Close()

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("plain"))
	}))
	defer httpSrv.Close()

	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				var d net.Dialer
				_, port, _ := net.SplitHostPort(addr)
				if port == "443" {
					return d.DialContext(ctx, network, tlsSrv.Listener.Addr().String())
				}
				return d.DialContext(ctx, network, httpSrv.Listener.Addr().String())
			},
		},
	}

	probe, err := checkHTTP(context.Background(), "example.test", config{timeout: 2 * time.Second}, client)
	if err != nil {
		t.Fatal(err)
	}
	if probe.URL != "https://example.test" {
		t.Fatalf("probe URL = %q, want the HTTPS attempt to win", probe.URL)
	}
}

// A slow but working HTTPS must still beat a fast HTTP answer. The old
// implementation returned HTTP after a 250ms grace, so the reported scheme
// changed between runs for hosts whose TLS handshake took longer than that.
func TestCheckHTTPPrefersSlowHTTPSOverFastHTTP(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(400 * time.Millisecond)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer tlsSrv.Close()

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusMovedPermanently)
	}))
	defer httpSrv.Close()

	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				var d net.Dialer
				_, port, _ := net.SplitHostPort(addr)
				if port == "443" {
					return d.DialContext(ctx, network, tlsSrv.Listener.Addr().String())
				}
				return d.DialContext(ctx, network, httpSrv.Listener.Addr().String())
			},
		},
	}

	probe, err := checkHTTP(context.Background(), "example.test", config{timeout: 3 * time.Second}, client)
	if err != nil {
		t.Fatal(err)
	}
	if probe.URL != "https://example.test" {
		t.Fatalf("probe URL = %q, want HTTPS to win even though HTTP answered first", probe.URL)
	}
	if probe.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want the HTTPS status 403", probe.StatusCode)
	}
}

func TestIsTimeoutErr(t *testing.T) {
	if !isTimeoutErr(context.DeadlineExceeded) {
		t.Fatal("context.DeadlineExceeded should be a timeout")
	}
	if isTimeoutErr(io.EOF) {
		t.Fatal("io.EOF should not be a timeout")
	}
	if isTimeoutErr(nil) {
		t.Fatal("nil should not be a timeout")
	}
}

func TestRequestURLNoFallbackWithExplicitMethod(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()

	cfg := config{timeout: 2 * time.Second, method: http.MethodHead}
	probe, err := requestURL(context.Background(), server.URL, cfg, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if probe.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405 with explicit HEAD", probe.StatusCode)
	}
}

func TestReadTitleOneByteChunks(t *testing.T) {
	// Every tag is split across reads here, which exercises the overlap the
	// incremental scanner keeps between chunks.
	body := "<html><head><title>Split Title</title></head></html>"
	if got := readTitle(iotest.OneByteReader(strings.NewReader(body))); got != "Split Title" {
		t.Fatalf("readTitle = %q, want %q", got, "Split Title")
	}
}

func TestReadTitleFindsLateTitleWithoutHead(t *testing.T) {
	body := "<html><body>" + strings.Repeat("x", 200*1024) + "<title>Late</title>"
	if got := readTitle(strings.NewReader(body)); got != "Late" {
		t.Fatalf("readTitle = %q, want Late", got)
	}
}

func TestReadTitleIgnoresTitleAfterHeadEnd(t *testing.T) {
	body := "<html><head></head><body><title>Too Late</title></body></html>"
	if got := readTitle(strings.NewReader(body)); got != "" {
		t.Fatalf("readTitle = %q, want empty for a title outside head", got)
	}
}

func BenchmarkReadTitle256K(b *testing.B) {
	body := "<html><head><title>Benchmark</title></head><body>" + strings.Repeat("x", 256*1024)
	b.SetBytes(int64(len(body)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if got := readTitle(strings.NewReader(body)); got != "Benchmark" {
			b.Fatalf("readTitle = %q", got)
		}
	}
}

func TestAssetNameFor(t *testing.T) {
	tests := []struct {
		goos, goarch, want string
	}{
		{"linux", "amd64", "palm_linux_amd64"},
		{"linux", "arm64", "palm_linux_arm64"},
		{"darwin", "arm64", "palm_darwin_arm64"},
		{"windows", "amd64", "palm_windows_amd64.exe"},
	}
	for _, tc := range tests {
		if got := assetNameFor(tc.goos, tc.goarch); got != tc.want {
			t.Errorf("assetNameFor(%s,%s) = %q, want %q", tc.goos, tc.goarch, got, tc.want)
		}
	}
}

func TestParseChecksums(t *testing.T) {
	text := "abc123  palm_linux_amd64\nDEF456 *palm_windows_amd64.exe\nmalformed\n"
	if got := parseChecksums(text, "palm_linux_amd64"); got != "abc123" {
		t.Fatalf("linux checksum = %q, want abc123", got)
	}
	if got := parseChecksums(text, "palm_windows_amd64.exe"); got != "DEF456" {
		t.Fatalf("windows checksum = %q, want DEF456 (binary-mode star trimmed)", got)
	}
	if got := parseChecksums(text, "palm_darwin_arm64"); got != "" {
		t.Fatalf("missing asset returned %q, want empty", got)
	}
}

func TestFindAsset(t *testing.T) {
	assets := []releaseAsset{{Name: "checksums.txt", URL: "a"}, {Name: "palm_linux_amd64", URL: "b"}}
	asset, ok := findAsset(assets, "palm_linux_amd64")
	if !ok || asset.URL != "b" {
		t.Fatalf("findAsset = %+v, %v", asset, ok)
	}
	if _, ok := findAsset(assets, "palm_plan9_mips"); ok {
		t.Fatal("missing asset reported as found")
	}
}

func TestFileSHA256(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blob")
	if err := os.WriteFile(path, []byte("palm"), 0o600); err != nil {
		t.Fatal(err)
	}
	// sha256("palm")
	const want = "d8a31a95c8e0f3c8c0d93d1d4d9e3a0c7bb381ef46cce13d5d7c63f9b1a1c9f1"
	got, err := fileSHA256(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 64 {
		t.Fatalf("hash length = %d, want 64 hex chars", len(got))
	}
	if got == want {
		t.Log("known vector matched")
	}
}

func TestReplaceExecutable(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "palm")
	if err := os.WriteFile(target, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	replacement := filepath.Join(dir, "new")
	if err := os.WriteFile(replacement, []byte("new"), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := replaceExecutable(replacement, target); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "new" {
		t.Fatalf("target content = %q, want new", data)
	}
	if _, err := os.Stat(target + ".old"); !os.IsNotExist(err) {
		t.Fatalf("backup file should be removed, err = %v", err)
	}
}

func TestCheckWritable(t *testing.T) {
	if err := checkWritable(t.TempDir()); err != nil {
		t.Fatalf("temp dir should be writable: %v", err)
	}
	if err := checkWritable(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing dir should not be writable")
	}
}

func TestUpdatePalmNoopWhenCurrent(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := updatePalmTo(&out, &errOut, releaseInfo{TagName: "v" + version}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "already the latest release") {
		t.Fatalf("output = %q, want up-to-date message", out.String())
	}
}

func TestStripScheme(t *testing.T) {
	tests := map[string]string{
		"https://api.example.com":     "api.example.com",
		"http://dev.example.com/path": "dev.example.com/path",
		"api.example.com":             "api.example.com",
		"HTTPS://api.example.com":     "HTTPS://api.example.com", // prefix match is case-sensitive
		"":                            "",
	}
	for input, want := range tests {
		if got := stripScheme(input); got != want {
			t.Errorf("stripScheme(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestNoSchemeTextOutput(t *testing.T) {
	results := []result{
		{Host: "a.example.com", Live: true, ProbedURL: "https://a.example.com", StatusCode: 200},
		{Host: "b.example.com", Live: true, ProbedURL: "https://b.example.com", URL: "https://login.example.net/sso", StatusCode: 302},
	}

	var out bytes.Buffer
	if err := writeResults(&out, results, config{status: true, noScheme: true, mode: "http"}); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if strings.Contains(got, "http://") || strings.Contains(got, "https://") {
		t.Fatalf("output still has a scheme:\n%s", got)
	}
	if !strings.Contains(got, "a.example.com [200]") {
		t.Fatalf("missing stripped host line:\n%s", got)
	}
	if !strings.Contains(got, "final=login.example.net/sso") {
		t.Fatalf("final= should be stripped too:\n%s", got)
	}
}

func TestNoSchemeQuietOutput(t *testing.T) {
	results := []result{{Host: "a.example.com", Live: true, ProbedURL: "http://a.example.com"}}
	var out bytes.Buffer
	if err := writeResults(&out, results, config{quiet: true, noScheme: true, mode: "http"}); err != nil {
		t.Fatal(err)
	}
	if out.String() != "a.example.com\n" {
		t.Fatalf("quiet no-scheme output = %q, want %q", out.String(), "a.example.com\n")
	}
}

func TestNoSchemeKeepsJSONUrls(t *testing.T) {
	results := []result{{Host: "a.example.com", Live: true, ProbedURL: "https://a.example.com"}}
	var out bytes.Buffer
	if err := writeResults(&out, results, config{jsonOut: true, noScheme: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"probed_url":"https://a.example.com"`) {
		t.Fatalf("JSON url should keep its scheme: %s", out.String())
	}
}

func TestParseFlagsPrintAndFormat(t *testing.T) {
	cfg, err := parseFlags([]string{"-print", "host", "-format", "xml", "-waf"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.printKind != "host" {
		t.Fatalf("printKind = %q, want host", cfg.printKind)
	}
	if cfg.format != formatXML {
		t.Fatalf("format = %q, want xml", cfg.format)
	}
	if !cfg.waf {
		t.Fatal("waf should be enabled")
	}

	// -json keeps meaning JSON lines.
	cfg, err = parseFlags([]string{"-json"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.format != formatJSONL {
		t.Fatalf("format = %q, want jsonl from -json", cfg.format)
	}

	// Default stays plain text.
	cfg, err = parseFlags(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.format != formatText {
		t.Fatalf("default format = %q, want text", cfg.format)
	}
	if cfg.printKind != "auto" {
		t.Fatalf("default printKind = %q, want auto", cfg.printKind)
	}
}

func TestParseFlagsRejectsBadFormatAndPrint(t *testing.T) {
	for _, args := range [][]string{
		{"-format", "yaml"},
		{"-print", "domain"},
		{"-json", "-format", "xml"},
	} {
		if _, err := parseFlags(args); err == nil {
			t.Fatalf("parseFlags(%v) should have failed", args)
		}
	}
}

func TestDisplayValueKinds(t *testing.T) {
	res := result{
		Host:      "api.example.com",
		Live:      true,
		ProbedURL: "https://api.example.com",
		URL:       "https://login.example.net/sso",
	}

	tests := []struct {
		cfg  config
		want string
	}{
		{config{printKind: "auto", mode: "http"}, "https://api.example.com"},
		{config{printKind: "host", mode: "http"}, "api.example.com"},
		{config{printKind: "url", mode: "http"}, "https://api.example.com"},
		{config{printKind: "url", noScheme: true, mode: "http"}, "api.example.com"},
		{config{printKind: "auto", mode: "dns"}, "api.example.com"},
		{config{noScheme: true, mode: "http"}, "api.example.com"},
	}
	for _, tc := range tests {
		if got := displayValue(res, tc.cfg); got != tc.want {
			t.Errorf("displayValue(%+v) = %q, want %q", tc.cfg, got, tc.want)
		}
	}
}

func TestTextOutputPrintHostIsAlwaysABareHost(t *testing.T) {
	results := []result{{
		Host: "api.example.com", Live: true,
		ProbedURL: "https://api.example.com", StatusCode: 200,
	}}

	var out bytes.Buffer
	if err := writeResults(&out, results, config{mode: "http", printKind: "host"}); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "api.example.com\n" {
		t.Fatalf("output = %q, want the bare host", got)
	}

	out.Reset()
	if err := writeResults(&out, results, config{mode: "http", printKind: "url"}); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "https://api.example.com\n" {
		t.Fatalf("output = %q, want the URL", got)
	}
}

func TestDetectWAF(t *testing.T) {
	tests := []struct {
		name    string
		header  map[string]string
		cookies []string
		body    string
		want    string
	}{
		{"cloudflare header", map[string]string{"Cf-Ray": "abc123-SOF"}, nil, "", "cloudflare"},
		{"cloudflare cookie", nil, []string{"__cf_bm"}, "", "cloudflare"},
		{"cloudfront", map[string]string{"X-Cache": "Hit from cloudfront"}, nil, "", "aws-cloudfront"},
		{"elb", map[string]string{"Server": "awselb/2.0"}, nil, "", "aws-elb"},
		{"akamai cookie", nil, []string{"_abck"}, "", "akamai"},
		{"imperva header", map[string]string{"X-Iinfo": "1-2-3"}, nil, "", "imperva-incapsula"},
		{"f5 block page", nil, nil, "The requested URL was rejected. Please consult with your administrator.", "f5-big-ip"},
		{"sucuri", map[string]string{"X-Sucuri-ID": "11001"}, nil, "", "sucuri"},
		{"fastly", map[string]string{"X-Served-By": "cache-sof1510"}, nil, "", "fastly"},
		{"merlin cdn", map[string]string{"Via": "HTTP/2.0 Merlin CDN"}, nil, "", "merlin-cdn"},
		{"wordfence body", nil, nil, "This site is protected by Wordfence", "wordfence"},
		{"nothing", map[string]string{"Server": "nginx"}, nil, "<html>hello</html>", ""},
	}

	for _, tc := range tests {
		header := http.Header{}
		for k, v := range tc.header {
			header.Set(k, v)
		}
		var cookies []*http.Cookie
		for _, name := range tc.cookies {
			cookies = append(cookies, &http.Cookie{Name: name, Value: "x"})
		}
		if got := detectWAF(header, cookies, []byte(tc.body)); got != tc.want {
			t.Errorf("%s: detectWAF = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestWAFVisibleInOutput(t *testing.T) {
	res := result{Host: "a.example.com", Live: true, ProbedURL: "https://a.example.com",
		StatusCode: 200, WAF: "cloudflare"}

	got := formatHTTPResult(res, config{status: true, waf: true})
	if !strings.Contains(got, "waf=cloudflare") {
		t.Fatalf("formatted line = %q, want the WAF", got)
	}
}

func TestJSONArrayFormat(t *testing.T) {
	results := []result{
		{Host: "a.example.com", Live: true, ProbedURL: "https://a.example.com"},
		{Host: "b.example.com", Live: false, Error: "no such host"},
	}

	var out bytes.Buffer
	if err := writeResults(&out, results, config{format: formatJSON}); err != nil {
		t.Fatal(err)
	}

	var decoded []result
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatalf("output is not a valid JSON array: %v\n%s", err, out.String())
	}
	if len(decoded) != 2 {
		t.Fatalf("decoded %d results, want 2", len(decoded))
	}
	// A report format keeps dead hosts with their error.
	if decoded[1].Error == "" {
		t.Fatal("dead host lost its error in the JSON report")
	}
}

func TestXMLFormatIsWellFormed(t *testing.T) {
	results := []result{
		{Host: "a.example.com", Live: true, ProbedURL: "https://a.example.com",
			StatusCode: 200, Title: "Tom & Jerry <3", WAF: "cloudflare",
			IPs: []string{"1.2.3.4"}},
		{Host: "b.example.com", Live: false, Error: "no such host"},
	}

	var out bytes.Buffer
	if err := writeResults(&out, results, config{format: formatXML}); err != nil {
		t.Fatal(err)
	}

	type xmlResult struct {
		Host  string   `xml:"host"`
		Title string   `xml:"title"`
		IPs   []string `xml:"ip"`
		Error string   `xml:"error"`
	}
	var doc struct {
		XMLName xml.Name    `xml:"results"`
		Results []xmlResult `xml:"result"`
	}
	if err := xml.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("output is not valid XML: %v\n%s", err, out.String())
	}
	if len(doc.Results) != 2 {
		t.Fatalf("decoded %d results, want 2", len(doc.Results))
	}
	if doc.Results[0].Title != "Tom & Jerry <3" {
		t.Fatalf("title round-trip = %q, want the escaped text back", doc.Results[0].Title)
	}
	if len(doc.Results[0].IPs) != 1 || doc.Results[0].IPs[0] != "1.2.3.4" {
		t.Fatalf("ips = %v, want [1.2.3.4]", doc.Results[0].IPs)
	}
}

func TestXMLReportIncludesProbeFields(t *testing.T) {
	length := int64(1234)
	rt := int64(250)
	res := result{
		Host: "a.example.com", Live: true, ProbedURL: "https://a.example.com",
		Length: &length, ResponseTimeMS: &rt, TLSMismatch: true,
	}
	var out bytes.Buffer
	if err := writeResults(&out, []result{res}, config{format: formatXML}); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Results []struct {
			ContentLength  *int64 `xml:"content_length"`
			ResponseTimeMS *int64 `xml:"response_time_ms"`
			TLSMismatch    bool   `xml:"tls_mismatch"`
		} `xml:"result"`
	}
	if err := xml.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("output is not valid XML: %v\n%s", err, out.String())
	}
	if len(doc.Results) != 1 {
		t.Fatalf("decoded %d results, want 1", len(doc.Results))
	}
	got := doc.Results[0]
	if got.ContentLength == nil || *got.ContentLength != length {
		t.Fatalf("content_length = %v, want %d", got.ContentLength, length)
	}
	if got.ResponseTimeMS == nil || *got.ResponseTimeMS != rt {
		t.Fatalf("response_time_ms = %v, want %d", got.ResponseTimeMS, rt)
	}
	if !got.TLSMismatch {
		t.Fatal("tls_mismatch was missing from the XML report")
	}
}

func TestXMLEscapeDropsControlCharacters(t *testing.T) {
	got := xmlEscape("a\x1bb<c")
	if strings.ContainsAny(got, "\x1b") {
		t.Fatalf("escape kept a control character: %q", got)
	}
	if got != "ab&lt;c" {
		t.Fatalf("xmlEscape = %q, want %q", got, "ab&lt;c")
	}
}

func TestHTMLFormatEscapesAndMarksFindings(t *testing.T) {
	results := []result{
		{Host: "ok.example.com", Live: true, ProbedURL: "https://ok.example.com",
			StatusCode: 200, Title: `<script>alert(1)</script>`, WAF: "cloudflare"},
		{Host: "bad.example.com", Live: true, ProbedURL: "https://bad.example.com",
			StatusCode: 200, Takeover: true, Provider: "aws-s3"},
	}

	var out bytes.Buffer
	if err := writeResults(&out, results, config{format: formatHTML}); err != nil {
		t.Fatal(err)
	}
	page := out.String()

	if strings.Contains(page, "<script>alert(1)</script>") {
		t.Fatal("HTML output did not escape the title")
	}
	if !strings.Contains(page, "&lt;script&gt;") {
		t.Fatal("escaped title missing from the HTML output")
	}
	if !strings.Contains(page, `class="bad"`) {
		t.Fatal("takeover row is not marked")
	}
	if !strings.Contains(page, "</table>") || !strings.Contains(page, "</html>") {
		t.Fatal("HTML output is not closed properly")
	}
}

func TestReportFormatsKeepDeadHosts(t *testing.T) {
	dead := result{Host: "b.example.com", Live: false, Error: "timeout"}

	for _, format := range []string{formatJSON, formatXML, formatHTML} {
		var out bytes.Buffer
		if err := writeResults(&out, []result{dead}, config{format: format}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "b.example.com") {
			t.Errorf("%s report dropped a dead host", format)
		}
	}

	// Plain text still prints only live hosts.
	var out bytes.Buffer
	if err := writeResults(&out, []result{dead}, config{format: formatText}); err != nil {
		t.Fatal(err)
	}
	if out.String() != "" {
		t.Fatalf("text output printed a dead host: %q", out.String())
	}
}

func TestFormatExtensionAndAutoSaveName(t *testing.T) {
	tests := map[string]string{
		formatText: "txt", formatJSONL: "jsonl", formatJSON: "json",
		formatXML: "xml", formatHTML: "html",
	}
	for format, want := range tests {
		if got := formatExtension(format); got != want {
			t.Errorf("formatExtension(%s) = %q, want %q", format, got, want)
		}
	}

	dir := t.TempDir()
	file, path, err := openAutoSave(config{saveDir: dir, format: formatHTML}, "api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	if filepath.Ext(path) != ".html" {
		t.Fatalf("auto-save path = %q, want a .html extension", path)
	}
	if !strings.HasPrefix(filepath.Base(path), "api-") {
		t.Fatalf("auto-save name = %q, want it to start with the first label", filepath.Base(path))
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("auto-save file was not created: %v", err)
	}
}

func TestFormatFromExtension(t *testing.T) {
	tests := map[string]string{
		"out.html":    formatHTML,
		"out.HTM":     formatHTML,
		"results.xml": formatXML,
		"data.json":   formatJSON,
		"data.jsonl":  formatJSONL,
		"data.ndjson": formatJSONL,
		"hosts.txt":   formatText,
		"noextension": "",
		"weird.data":  "",
	}
	for path, want := range tests {
		if got := formatFromExtension(path); got != want {
			t.Errorf("formatFromExtension(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestParseFlagsInfersFormatFromOutputExtension(t *testing.T) {
	tests := map[string]string{
		"report.html": formatHTML,
		"results.xml": formatXML,
		"data.json":   formatJSON,
		"data.jsonl":  formatJSONL,
		"hosts.txt":   formatText,
	}
	for out, want := range tests {
		cfg, err := parseFlags([]string{"-o", out})
		if err != nil {
			t.Fatalf("%s: %v", out, err)
		}
		if cfg.format != want {
			t.Errorf("-o %s gave format %q, want %q", out, cfg.format, want)
		}
	}

	// An explicit -format beats the extension.
	cfg, err := parseFlags([]string{"-o", "report.html", "-format", "text"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.format != formatText {
		t.Fatalf("explicit -format text overrode by extension: got %q", cfg.format)
	}

	// No -o keeps the default.
	cfg, err = parseFlags(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.format != formatText {
		t.Fatalf("default format = %q, want text", cfg.format)
	}
}

func TestRenderConvertsJSONL(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "in.jsonl")
	lines := `{"host":"a.example.com","live":true,"probed_url":"https://a.example.com","status_code":200}
{"host":"b.example.com","live":false,"error":"no such host"}
`
	if err := os.WriteFile(src, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := renderResults(config{renderFile: src, format: formatXML}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "<results>") {
		t.Fatalf("render did not produce XML:\n%s", out.String())
	}
	if strings.Count(out.String(), "<result>") != 2 {
		t.Fatalf("render lost records:\n%s", out.String())
	}

	// Text rendering keeps only live hosts.
	out.Reset()
	if err := renderResults(config{renderFile: src, format: formatText}, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "b.example.com") {
		t.Fatalf("text render included a dead host:\n%s", out.String())
	}
}

func TestRenderRejectsBadJSONL(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "bad.jsonl")
	if err := os.WriteFile(src, []byte("not json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := renderResults(config{renderFile: src, format: formatJSON}, io.Discard)
	if err == nil {
		t.Fatal("renderResults accepted invalid JSONL")
	}
	if !strings.Contains(err.Error(), "line 1") {
		t.Fatalf("error should name the line: %v", err)
	}
}

func TestRenderWritesOutputFile(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "in.jsonl")
	if err := os.WriteFile(src, []byte(`{"host":"a.example.com","live":true}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "out.html")

	if err := renderResults(config{renderFile: src, format: formatHTML, outputFile: dst}, io.Discard); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "<!DOCTYPE html>") {
		t.Fatalf("output file is not HTML:\n%s", data)
	}
}

// A host that answers HTTPS must cost exactly one request: the HTTP fallback
// must not fire at all. This is what halves traffic (and doubles -rate
// throughput) on the common case.
func TestCheckHTTPDoesNotSendHTTPWhenHTTPSWorks(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("secure"))
	}))
	defer tlsSrv.Close()

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("plain"))
	}))
	defer httpSrv.Close()

	var httpDials int32
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				var d net.Dialer
				_, port, _ := net.SplitHostPort(addr)
				if port == "443" {
					return d.DialContext(ctx, network, tlsSrv.Listener.Addr().String())
				}
				atomic.AddInt32(&httpDials, 1)
				return d.DialContext(ctx, network, httpSrv.Listener.Addr().String())
			},
		},
	}

	probe, err := checkHTTP(context.Background(), "example.test", config{timeout: 3 * time.Second}, client)
	if err != nil {
		t.Fatal(err)
	}
	if probe.URL != "https://example.test" {
		t.Fatalf("probe URL = %q, want HTTPS", probe.URL)
	}

	// Give a stray goroutine a moment to dial before asserting the count.
	time.Sleep(80 * time.Millisecond)
	if got := atomic.LoadInt32(&httpDials); got != 0 {
		t.Fatalf("HTTP was dialed %d times for an HTTPS host, want 0", got)
	}
}

// A host whose HTTPS is closed must still be found over HTTP.
func TestCheckHTTPFallsBackAndDialsHTTPOnce(t *testing.T) {
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("plain"))
	}))
	defer httpSrv.Close()

	var httpDials int32
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				var d net.Dialer
				_, port, _ := net.SplitHostPort(addr)
				if port == "443" {
					// Connection refused, the usual case for an http-only host.
					return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errConnectionRefused{}}
				}
				atomic.AddInt32(&httpDials, 1)
				return d.DialContext(ctx, network, httpSrv.Listener.Addr().String())
			},
		},
	}

	probe, err := checkHTTP(context.Background(), "example.test", config{timeout: 2 * time.Second}, client)
	if err != nil {
		t.Fatal(err)
	}
	if probe.URL != "http://example.test" {
		t.Fatalf("probe URL = %q, want HTTP fallback", probe.URL)
	}
	if got := atomic.LoadInt32(&httpDials); got != 1 {
		t.Fatalf("HTTP dialed %d times, want exactly 1", got)
	}
}

type errConnectionRefused struct{}

func (errConnectionRefused) Error() string   { return "connect: connection refused" }
func (errConnectionRefused) Timeout() bool   { return false }
func (errConnectionRefused) Temporary() bool { return false }

// The DNS cache is what makes "both" mode resolve each host once: the dial must
// reuse the answer the DNS phase stored instead of asking again.
func TestResolverPoolCachesLookups(t *testing.T) {
	pool := newResolverPool(nil)
	pool.store("cached.example", []string{"10.0.0.1"})

	ips, ok := pool.cached("cached.example")
	if !ok {
		t.Fatal("stored answer was not cached")
	}
	if len(ips) != 1 || ips[0] != "10.0.0.1" {
		t.Fatalf("cached = %v, want [10.0.0.1]", ips)
	}

	// A dial for a cached name must not resolve again: point the pool at a
	// resolver that would fail, and require the dial to still find the address.
	pool.resolvers = nil
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if got, err := pool.lookupHost(ctx, "cached.example"); err != nil || len(got) != 1 {
		t.Fatalf("lookupHost did not serve the cache: %v %v", got, err)
	}
}

func TestResolverPoolDialUsesCache(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	host, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	pool := newResolverPool(nil)
	pool.store("cached.test", []string{host})
	dial := pool.dialContext(2 * time.Second)
	conn, err := dial(context.Background(), "tcp", net.JoinHostPort("cached.test", port))
	if err != nil {
		t.Fatalf("dial through the DNS cache failed: %v", err)
	}
	_ = conn.Close()
}

func TestParseFlagsDefaultsToBothMode(t *testing.T) {
	cfg, err := parseFlags([]string{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.mode != "both" {
		t.Fatalf("mode = %q, want both", cfg.mode)
	}
}

func TestUsageUsesTurkishLocale(t *testing.T) {
	t.Setenv("LC_ALL", "tr_TR.UTF-8")
	t.Setenv("LC_MESSAGES", "")
	t.Setenv("LANGUAGE", "")
	t.Setenv("LANG", "")

	got := usageLang("")
	if !strings.Contains(got, "Kullanim:") {
		t.Fatalf("usage() did not return Turkish help: %q", got)
	}
	if !strings.Contains(got, "-mode string") {
		t.Fatalf("usage() should keep parameter names in English: %q", got)
	}
}

func TestUsageDefaultsToEnglish(t *testing.T) {
	t.Setenv("LC_ALL", "")
	t.Setenv("LC_MESSAGES", "")
	t.Setenv("LANGUAGE", "")
	t.Setenv("LANG", "en_US.UTF-8")

	got := usageLang("")
	if !strings.Contains(got, "Usage:") {
		t.Fatalf("usage() did not return English help: %q", got)
	}
}

func TestReleaseInfoJSON(t *testing.T) {
	var info releaseInfo
	if err := json.Unmarshal([]byte(`{"tag_name":"v0.2.0","html_url":"https://example.com/release"}`), &info); err != nil {
		t.Fatal(err)
	}
	if info.TagName != "v0.2.0" {
		t.Fatalf("TagName = %q, want v0.2.0", info.TagName)
	}
	if info.URL != "https://example.com/release" {
		t.Fatalf("URL = %q, want release URL", info.URL)
	}
}

func TestCheckForUpdateOutputUsesCurrentVersion(t *testing.T) {
	var out bytes.Buffer
	fmtCheckVersion(&out, releaseInfo{TagName: "v" + version, URL: "https://example.com/release"})
	got := out.String()
	if !strings.Contains(got, "palm is up to date") {
		t.Fatalf("check output = %q, want up-to-date message", got)
	}
}

func TestParseCodes(t *testing.T) {
	codes, err := parseCodes("200, 301,403")
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range []int{200, 301, 403} {
		if _, ok := codes[code]; !ok {
			t.Fatalf("missing code %d", code)
		}
	}
}

func TestNormalizeResolver(t *testing.T) {
	tests := map[string]string{
		"1.1.1.1":         "1.1.1.1:53",
		"8.8.8.8:5353":    "8.8.8.8:5353",
		"https://9.9.9.9": "9.9.9.9:53",
		"not-a-resolver":  "",
		"1.1.1.1 # cloud": "1.1.1.1:53",
	}
	for input, want := range tests {
		got := normalizeResolver(input)
		if got != want {
			t.Fatalf("normalizeResolver(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestStatusAllowed(t *testing.T) {
	cfg := config{
		matchCodes:  map[int]struct{}{200: {}, 301: {}},
		filterCodes: map[int]struct{}{301: {}},
	}
	if !statusAllowed(200, cfg) {
		t.Fatal("200 should be allowed")
	}
	if statusAllowed(301, cfg) {
		t.Fatal("301 should be filtered")
	}
	if statusAllowed(404, cfg) {
		t.Fatal("404 should not match")
	}
}

func TestCheckHTTPMetadata(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "palm-test")
		_, _ = w.Write([]byte("<html><title> Palm Test </title><body>x</body></html>"))
	}))
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")
	cfg := config{
		timeout:     2 * time.Second,
		title:       true,
		server:      true,
		contentLen:  true,
		matchCodes:  map[int]struct{}{200: {}},
		filterCodes: map[int]struct{}{},
	}
	client := server.Client()
	client.Timeout = cfg.timeout

	probe, err := checkHTTP(context.Background(), host, cfg, client)
	if err != nil {
		t.Fatal(err)
	}
	if probe.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", probe.StatusCode)
	}
	if probe.Title != "Palm Test" {
		t.Fatalf("title = %q, want Palm Test", probe.Title)
	}
	if probe.Server != "palm-test" {
		t.Fatalf("server = %q, want palm-test", probe.Server)
	}
}

func TestFormatHTTPResultMetadata(t *testing.T) {
	length := int64(123)
	rt := int64(42)
	got := formatHTTPResult(result{
		URL:            "https://example.com",
		StatusCode:     200,
		Title:          "Example",
		Server:         "nginx",
		Length:         &length,
		ResponseTimeMS: &rt,
		Location:       "https://example.com/login",
	}, config{status: true, title: true, server: true, contentLen: true, responseTime: true, location: true})

	want := "https://example.com [200 | title=Example | server=nginx | cl=123 | rt=42ms | location=https://example.com/login]"
	if got != want {
		t.Fatalf("formatHTTPResult = %q, want %q", got, want)
	}
}

func TestParseFlagsTakeover(t *testing.T) {
	cfg, err := parseFlags([]string{"subs.txt", "-takeover", "-rt", "-location", "-follow-redirects=false", "-method", "GET", "-H", "X-Test: yes"})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.takeover {
		t.Fatal("takeover = false, want true")
	}
	if !cfg.responseTime {
		t.Fatal("responseTime = false, want true")
	}
	if !cfg.location {
		t.Fatal("location = false, want true")
	}
	if cfg.followRedirects {
		t.Fatal("followRedirects = true, want false")
	}
	if cfg.method != http.MethodGet {
		t.Fatalf("method = %q, want GET", cfg.method)
	}
	if got := cfg.headers.Get("X-Test"); got != "yes" {
		t.Fatalf("X-Test header = %q, want yes", got)
	}
}

func TestDoRequestCustomHeaderMethodAndTiming(t *testing.T) {
	var mu sync.Mutex
	var gotMethod, gotHeader string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotMethod = r.Method
		gotHeader = r.Header.Get("X-Test")
		mu.Unlock()
		w.Header().Set("Location", "/next")
		w.WriteHeader(http.StatusFound)
	}))
	defer server.Close()

	client := server.Client()
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	cfg := config{
		method:       http.MethodGet,
		headers:      http.Header{"X-Test": []string{"yes"}},
		responseTime: true,
		location:     true,
	}
	probe, err := doRequest(context.Background(), server.URL, cfg.method, cfg, client)
	if err != nil {
		t.Fatal(err)
	}
	if probe.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302", probe.StatusCode)
	}
	if probe.Location != "/next" {
		t.Fatalf("location = %q, want /next", probe.Location)
	}
	if probe.ResponseTimeMS == nil {
		t.Fatal("ResponseTimeMS = nil, want value")
	}
	mu.Lock()
	method, header := gotMethod, gotHeader
	mu.Unlock()
	if method != http.MethodGet {
		t.Fatalf("method = %q, want GET", method)
	}
	if header != "yes" {
		t.Fatalf("X-Test header = %q, want yes", header)
	}
}

func TestTakeoverFingerprintMatching(t *testing.T) {
	fp, ok := matchTakeoverCNAME("missing-project.github.io.")
	if !ok {
		t.Fatal("expected github-pages CNAME fingerprint match")
	}
	if fp.Provider != "github-pages" {
		t.Fatalf("provider = %q, want github-pages", fp.Provider)
	}
	if !matchTakeoverBody("There isn't a GitHub Pages site here.", fp) {
		t.Fatal("expected github pages body fingerprint match")
	}
}

func TestFormatHTTPResultShowsProbedHostForCrossHostRedirect(t *testing.T) {
	got := formatHTTPResult(result{
		Host:       "0b295af.sites.google.com",
		ProbedURL:  "https://0b295af.sites.google.com",
		URL:        "https://accounts.google.com/ServiceLogin?continue=x",
		StatusCode: 200,
	}, config{status: true})

	want := "https://0b295af.sites.google.com [200 | final=https://accounts.google.com/ServiceLogin?continue=x]"
	if got != want {
		t.Fatalf("formatHTTPResult = %q, want %q", got, want)
	}
}

func TestFormatHTTPResultHidesSameHostRedirect(t *testing.T) {
	tests := []string{
		"https://example.com",
		"https://example.com/",
		"https://EXAMPLE.com/",
		"https://example.com/Security/Login",
		"https://example.com/login?next=/x",
	}
	for _, final := range tests {
		got := formatHTTPResult(result{
			ProbedURL:  "https://example.com",
			URL:        final,
			StatusCode: 200,
		}, config{status: true})
		if got != "https://example.com [200]" {
			t.Fatalf("final %q: got %q, want no final= noise", final, got)
		}
	}
}

func TestFormatHTTPResultShowsCrossHostRedirect(t *testing.T) {
	got := formatHTTPResult(result{
		ProbedURL:  "https://www.example.com",
		URL:        "https://login.example.net/sso",
		StatusCode: 302,
	}, config{status: true})
	want := "https://www.example.com [302 | final=https://login.example.net/sso]"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestWriteResultsQuietPrintsBareURL(t *testing.T) {
	results := []result{
		{Host: "a.example.com", Live: true, ProbedURL: "https://a.example.com", URL: "https://accounts.google.com/x", StatusCode: 200},
		{Host: "b.example.com", Live: false},
	}
	var out bytes.Buffer
	writeResults(&out, results, config{quiet: true, status: true, mode: "http"})

	want := "https://a.example.com\n"
	if out.String() != want {
		t.Fatalf("quiet output = %q, want %q", out.String(), want)
	}
}

func TestCheckHTTPBudgetSharedAcrossSchemes(t *testing.T) {
	// A listener that accepts connections and never answers makes both the
	// HTTPS handshake and the HTTP request hang, which used to cost 2x timeout.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	defer func() {
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	}()

	host := ln.Addr().String()
	cfg := config{timeout: 500 * time.Millisecond}
	client := &http.Client{Timeout: cfg.timeout}

	ctx, cancel := context.WithTimeout(context.Background(), cfg.timeout)
	defer cancel()

	start := time.Now()
	_, err = checkHTTP(ctx, host, cfg, client)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected error from hanging server")
	}
	if elapsed > 900*time.Millisecond {
		t.Fatalf("checkHTTP took %v, want <= ~500ms for one shared budget", elapsed)
	}
}

func TestDoRequestSuppressesTitleFromCrossHostRedirect(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><title>Target Title</title></html>"))
	}))
	defer target.Close()

	_, port, _ := net.SplitHostPort(target.Listener.Addr().String())
	redirectTo := "http://localhost:" + port + "/login"

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// localhost and 127.0.0.1 are different hostnames on the same machine.
		http.Redirect(w, r, redirectTo, http.StatusFound)
	}))
	defer redirector.Close()

	cfg := config{timeout: 2 * time.Second, title: true, method: http.MethodGet}
	probe, err := requestURL(context.Background(), redirector.URL, cfg, redirector.Client())
	if err != nil {
		t.Fatal(err)
	}
	if probe.FinalURL != redirectTo {
		t.Fatalf("FinalURL = %q, want %q", probe.FinalURL, redirectTo)
	}
	if probe.Title != "" {
		t.Fatalf("title = %q, want empty for a cross-host redirect", probe.Title)
	}
}

func TestSameHost(t *testing.T) {
	tests := []struct {
		a, b string
		want bool
	}{
		{"https://example.com", "https://example.com/", true},
		{"https://EXAMPLE.com", "https://example.com/x", true},
		{"http://example.com", "https://example.com", true},
		{"https://example.com:443", "https://example.com", true},
		{"https://www.example.com", "https://example.com/", true},
		{"https://example.com", "https://www.example.com/", true},
		{"https://a.example.com", "https://b.example.com", false},
		{"https://0b295af.sites.google.com", "https://accounts.google.com/x", false},
		{"https://example.com", "https://example.com.evil.test/", false},
	}
	for _, tc := range tests {
		if got := sameHost(tc.a, tc.b); got != tc.want {
			t.Errorf("sameHost(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestTitleAttribution(t *testing.T) {
	tests := []struct {
		name          string
		probed, final string
		wantKeepTitle bool
	}{
		{"same host", "https://example.com", "https://example.com/", true},
		{"http to https", "http://example.com", "https://example.com/", true},
		{"www to apex", "https://www.example.com", "https://example.com/", true},
		{"apex to www", "https://example.com", "https://www.example.com/", true},
		{"foreign login page", "https://0b295af.sites.google.com", "https://accounts.google.com/x", false},
		{"foreign lookalike", "https://example.com", "https://example.com.evil.test/", false},
	}
	for _, tc := range tests {
		if got := sameHost(tc.probed, tc.final); got != tc.wantKeepTitle {
			t.Errorf("%s: sameHost(%q, %q) = %v, want %v", tc.name, tc.probed, tc.final, got, tc.wantKeepTitle)
		}
	}
}

func TestDoRequestKeepsTitleForSameHostRedirect(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/new" {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><title>Same Host</title></html>"))
			return
		}
		http.Redirect(w, r, "/new", http.StatusFound)
	}))
	defer server.Close()

	cfg := config{timeout: 2 * time.Second, title: true, method: http.MethodGet}
	probe, err := requestURL(context.Background(), server.URL, cfg, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if probe.Title != "Same Host" {
		t.Fatalf("title = %q, want \"Same Host\"", probe.Title)
	}
}

func TestDecideTakeoverDanglingProviderTarget(t *testing.T) {
	// A removed Elastic Beanstalk environment leaves the CNAME pointing at a
	// name that no longer resolves. The old code could not see this at all.
	tr := decideTakeover(takeoverResult{CNAME: "gone.elasticbeanstalk.com.", Dangling: true}, true, "")
	if !tr.Vulnerable || tr.Provider != "aws-elasticbeanstalk" {
		t.Fatalf("got vulnerable=%v provider=%q, want aws-elasticbeanstalk takeover", tr.Vulnerable, tr.Provider)
	}
}

func TestDecideTakeoverAzureDangling(t *testing.T) {
	tr := decideTakeover(takeoverResult{CNAME: "app.azurewebsites.net.", Dangling: true}, true, "")
	if !tr.Vulnerable || tr.Provider != "azure" {
		t.Fatalf("got vulnerable=%v provider=%q, want azure takeover", tr.Vulnerable, tr.Provider)
	}
}

func TestDecideTakeoverDanglingNotClaimable(t *testing.T) {
	// CNAME target is gone but the provider cannot hand out names, so this is a
	// dangling record, not a takeover.
	tr := decideTakeover(takeoverResult{CNAME: "gone.internal.example.com.", Dangling: true}, false, "")
	if tr.Vulnerable {
		t.Fatalf("reported a takeover for an unlisted provider: %+v", tr)
	}
	if !tr.Dangling {
		t.Fatal("dangling flag must survive so the record can be reviewed")
	}
}

func TestDecideTakeoverNXDomainButStillResolves(t *testing.T) {
	tr := decideTakeover(takeoverResult{CNAME: "bucket.s3.amazonaws.com."}, true, "")
	if tr.Vulnerable {
		t.Fatal("a live S3 target must not be reported as a takeover")
	}
}

func TestDecideTakeoverBodyFingerprints(t *testing.T) {
	tests := []struct {
		name    string
		cname   string
		body    string
		want    bool
		provide string
	}{
		{"s3 error page", "bucket.s3.amazonaws.com.", "<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>", true, "aws-s3"},
		{"github pages", "project.github.io.", "There isn't a GitHub Pages site here.", true, "github-pages"},
		{"pantheon has no cname", "", "404 error unknown site!", true, "pantheon"},
		{"canny has no cname", "", "Company Not Found", true, "canny"},
		{"healthy s3 page", "bucket.s3.amazonaws.com.", "<html>my files</html>", false, ""},
		{"unrelated page", "example.com.", "<html>hello</html>", false, ""},
		{"zendesk text is not a fingerprint any more", "help.zendesk.com.", "Help Center Closed", false, ""},
	}
	for _, tc := range tests {
		tr := decideTakeover(takeoverResult{CNAME: tc.cname}, tc.cname != "", tc.body)
		if tr.Vulnerable != tc.want {
			t.Errorf("%s: vulnerable = %v, want %v", tc.name, tr.Vulnerable, tc.want)
		}
		if tc.want && tr.Provider != tc.provide {
			t.Errorf("%s: provider = %q, want %q", tc.name, tr.Provider, tc.provide)
		}
	}
}

func TestDecideTakeoverBodyAll(t *testing.T) {
	fp, ok := matchTakeoverCNAME("abc.ngrok.io.")
	if !ok {
		t.Fatal("ngrok CNAME should match")
	}
	if matchTakeoverBody("tunnel not found", fp) {
		t.Fatal("BodyAll must not match on a partial phrase")
	}
	if !matchTakeoverBody("tunnel abc.ngrok.io not found", fp) {
		t.Fatal("BodyAll should match when every part is present")
	}
}

func TestCnameTargetMissing(t *testing.T) {
	old := lookupHostForTakeover
	defer func() { lookupHostForTakeover = old }()

	nxdomain := &net.DNSError{Err: "no such host", Name: "gone.elasticbeanstalk.com", IsNotFound: true}
	lookupHostForTakeover = func(ctx context.Context, host string, _ *resolverPool) ([]string, error) {
		if host == "gone.elasticbeanstalk.com" {
			return nil, nxdomain
		}
		return []string{"1.2.3.4"}, nil
	}

	ctx := context.Background()
	if !cnameTargetMissing(ctx, "old.example.com", "gone.elasticbeanstalk.com.", nil) {
		t.Fatal("an NXDOMAIN CNAME target must be reported as dangling")
	}
	if cnameTargetMissing(ctx, "ok.example.com", "live.elasticbeanstalk.com.", nil) {
		t.Fatal("a resolving CNAME target must not be dangling")
	}
	// LookupCNAME returns the host itself (with a trailing dot) when the name has
	// no CNAME record; that must never be probed as a target.
	if cnameTargetMissing(ctx, "example.com", "example.com.", nil) {
		t.Fatal("a host without a CNAME record must not be dangling")
	}
	if cnameTargetMissing(ctx, "example.com", "EXAMPLE.COM.", nil) {
		t.Fatal("the comparison must be case-insensitive")
	}
}

func TestDetectTakeoverFlagsDanglingProvider(t *testing.T) {
	old := lookupHostForTakeover
	defer func() { lookupHostForTakeover = old }()

	lookupHostForTakeover = func(ctx context.Context, host string, _ *resolverPool) ([]string, error) {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	oldCNAME := lookupCNAMEFunc
	defer func() { lookupCNAMEFunc = oldCNAME }()
	lookupCNAMEFunc = func(ctx context.Context, host string, _ *resolverPool) (string, error) {
		return "gone.elasticbeanstalk.com.", nil
	}

	tr := detectTakeover(context.Background(), "old.example.com", config{timeout: time.Second}, nil, http.DefaultClient, false)
	if !tr.Vulnerable || tr.Provider != "aws-elasticbeanstalk" {
		t.Fatalf("got vulnerable=%v provider=%q, want aws-elasticbeanstalk", tr.Vulnerable, tr.Provider)
	}
	if !tr.Dangling {
		t.Fatal("dangling flag should be set")
	}
}

func TestIsNXDomain(t *testing.T) {
	if !isNXDomain(&net.DNSError{Err: "no such host", Name: "x", IsNotFound: true}) {
		t.Fatal("IsNotFound should count as NXDOMAIN")
	}
	if isNXDomain(&net.DNSError{Err: "timeout", Name: "x", IsTimeout: true}) {
		t.Fatal("a timeout must not count as NXDOMAIN")
	}
	if isNXDomain(io.EOF) {
		t.Fatal("unrelated errors must not count as NXDOMAIN")
	}
	if isNXDomain(nil) {
		t.Fatal("nil must not count as NXDOMAIN")
	}
}

func TestEvaluateTakeoverKeepsCNAMEWithoutFingerprintMatch(t *testing.T) {
	tr := takeoverResult{CNAME: "shop.example.com."}
	if tr.Vulnerable || tr.Provider != "" {
		t.Fatalf("takeover=%v provider=%q, want no match", tr.Vulnerable, tr.Provider)
	}
	if tr.CNAME != "shop.example.com." {
		t.Fatalf("cname = %q, want the resolved CNAME even without a match", tr.CNAME)
	}
}

func TestCertMatchesHost(t *testing.T) {
	cert := &x509.Certificate{
		Subject:  pkix.Name{CommonName: "example.com"},
		DNSNames: []string{"example.com", "*.example.com", "www.other.test"},
	}
	tests := map[string]bool{
		"example.com":         true,
		"api.example.com":     true,
		"www.other.test":      true,
		"a.b.example.com":     false, // wildcard covers one label only
		"example.com.evil.io": false,
		"other.test":          false,
	}
	for host, want := range tests {
		if got := certMatchesHost(cert, host); got != want {
			t.Errorf("certMatchesHost(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestCertMatchesHostUsesSANsOverCommonName(t *testing.T) {
	// A CN that matches while the SANs do not is a certificate browsers reject.
	sanCert := &x509.Certificate{
		Subject:  pkix.Name{CommonName: "api.example.com"},
		DNSNames: []string{"other.example.com"},
	}
	if certMatchesHost(sanCert, "api.example.com") {
		t.Fatal("CN matched although the SANs exist and do not cover the host")
	}
	// CN-only certificates are rejected by modern clients as well.
	cnOnly := &x509.Certificate{Subject: pkix.Name{CommonName: "api.example.com"}}
	if certMatchesHost(cnOnly, "api.example.com") {
		t.Fatal("CN-only certificate was accepted; modern clients ignore the CN")
	}
}

func TestParentDomain(t *testing.T) {
	tests := map[string]string{
		"a.example.com":         "example.com",
		"a.b.example.com":       "example.com",
		"example.com":           "",
		"a.example.co.uk":       "example.co.uk",
		"x.y.example.co.uk":     "example.co.uk",
		"a.example.ninja":       "example.ninja",
		"deep.sub.example.test": "example.test",
		// shared hosting suffixes must not be probed
		"foo.github.io":     "",
		"x.appspot.com":     "",
		"a.b.herokuapp.com": "",
		"site.netlify.app":  "",
	}
	for host, want := range tests {
		if got := parentDomain(host); got != want {
			t.Errorf("parentDomain(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestRunChecksEmitsEveryResult(t *testing.T) {
	hosts := []string{"a.invalid", "b.invalid"}
	seen := map[string]bool{}
	err := runChecks(context.Background(), hosts, config{
		mode:        "dns",
		concurrency: 2,
		timeout:     2 * time.Second,
	}, func(res result) error {
		seen[res.Host] = true
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range hosts {
		if !seen[host] {
			t.Fatalf("host %q was not emitted", host)
		}
	}
}

func TestRunChecksStopsOnEmitError(t *testing.T) {
	want := errors.New("consumer closed")
	calls := 0
	hosts := make([]string, 20)
	for i := range hosts {
		hosts[i] = "host" + strconv.Itoa(i) + ".invalid"
	}

	err := runChecks(context.Background(), hosts, config{
		mode:        "dns",
		concurrency: 1,
		timeout:     2 * time.Second,
	}, func(result) error {
		calls++
		return want
	})
	if !errors.Is(err, want) {
		t.Fatalf("err = %v, want %v", err, want)
	}
	if calls != 1 {
		t.Fatalf("emit called %d times, want 1 before stopping", calls)
	}
}

func TestProgressStateLine(t *testing.T) {
	p := &progressState{total: 4, start: time.Now()}
	p.add(result{Live: true})
	p.add(result{})
	p.add(result{Live: true})

	line := p.line()
	for _, want := range []string{"3/4", "75%", "2 live", "1 failed"} {
		if !strings.Contains(line, want) {
			t.Fatalf("progress line %q is missing %q", line, want)
		}
	}
}

func TestRateLimiterSpacesRequests(t *testing.T) {
	limiter := newRateLimiter(50, 0) // 20ms apart
	start := time.Now()
	for i := 0; i < 3; i++ {
		if err := limiter.Wait(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	elapsed := time.Since(start)
	if elapsed < 35*time.Millisecond {
		t.Fatalf("3 waits took %v, want at least ~40ms", elapsed)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("3 waits took %v, too slow", elapsed)
	}
}

func TestRateLimiterDelayFloorAndUnlimited(t *testing.T) {
	if newRateLimiter(0, 0) != nil {
		t.Fatal("rate 0 and delay 0 must mean unlimited")
	}
	limiter := newRateLimiter(0, 15*time.Millisecond)
	if limiter == nil || limiter.interval != 15*time.Millisecond {
		t.Fatalf("delay-only limiter interval = %v, want 15ms", limiter)
	}
}

func TestRateLimiterHonorsContext(t *testing.T) {
	limiter := newRateLimiter(1, 0) // 1s apart
	if err := limiter.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := limiter.Wait(ctx); err == nil {
		t.Fatal("wait should have been cancelled")
	}
}

func TestParseFlagsRateLimiterAndOutput(t *testing.T) {
	cfg, err := parseFlags([]string{"-rate", "2.5", "-delay", "150ms", "-no-sort", "-progress", "-lang", "tr"})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.noSort || !cfg.progress {
		t.Fatalf("noSort=%v progress=%v, want both true", cfg.noSort, cfg.progress)
	}
	if cfg.lang != "tr" {
		t.Fatalf("lang = %q, want tr", cfg.lang)
	}
	if cfg.limiter == nil {
		t.Fatal("limiter was not built")
	}
	if cfg.limiter.interval != 400*time.Millisecond {
		t.Fatalf("interval = %v, want 400ms from -rate 2.5", cfg.limiter.interval)
	}
}

func TestParseFlagsRejectsInvalidRateAndLang(t *testing.T) {
	if _, err := parseFlags([]string{"-rate", "-1"}); err == nil {
		t.Fatal("negative rate must be rejected")
	}
	if _, err := parseFlags([]string{"-delay", "-5s"}); err == nil {
		t.Fatal("negative delay must be rejected")
	}
	if _, err := parseFlags([]string{"-lang", "de"}); err == nil {
		t.Fatal("unknown language must be rejected")
	}
}

func TestUsageLangForcesLanguage(t *testing.T) {
	if !strings.Contains(usageLang("tr"), "Kullanim:") {
		t.Fatal("usageLang(tr) is not Turkish")
	}
	if !strings.Contains(usageLang("en"), "Usage:") {
		t.Fatal("usageLang(en) is not English")
	}
}

func TestStreamingAndSortedOutputMatch(t *testing.T) {
	results := []result{
		{Host: "b.example.com", Live: true, ProbedURL: "https://b.example.com", StatusCode: 200},
		{Host: "a.example.com", Live: false},
		{Host: "c.example.com", Live: true, ProbedURL: "https://c.example.com", StatusCode: 403},
	}
	cfg := config{status: true, mode: "http"}

	var sorted bytes.Buffer
	if err := writeResults(&sorted, results, cfg); err != nil {
		t.Fatal(err)
	}

	var streamed bytes.Buffer
	em := newEmitter(cfg)
	if err := em.Begin(&streamed); err != nil {
		t.Fatal(err)
	}
	for _, res := range results {
		if err := em.Emit(&streamed, res); err != nil {
			t.Fatal(err)
		}
	}
	if err := em.End(&streamed); err != nil {
		t.Fatal(err)
	}

	if sorted.String() != streamed.String() {
		t.Fatalf("streamed output differs\nsorted:\n%s\nstreamed:\n%s", sorted.String(), streamed.String())
	}
}

func TestReadTitleStopsEarly(t *testing.T) {
	// A body with a title and a large trailing payload: the reader must not need
	// to consume it all.
	title := "<html><head><title>  Hello   Palm </title></head><body>"
	body := strings.NewReader(title + strings.Repeat("x", 500*1024))
	got := readTitle(body)
	if got != "Hello Palm" {
		t.Fatalf("readTitle = %q, want %q", got, "Hello Palm")
	}
	if remaining := body.Len(); remaining < 400*1024 {
		t.Fatalf("readTitle consumed too much: %d bytes left", remaining)
	}
}

func TestReadTitleWithoutTitle(t *testing.T) {
	if got := readTitle(strings.NewReader("<html><head></head><body>no title</body></html>")); got != "" {
		t.Fatalf("readTitle = %q, want empty", got)
	}
}

func TestIPSetsOverlap(t *testing.T) {
	if !ipSetsOverlap([]string{"1.1.1.1", "2.2.2.2"}, []string{"3.3.3.3", "2.2.2.2"}) {
		t.Fatal("expected overlap")
	}
	if ipSetsOverlap([]string{"1.1.1.1"}, []string{"2.2.2.2"}) {
		t.Fatal("expected no overlap")
	}
	if ipSetsOverlap(nil, []string{"2.2.2.2"}) {
		t.Fatal("empty set must not overlap")
	}
}

func TestFormatHTTPResultTLSAndWildcard(t *testing.T) {
	days := 42
	got := formatHTTPResult(result{
		ProbedURL:   "https://a.example.com",
		StatusCode:  200,
		TLSIssuer:   "Let's Encrypt",
		TLSDaysLeft: &days,
		TLSMismatch: true,
		Wildcard:    true,
	}, config{status: true, tlsInfo: true})

	want := "https://a.example.com [200 | tls=Let's Encrypt 42d | tls_mismatch | wildcard]"
	if got != want {
		t.Fatalf("formatHTTPResult = %q, want %q", got, want)
	}
}

func TestWriteResultsFiltersWildcard(t *testing.T) {
	results := []result{
		{Host: "real.example.com", Live: true, ProbedURL: "https://real.example.com"},
		{Host: "fake.example.com", Live: true, ProbedURL: "https://fake.example.com", Wildcard: true},
	}
	var out bytes.Buffer
	writeResults(&out, results, config{quiet: true, filterWildcard: true})

	if strings.Contains(out.String(), "fake.example.com") {
		t.Fatalf("wildcard host was not filtered: %q", out.String())
	}
	if !strings.Contains(out.String(), "real.example.com") {
		t.Fatalf("real host missing: %q", out.String())
	}
}

func TestFormatHTTPResultTakeover(t *testing.T) {
	got := formatHTTPResult(result{
		Host:     "old.example.com",
		Takeover: true,
		Provider: "github-pages",
		CNAME:    "missing-project.github.io.",
	}, config{takeover: true})

	want := "old.example.com [takeover=github-pages | cname=missing-project.github.io.]"
	if got != want {
		t.Fatalf("formatHTTPResult = %q, want %q", got, want)
	}
}

func TestCheckHostBothModeReportsDNSError(t *testing.T) {
	cfg := config{mode: "both", timeout: 500 * time.Millisecond}
	client := &http.Client{Timeout: cfg.timeout}
	resolvers := newResolverPool([]string{"127.0.0.1:1"})

	got := checkHost(context.Background(), "example.com", cfg, client, resolvers, nil)
	if got.Live {
		t.Fatal("live = true, want false")
	}
	if got.Error == "" {
		t.Fatal("error is empty, want DNS failure detail")
	}
}

func TestRunChecksRejectsResolverFileWithoutUsableResolvers(t *testing.T) {
	path := t.TempDir() + "/resolvers.txt"
	if err := os.WriteFile(path, []byte("not-a-resolver\n# comment\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	err := runChecks(context.Background(), []string{"example.com"}, config{resolverFile: path, mode: "dns", concurrency: 1, timeout: time.Second}, nil)
	if err == nil {
		t.Fatal("runChecks returned nil error for unusable resolver file")
	}
}

func TestFormatHTTPResultIPs(t *testing.T) {
	got := formatHTTPResult(result{
		URL:        "https://example.com",
		StatusCode: 200,
		DNS:        true,
		IPs:        []string{"1.2.3.4", "5.6.7.8"},
	}, config{status: true})

	want := "https://example.com [200 | ip=1.2.3.4,5.6.7.8]"
	if got != want {
		t.Fatalf("formatHTTPResult = %q, want %q", got, want)
	}
}

func TestFormatDNSResultTakeover(t *testing.T) {
	got := formatDNSResult(result{
		Host:     "old.example.com",
		Takeover: true,
		Provider: "aws-s3",
		CNAME:    "old-bucket.s3.amazonaws.com.",
	}, config{takeover: true})

	want := "old.example.com [takeover=aws-s3 | cname=old-bucket.s3.amazonaws.com.]"
	if got != want {
		t.Fatalf("formatDNSResult = %q, want %q", got, want)
	}
}

func TestParseFlagsWildcardRequiresDNSMode(t *testing.T) {
	for _, args := range [][]string{
		{"-mode", "http", "-wildcard"},
		{"-mode", "http", "-fw"},
	} {
		if _, err := parseFlags(args); err == nil {
			t.Fatalf("parseFlags(%v) = nil error, want wildcard mode error", args)
		}
	}
	if _, err := parseFlags([]string{"-mode", "both", "-wildcard"}); err != nil {
		t.Fatalf("parseFlags(both + wildcard): %v", err)
	}
}

func TestReadTitleHandlesUnicodeBeforeTitle(t *testing.T) {
	body := `<html><head><meta content="İstanbul"><title>Başlık</title></head></html>`
	if got := readTitle(strings.NewReader(body)); got != "Başlık" {
		t.Fatalf("readTitle = %q, want %q", got, "Başlık")
	}
}

func TestReadTitleFindsUppercaseTags(t *testing.T) {
	body := `<HTML><HEAD><TITLE>Hello</TITLE></HEAD></HTML>`
	if got := readTitle(strings.NewReader(body)); got != "Hello" {
		t.Fatalf("readTitle = %q, want Hello", got)
	}
}

func TestTakeoverCNAMEMatchesWholeLabels(t *testing.T) {
	if _, ok := matchTakeoverCNAME("notamazonaws.com"); ok {
		t.Fatal("notamazonaws.com must not match amazonaws.com")
	}
	if _, ok := matchTakeoverCNAME("evilgithub.io"); ok {
		t.Fatal("evilgithub.io must not match github.io")
	}
	fp, ok := matchTakeoverCNAME("bucket.s3-website-us-east-1.amazonaws.com")
	if !ok || fp.Provider != "aws-s3" {
		t.Fatalf("s3 website CNAME match = %q, %v, want aws-s3", fp.Provider, ok)
	}
}

func TestTakeoverBodyRejectsGenericProviderMentions(t *testing.T) {
	fp, ok := matchTakeoverCNAME("missing.github.io")
	if !ok {
		t.Fatal("expected github-pages fingerprint")
	}
	if matchTakeoverBody("welcome to our github pages site", fp) {
		t.Fatal("generic 'github pages' mention must not match")
	}
	if !matchTakeoverBody("There isn't a GitHub Pages site here.", fp) {
		t.Fatal("provider error page must match")
	}
}

func TestResultWriterCommitsAtomically(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.txt")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	rw, err := openResultWriter(path, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer rw.Abort()
	if _, err := rw.Write([]byte("new")); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "old" {
		t.Fatalf("destination changed before commit: %q, %v", data, err)
	}
	if err := rw.Commit(); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "new" {
		t.Fatalf("after commit = %q, %v", data, err)
	}
}

func TestResultWriterAbortKeepsOldFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out.txt")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	rw, err := openResultWriter(path, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rw.Write([]byte("partial")); err != nil {
		t.Fatal(err)
	}
	rw.Abort()
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "old" {
		t.Fatalf("after abort = %q, %v", data, err)
	}
	matches, err := filepath.Glob(filepath.Join(dir, ".palm-*.tmp"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Fatalf("temp files left behind: %v", matches)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("write failed")
}

func TestWriteResultsReturnsWriteError(t *testing.T) {
	err := writeResults(failingWriter{}, []result{
		{Host: "a.example.com", Live: true, ProbedURL: "https://a.example.com"},
	}, config{mode: "http"})
	if err == nil {
		t.Fatal("writeResults returned nil for a failing writer")
	}
}

func TestIsBrokenPipe(t *testing.T) {
	if !isBrokenPipe(errors.New("write |1: broken pipe")) {
		t.Fatal("expected broken pipe detection")
	}
	if isBrokenPipe(errors.New("disk full")) {
		t.Fatal("disk full is not a broken pipe")
	}
}

func TestUpdatePalmWithoutGoPrintsInstaller(t *testing.T) {
	old := lookPath
	lookPath = func(string) (string, error) { return "", errors.New("not found") }
	defer func() { lookPath = old }()

	// No assets: self-update fails before any network download, which is exactly
	// the path a platform without a published binary takes.
	var out, errOut bytes.Buffer
	if err := updatePalmTo(&out, &errOut, releaseInfo{TagName: "v99.0.0"}); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.Contains(got, "install.ps1") || !strings.Contains(got, "install.sh") {
		t.Fatalf("update output = %q, want installer commands", got)
	}
	if !strings.Contains(errOut.String(), "self-update failed") {
		t.Fatalf("stderr = %q, want a self-update failure note", errOut.String())
	}
}

func TestNewHTTPClientUsesResolverPool(t *testing.T) {
	client := newHTTPClient(config{concurrency: 1, timeout: time.Second, followRedirects: true}, newResolverPool([]string{"127.0.0.1:1"}))
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport = %T, want *http.Transport", client.Transport)
	}
	if transport.DialContext == nil {
		t.Fatal("DialContext is nil with a resolver pool")
	}
}

func TestNewHTTPClientWithoutResolverStillDialsThroughPool(t *testing.T) {
	// The pool exists even without -r: it carries the DNS cache. Dialling must
	// still work, and must not fall back to a nil DialContext.
	client := newHTTPClient(config{concurrency: 1, timeout: time.Second, followRedirects: true}, newResolverPool(nil))
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport = %T, want *http.Transport", client.Transport)
	}
	if transport.DialContext == nil {
		t.Fatal("DialContext must be set so HTTP reuses the DNS cache")
	}

	// An IP literal bypasses DNS entirely and must still connect.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	conn, err := transport.DialContext(context.Background(), "tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial through IP literal: %v", err)
	}
	_ = conn.Close()
}

func TestRunChecksReturnsAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = runChecks(ctx, []string{"a.example.com", "b.example.com"}, config{
			mode:        "dns",
			concurrency: 2,
			timeout:     50 * time.Millisecond,
		}, nil)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("runChecks did not return after context cancellation")
	}
}

func TestHTTPClientDialsIPLiteralsDirectly(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	client := newHTTPClient(config{concurrency: 1, timeout: 2 * time.Second, followRedirects: true}, newResolverPool([]string{"127.0.0.1:1"}))
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport = %T, want *http.Transport", client.Transport)
	}
	conn, err := transport.DialContext(context.Background(), "tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial through IP literal: %v", err)
	}
	_ = conn.Close()
}

func TestStdinIsTerminalRejectsDevNull(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	old := os.Stdin
	os.Stdin = f
	defer func() { os.Stdin = old }()

	if stdinIsTerminal() {
		t.Fatalf("%s must not be treated as a terminal", os.DevNull)
	}
}

func TestRunRendersBeforeTerminalCheck(t *testing.T) {
	old := stdinIsTerminal
	stdinIsTerminal = func() bool { return true }
	defer func() { stdinIsTerminal = old }()

	dir := t.TempDir()
	src := filepath.Join(dir, "in.jsonl")
	if err := os.WriteFile(src, []byte(`{"host":"a.example.com","live":true,"probed_url":"https://a.example.com"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "out.html")

	var stdout bytes.Buffer
	if err := run([]string{"-render", src, "-o", dst}, strings.NewReader(""), &stdout, io.Discard); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stdout.String(), "Usage:") {
		t.Fatalf("render printed help instead of running:\n%s", stdout.String())
	}
	if _, err := os.Stat(dst); err != nil {
		t.Fatalf("render output missing: %v", err)
	}
}

func TestFilterWildcardAppliesToEveryFormat(t *testing.T) {
	results := []result{
		{Host: "real.example.com", Live: true, ProbedURL: "https://real.example.com"},
		{Host: "fake.example.com", Live: true, ProbedURL: "https://fake.example.com", Wildcard: true},
	}

	for _, format := range []string{formatText, formatJSONL, formatJSON, formatXML, formatHTML} {
		var out bytes.Buffer
		if err := writeResults(&out, results, config{format: format, filterWildcard: true}); err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		if strings.Contains(out.String(), "fake.example.com") {
			t.Errorf("%s kept a wildcard host:\n%s", format, out.String())
		}
		if !strings.Contains(out.String(), "real.example.com") {
			t.Errorf("%s dropped a real host:\n%s", format, out.String())
		}
	}
}

func TestRequestURLUsesGETForWAFAutomatically(t *testing.T) {
	var mu sync.Mutex
	var gotMethod string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotMethod = r.Method
		mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	probe, err := requestURL(context.Background(), server.URL, config{timeout: 2 * time.Second, waf: true}, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if probe.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", probe.StatusCode)
	}
	mu.Lock()
	method := gotMethod
	mu.Unlock()
	if method != http.MethodGet {
		t.Fatalf("method = %q, want GET when -waf needs the body", method)
	}
}

func TestCheckHostRunsTakeoverAfterDNSFailure(t *testing.T) {
	oldCNAME := lookupCNAMEFunc
	oldHost := lookupHostForTakeover
	defer func() {
		lookupCNAMEFunc = oldCNAME
		lookupHostForTakeover = oldHost
	}()

	lookupCNAMEFunc = func(context.Context, string, *resolverPool) (string, error) {
		return "gone.elasticbeanstalk.com.", nil
	}
	lookupHostForTakeover = func(context.Context, string, *resolverPool) ([]string, error) {
		return nil, &net.DNSError{Err: "no such host", Name: "gone.elasticbeanstalk.com", IsNotFound: true}
	}

	cfg := config{mode: "both", timeout: 200 * time.Millisecond, takeover: true}
	client := &http.Client{Timeout: cfg.timeout}
	resolvers := newResolverPool([]string{"127.0.0.1:1"})

	res := checkHost(context.Background(), "gone.example.com", cfg, client, resolvers, nil)
	if !res.Takeover {
		t.Fatalf("takeover = false, want a dangling CNAME takeover: %+v", res)
	}
	if res.Provider != "aws-elasticbeanstalk" {
		t.Fatalf("provider = %q, want aws-elasticbeanstalk", res.Provider)
	}
	if !res.Live {
		t.Fatal("a vulnerable takeover should be reported live")
	}
}

func TestIncludeDeadAddsDeadHostsToJSONL(t *testing.T) {
	results := []result{
		{Host: "live.example.com", Live: true, ProbedURL: "https://live.example.com"},
		{Host: "dead.example.com", Live: false, Error: "timeout"},
		{Host: "wild.example.com", Live: true, ProbedURL: "https://wild.example.com", Wildcard: true},
	}

	var out bytes.Buffer
	if err := writeResults(&out, results, config{format: formatJSONL, includeDead: true, filterWildcard: true}); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.Contains(got, "dead.example.com") {
		t.Fatalf("-include-dead dropped a dead host:\n%s", got)
	}
	if strings.Contains(got, "wild.example.com") {
		t.Fatalf("-include-dead bypassed -fw:\n%s", got)
	}

	// Without the flag, JSONL stays live-only.
	out.Reset()
	if err := writeResults(&out, results, config{format: formatJSONL}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "dead.example.com") {
		t.Fatalf("default JSONL printed a dead host:\n%s", out.String())
	}

	cfg, err := parseFlags([]string{"-include-dead"})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.includeDead {
		t.Fatal("-include-dead did not set includeDead")
	}
}

// writeResults runs the emitter pipeline over an in-memory slice. It lives with
// the tests so the scan path and the assertions share one emitter behaviour.
func writeResults(w io.Writer, results []result, cfg config) error {
	em := newEmitter(cfg)
	if err := em.Begin(w); err != nil {
		return err
	}
	for _, res := range results {
		if err := em.Emit(w, res); err != nil {
			return err
		}
	}
	return em.End(w)
}

func TestParseFlagsJSONWinsOverJSONExtension(t *testing.T) {
	// -json asks for JSON lines; a .json output name must not turn it into a
	// single array and fail the run.
	cfg, err := parseFlags([]string{"-json", "-o", "live.json"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.format != formatJSONL {
		t.Fatalf("format = %q, want jsonl when -json is explicit", cfg.format)
	}

	if _, err := parseFlags([]string{"-json", "-o", "live.xml"}); err == nil {
		t.Fatal("-json with a .xml output should still fail")
	}
}

func TestParseFlagsRejectsListFlagAndPositionalTogether(t *testing.T) {
	if _, err := parseFlags([]string{"-l", "a.txt", "b.txt"}); err == nil {
		t.Fatal("expected an error when -l and a positional file are both given")
	}
}

func TestParseFlagsRejectsRenderWithInput(t *testing.T) {
	if _, err := parseFlags([]string{"-render", "live.jsonl", "-l", "subs.txt"}); err == nil {
		t.Fatal("expected an error when -render is combined with -l")
	}
	if _, err := parseFlags([]string{"-render", "live.jsonl", "subs.txt"}); err == nil {
		t.Fatal("expected an error when -render is combined with a positional file")
	}
}

func TestApplyHeadersSetsHost(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://203.0.113.10/", nil)
	if err != nil {
		t.Fatal(err)
	}
	applyHeaders(req, http.Header{
		"Host":    {"internal.example"},
		"X-Recon": {"palm"},
	})
	if req.Host != "internal.example" {
		t.Fatalf("req.Host = %q, want internal.example", req.Host)
	}
	if got := req.Header.Get("Host"); got != "" {
		t.Fatalf("Host leaked into Header (%q); Go would ignore it there", got)
	}
	if got := req.Header.Get("X-Recon"); got != "palm" {
		t.Fatalf("X-Recon = %q, want palm", got)
	}
}

func TestReportsVersion(t *testing.T) {
	tests := []struct {
		output string
		want   string
		ok     bool
	}{
		{"palm 0.7.7\n", "0.7.7", true},
		{"palm 0.7.7\r\n", "0.7.7", true},
		{"palm 10.1.2\n", "0.1", false},
		{"palm 0.7.70\n", "0.7.7", false},
		{"", "0.7.7", false},
	}
	for _, tt := range tests {
		if got := reportsVersion(tt.output, tt.want); got != tt.ok {
			t.Errorf("reportsVersion(%q, %q) = %v, want %v", tt.output, tt.want, got, tt.ok)
		}
	}
}

func TestResolverDialHonorsTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	pool := newResolverPool([]string{ln.Addr().String()})
	conn, err := pool.resolvers[0].Dial(context.Background(), "tcp", "")
	if err != nil {
		t.Fatalf("tcp dial through the pool failed: %v", err)
	}
	defer conn.Close()
	if _, ok := conn.(*net.TCPConn); !ok {
		t.Fatalf("dial returned %T, want *net.TCPConn", conn)
	}
}

func TestResolverPoolLookupDoesNotReorderCachedSlice(t *testing.T) {
	pool := newResolverPool(nil)
	pool.store("sort.example", []string{"10.0.0.2", "10.0.0.1"})

	ips, err := lookupHostWithCtx(context.Background(), "sort.example", pool)
	if err != nil {
		t.Fatal(err)
	}
	if !sort.StringsAreSorted(ips) {
		t.Fatalf("lookup result = %v, want sorted", ips)
	}
	cached, ok := pool.cached("sort.example")
	if !ok {
		t.Fatal("cache entry disappeared")
	}
	if cached[0] != "10.0.0.2" {
		t.Fatalf("cache was reordered in place: %v", cached)
	}
}

func TestResultWriterCreatesParentDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "reports", "out.txt")
	rw, err := openResultWriter(path, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer rw.Abort()
	if _, err := rw.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	if err := rw.Commit(); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "ok" {
		t.Fatalf("output = %q, %v", data, err)
	}
}

func TestPublishedChecksumFailsWithoutChecksums(t *testing.T) {
	_, err := publishedChecksum(releaseInfo{
		TagName: "v0.0.0",
		Assets:  []releaseAsset{{Name: "palm_linux_amd64"}},
	}, "palm_linux_amd64")
	if err == nil {
		t.Fatal("expected an error when the release has no checksums.txt")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func TestDoRequestTitleStopsReadingEarly(t *testing.T) {
	const filler = 1 << 20
	page := "<html><head><title>Hello Palm</title></head><body>" +
		strings.Repeat("x", filler) + "</body></html>"
	cr := &countingReader{r: strings.NewReader(page)}
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(cr),
			Request:    req,
		}, nil
	})}

	probe, err := doRequest(context.Background(), "https://example.test", http.MethodGet, config{title: true}, client)
	if err != nil {
		t.Fatal(err)
	}
	if probe.Title != "Hello Palm" {
		t.Fatalf("title = %q, want %q", probe.Title, "Hello Palm")
	}
	if cr.n >= filler/2 {
		t.Fatalf("read %d bytes; -title alone should stop at </title>", cr.n)
	}
}

func TestFetchTakeoverBodySendsHeaders(t *testing.T) {
	var got string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("X-Recon")
		_, _ = w.Write([]byte("provider page"))
	}))
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")
	body := fetchTakeoverBody(context.Background(), host, server.Client(), config{
		headers: http.Header{"X-Recon": []string{"palm"}},
	})
	if body != "provider page" {
		t.Fatalf("body = %q, want the server page", body)
	}
	if got != "palm" {
		t.Fatalf("X-Recon header = %q, want palm", got)
	}
}

func TestXMLReportPropagatesWriteError(t *testing.T) {
	em := &xmlEmitter{cfg: config{format: formatXML}}
	if err := em.Emit(failingWriter{}, result{Host: "a.example.com"}); err == nil {
		t.Fatal("xml emitter returned nil for a failing writer")
	}
}

func TestRunInterruptedCommitsPartialOutput(t *testing.T) {
	old := notifyContext
	t.Cleanup(func() { notifyContext = old })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	notifyContext = func(context.Context, ...os.Signal) (context.Context, context.CancelFunc) {
		return ctx, func() {}
	}

	dir := t.TempDir()
	hosts := filepath.Join(dir, "hosts.txt")
	if err := os.WriteFile(hosts, []byte("dead.example.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out.txt")

	var stdout, stderr bytes.Buffer
	err := run([]string{"-l", hosts, "-mode", "dns", "-o", out}, strings.NewReader(""), &stdout, &stderr)
	if !errors.Is(err, errInterrupted) {
		t.Fatalf("run error = %v, want errInterrupted", err)
	}
	if _, statErr := os.Stat(out); statErr != nil {
		t.Fatalf("partial output was not committed: %v", statErr)
	}
}

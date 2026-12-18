package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHTTPGet(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.Write([]byte("body"))
		case "/moved":
			http.Redirect(w, r, "/ok", http.StatusFound)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()
	if rd := HTTPGet(context.Background(), srv.URL+"/ok"); rd.Err != nil || rd.Out != "body" {
		t.Fatalf("ok: %+v", rd)
	}
	for _, path := range []string{"/moved", "/down"} {
		if rd := HTTPGet(context.Background(), srv.URL+path); rd.Err == nil {
			t.Errorf("%s: accepted %q", path, rd.Out)
		}
	}
}

func TestHTTPGetBearer(t *testing.T) {
	const tok = "s3cret-token"
	var gotAuth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = append(gotAuth, r.Header.Get("Authorization"))
		if r.Header.Get("Authorization") != "Bearer "+tok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Write([]byte("body"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// trailing newline is trimmed
	if rd := HTTPGetBearer(write("ok", tok+"\n"))(context.Background(), srv.URL+"/v1/info"); rd.Err != nil || rd.Out != "body" {
		t.Fatalf("ok: %+v", rd)
	}
	// a plain Get sends no header and is refused
	if rd := HTTPGet(context.Background(), srv.URL+"/v1/info"); rd.Err == nil {
		t.Fatal("plain get accepted")
	}
	if gotAuth[len(gotAuth)-1] != "" {
		t.Errorf("plain get sent %q", gotAuth[len(gotAuth)-1])
	}
	// wrong token: error names the status, never the token
	rd := HTTPGetBearer(write("bad", "other"))(context.Background(), srv.URL+"/v1/info")
	if rd.Err == nil || strings.Contains(rd.Err.Error(), "other") || strings.Contains(rd.Err.Error(), tok) {
		t.Errorf("bad token: %+v", rd)
	}
	// empty, inner whitespace and missing files fail before any request
	n := len(gotAuth)
	for name, content := range map[string]string{"empty": "\n", "ws": "a b"} {
		rd := HTTPGetBearer(write(name, content))(context.Background(), srv.URL+"/v1/info")
		if rd.Err == nil || strings.Contains(rd.Err.Error(), "a b") {
			t.Errorf("%s: %+v", name, rd)
		}
	}
	if rd := HTTPGetBearer(filepath.Join(dir, "missing"))(context.Background(), srv.URL); rd.Err == nil {
		t.Error("missing file accepted")
	}
	if len(gotAuth) != n {
		t.Errorf("requests were sent for a bad token file")
	}
}

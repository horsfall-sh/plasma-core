package main

import (
	"context"
	"net/http"
	"net/http/httptest"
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

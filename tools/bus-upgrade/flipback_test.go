package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFlipbackStatementIsTheStores(t *testing.T) {
	src, err := os.ReadFile("../../store/plasma-core-store/src/sql/mod.rs")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), `"`+fenceAdvanceSQL+`"`) {
		t.Fatal("the driver's advance is not the statement the store serves")
	}
}

func TestStoreFlipback(t *testing.T) {
	ok := `{"results":[{"type":"ok","response":{"type":"batch","result":{"step_results":[{"cols":[],"rows":[],"affected_row_count":1,"last_insert_rowid":null}],"step_errors":[null]}}},{"type":"ok","response":{"type":"close"}}]}`
	var auth, body string
	status, answer := http.StatusOK, `{"results":[{"type":"ok","response":{"type":"batch","result":{"step_results":[{"cols":[],"rows":[],"affected_row_count":1,"last_insert_rowid":null}],"step_errors":[null]}}},{"type":"ok","response":{"type":"close"}}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		auth, body = r.Header.Get("Authorization"), r.URL.Path+" "+string(b)
		w.WriteHeader(status)
		io.WriteString(w, answer)
	}))
	defer srv.Close()
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	send := storeFlipback(srv.URL+"/", file)
	if err := send(context.Background(), "blue", 5); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"/v3/pipeline ", `"value":"blue"`, `"value":"5"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("request lacks %q: %s", want, body)
		}
	}
	if auth != "Bearer tok" {
		t.Fatalf("authorization %q", auth)
	}
	// A refusal is a 200: the 403 case below is a different failure and must not stand in for it.
	status = http.StatusOK
	for name, bad := range map[string]string{
		"step_errors": `{"results":[{"type":"ok","response":{"type":"batch","result":{"step_results":[null],"step_errors":[{"message":"flipback: no"}]}}}]}`,
		"error type":  `{"results":[{"type":"error","error":{"message":"denied"}}]}`,
		"no batch":    `{"results":[{"type":"ok"}]}`,
		"not json":    `refused`,
		"empty":       `{"results":[]}`,
	} {
		answer = bad
		if err := send(context.Background(), "blue", 5); err == nil {
			t.Fatalf("a 200 refused as %q passed", name)
		}
	}
	answer = ok
	status = http.StatusForbidden
	if err := send(context.Background(), "blue", 5); err == nil {
		t.Fatal("a 403 passed")
	}
}

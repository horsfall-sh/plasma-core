package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// busClient dials the bus itself: no proxy and no redirect. Connections are not
// reused, because a kept one would still reach the old slot after a flip.
var busClient = &http.Client{
	Timeout: 5 * time.Second,
	Transport: &http.Transport{
		DialContext:       (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
		DisableKeepAlives: true,
	},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// HTTPGet is the Driver's Get without credentials. Anything but 200 is an error.
func HTTPGet(ctx context.Context, url string) Read { return httpGet(ctx, url, "") }

// HTTPGetBearer is the Driver's Get when the bus gates /v1/info behind the
// info_token variable. The token is read from tokenFile on every call (a rotated
// file is picked up), trimmed, sent only as an Authorization: Bearer header, and
// never put in an error or a log line.
func HTTPGetBearer(tokenFile string) func(ctx context.Context, url string) Read {
	return func(ctx context.Context, url string) Read {
		raw, err := os.ReadFile(tokenFile)
		if err != nil {
			return Read{Err: fmt.Errorf("info token file: %w", err)}
		}
		token := strings.TrimSpace(string(raw))
		if token == "" || strings.ContainsAny(token, " \t\r\n") {
			return Read{Err: fmt.Errorf("info token file %s: empty or contains whitespace", tokenFile)}
		}
		return httpGet(ctx, url, token)
	}
}

func httpGet(ctx context.Context, url, token string) Read {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return Read{Err: err}
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := busClient.Do(req)
	if err != nil {
		return Read{Err: err}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return Read{Err: fmt.Errorf("GET %s: %s", url, res.Status)}
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	return Read{Out: string(body), Err: err}
}

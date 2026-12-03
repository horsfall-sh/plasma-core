package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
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

// HTTPGet is the Driver's Get. Anything but 200 is an error.
func HTTPGet(ctx context.Context, url string) Read {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return Read{Err: err}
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

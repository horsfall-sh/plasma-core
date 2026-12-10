package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// fenceAdvanceSQL is plasma_core_store::sql::FENCE_ADVANCE. The store serves it by exact text.
const fenceAdvanceSQL = "UPDATE fence SET prev = slot, slot = ?1, epoch = epoch + 1 WHERE id = 1 AND epoch = ?2 AND slot <> ?1"

// storeFlipback sends the one statement the driver store token may run, for a new
// slot too dead to hand the fence back. The server bounds it: to the previous slot,
// once, within 15 minutes. The caller reads the fence row: that, not this answer,
// says whether it moved.
func storeFlipback(url, tokenFile string) func(ctx context.Context, to string, epoch uint64) error {
	return func(ctx context.Context, to string, epoch uint64) error {
		token, err := os.ReadFile(tokenFile)
		if err != nil {
			return fmt.Errorf("flipback token: %w", err)
		}
		type obj = map[string]any
		body, err := json.Marshal(obj{"baton": nil, "requests": []obj{
			{"type": "batch", "batch": obj{"steps": []obj{{"stmt": obj{
				"sql": fenceAdvanceSQL, "want_rows": false,
				"args": []obj{
					{"type": "text", "value": to},
					{"type": "integer", "value": strconv.FormatUint(epoch, 10)},
				},
			}}}}},
			{"type": "close"},
		}})
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			strings.TrimRight(url, "/")+"/v3/pipeline", bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
		req.Header.Set("Content-Type", "application/json")
		// A redirect would carry the token somewhere else.
		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		res, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("store flipback: %w", err)
		}
		defer res.Body.Close()
		answer, err := io.ReadAll(io.LimitReader(res.Body, 4096))
		if err != nil {
			return fmt.Errorf("store flipback: %w", err)
		}
		if res.StatusCode != http.StatusOK {
			return fmt.Errorf("store flipback: HTTP %d", res.StatusCode)
		}
		// A refused statement is a 200 whose body says why.
		if bytes.Contains(answer, []byte(`"error"`)) {
			return fmt.Errorf("store flipback refused: %s", answer)
		}
		return nil
	}
}

// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/nomad/honeytoken/event"
)

func TestSlackSelfReportIsEscapedAndMarkedUntrusted(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b)
	}))
	defer srv.Close()
	e := event.Event{
		Type: event.TypeSelfReport, Kind: event.KindVault, Time: time.Now(),
		Source:     event.Source{UserAgent: "x", ReverseDNS: []string{"host.example."}},
		SelfReport: map[string]string{"operator": "<!channel> Evil <https://x|click>"},
	}
	if err := (&Slack{URL: srv.URL, Client: srv.Client()}).Notify(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(got), &body); err != nil {
		t.Fatal(err)
	}
	got = fmt.Sprint(body) // decoded, so JSON's own \u003c escaping doesn't hide anything
	if strings.Contains(got, "<!channel>") || strings.Contains(got, "<https://") || !strings.Contains(got, "&lt;!channel&gt;") {
		t.Fatalf("attacker text not escaped: %s", got)
	}
	for _, w := range []string{"identified itself", "do not trust", "host.example."} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q", w)
		}
	}
}

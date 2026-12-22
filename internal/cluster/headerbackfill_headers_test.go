package cluster

import (
	"bytes"
	"context"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/bongo-project/bongo/internal/mimesafe"
	"github.com/bongo-project/bongo/internal/store"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// The backfill parses only the header block, delivery the whole message. Both
// must read the same Cc and List-Id, or a repaired row would differ from the
// one delivery would have written.
func TestHeadersFromBlobMatchDelivery(t *testing.T) {
	const from = "From: a@example.com\r\n"
	tests := []struct {
		name, raw string
		cc        []string
		listID    string
	}{
		{"plain", from + "Cc: b@example.com, c@example.com\r\nList-Id: Go <go.example.org>\r\n\r\nbody\r\n",
			[]string{"b@example.com", "c@example.com"}, "Go <go.example.org>"},
		{"folded", from + "Cc: b@example.com,\r\n\tc@example.com\r\nList-Id: Go\r\n <go.example.org>\r\n\r\nbody\r\n",
			[]string{"b@example.com", "c@example.com"}, "Go <go.example.org>"},
		{"encoded name holding a comma", from + "Cc: =?UTF-8?Q?M=C3=BCller=2C_J=C3=B6rg?= <j@example.com>\r\nList-Id: =?UTF-8?Q?Gr=C3=BC=C3=9Fe?= <g.example.org>\r\n\r\nbody\r\n",
			[]string{`"Müller, Jörg" <j@example.com>`}, "Grüße <g.example.org>"},
		{"repeated headers, the first counts", from + "Cc: b@example.com\r\nCc: c@example.com\r\nList-Id: <one.example.org>\r\nList-Id: <two.example.org>\r\n\r\nbody\r\n",
			[]string{"b@example.com"}, "<one.example.org>"},
		{"after the content headers of a multipart", from + "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\nCc: b@example.com\r\nList-Id: <m.example.org>\r\n\r\n--b\r\nContent-Type: text/plain\r\nCc: inner@example.com\r\n\r\nx\r\n--b--\r\n",
			[]string{"b@example.com"}, "<m.example.org>"},
		{"bare line feeds", "From: a@example.com\nCc: b@example.com\nList-Id: <lf.example.org>\n\nbody\n",
			[]string{"b@example.com"}, "<lf.example.org>"},
		{"header-like text in the body", from + "\r\nCc: b@example.com\r\nList-Id: <body.example.org>\r\n", nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newFSMTestEnv(t)
			hash, err := env.blobs.Put([]byte(tt.raw))
			if err != nil {
				t.Fatal(err)
			}
			meta := &bongov1.MailMeta{Guid: "g", RawMessage: &bongov1.BlobRef{Hash: hash, Size: int64(len(tt.raw))}}
			listID, cc := newTestHeaderBackfill(env, 1).headersFromBlob(meta)
			if !slices.Equal(cc, tt.cc) || listID != tt.listID {
				t.Errorf("backfill read Cc %q, List-Id %q, want %q, %q", cc, listID, tt.cc, tt.listID)
			}
			full, _, err := mimesafe.ReadEnvelope([]byte(tt.raw))
			if err != nil {
				t.Fatal(err)
			}
			if _, fullCc, fullList := store.MailAddressHeaders(full); !slices.Equal(cc, fullCc) || listID != fullList {
				t.Errorf("backfill read Cc %q, List-Id %q, delivery %q, %q", cc, listID, fullCc, fullList)
			}
		})
	}
}

// A pass that shutdown stops has not done its work, so its log line must not
// say it is complete.
func TestBackfillLogsStoppedPass(t *testing.T) {
	passes := map[string]func(*fsmTestEnv, *slog.Logger, context.Context, func()){
		"header": func(env *fsmTestEnv, l *slog.Logger, ctx context.Context, after func()) {
			b := newTestHeaderBackfill(env, 2)
			b.logger, b.afterBatch = l, after
			b.RunPass(ctx)
		},
		"preview": func(env *fsmTestEnv, l *slog.Logger, ctx context.Context, after func()) {
			b := newTestBackfill(env, 2)
			b.logger, b.afterBatch = l, after
			b.RunPass(ctx)
		},
	}
	for name, run := range passes {
		for _, stop := range []bool{true, false} {
			env := newFSMTestEnv(t)
			if name == "header" {
				seedHeaderMail(t, env, "u1", 5)
			} else {
				seedUnfilledMail(t, env, "u1", 5)
			}
			ctx, cancel := context.WithCancel(context.Background())
			after := func() {}
			if stop {
				after = cancel
			}
			var out bytes.Buffer
			run(env, slog.New(slog.NewTextHandler(&out, nil)), ctx, after)
			cancel()
			want, not := "pass complete", "pass stopped"
			if stop {
				want, not = not, want
			}
			if !strings.Contains(out.String(), name+"-backfill: "+want) || strings.Contains(out.String(), not) {
				t.Errorf("%s, stopped %v: log = %q, want %q", name, stop, out.String(), want)
			}
		}
	}
}

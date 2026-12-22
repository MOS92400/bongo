package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestMergeFloor(t *testing.T) {
	base := []string{"merge-floor", "--target-allow", "127.0.0.1", "--test-domain", "bongo.test",
		"--work-dir", t.TempDir(), "--queries", "3", "--body-bytes", "100"}
	tests := []struct {
		name string
		args []string
		exit int
		rows []string // the floor, size and phase of each row
	}{
		{"waited with churn", []string{"--floors", "10,2000", "--sizes", "10,30", "--churn"}, exitOK,
			[]string{"10 10 grow", "10 30 grow", "10 27 churn", "2000 10 grow", "2000 30 grow", "2000 27 churn"}},
		{"unpaced single documents", []string{"--floors", "10", "--sizes", "10", "--batch", "1", "--unpaced", "--repeats", "2"}, exitOK,
			[]string{"10 10 grow", "10 10 grow"}},
		{"sizes not ascending", []string{"--sizes", "30,10"}, exitRefuse, nil},
		{"floor not a number", []string{"--floors", "ten"}, exitRefuse, nil},
		{"no batch", []string{"--batch", "0"}, exitRefuse, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if got := run(append(append([]string{}, base...), tt.args...), &out, &errOut); got != tt.exit {
				t.Fatalf("exit %d, want %d: %s", got, tt.exit, errOut.String())
			}
			if tt.exit != exitOK {
				return
			}
			lines := strings.Split(strings.TrimSpace(out.String()), "\n")
			columns := len(strings.Split(mergeFloorHeader, "\t"))
			if len(lines) != len(tt.rows)+1 || lines[0] != mergeFloorHeader {
				t.Fatalf("output:\n%s", out.String())
			}
			for i, line := range lines[1:] {
				f := strings.Split(line, "\t")
				if len(f) != columns {
					t.Fatalf("row %q has %d columns, want %d", line, len(f), columns)
				}
				if got := strings.Join(f[:3], " "); got != tt.rows[i] {
					t.Errorf("row %d = %q, want %q", i, got, tt.rows[i])
				}
			}
		})
	}
}

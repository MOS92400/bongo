package handlers

import (
	"strings"
	"testing"
	"time"
)

func TestInlineStyleBlocks(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{"no style block", `<p class="a">x</p>`, `<p class="a">x</p>`},
		{"element", `<style>P { color: red; }</style><p>x</p><b>y</b>`, `<p style="color: red;">x</p><b>y</b>`},
		{"class and id", `<style>.a{color:red} #i{margin:0}</style><p class="b a" id="i">x</p>`, `<p class="b a" id="i" style="margin:0; color:red;">x</p>`},
		{"selector list", `<style>h1, .a {color:red}</style><h1>x</h1><i class="a">y</i>`, `<h1 style="color:red;">x</h1><i class="a" style="color:red;">y</i>`},
		{"own style comes last", `<style>p{color:red}</style><p style="color:blue">x</p>`, `<p style="color:red; color:blue">x</p>`},
		{"class named twice", `<style>.a{color:red}</style><p class="a a">x</p>`, `<p class="a a" style="color:red;">x</p>`},
		{"unsupported selector", `<style>a:hover{color:red}</style><a href="x">y</a>`, `<a href="x">y</a>`},
		{"value is escaped", `<style>p{font:"x><script>"}</style><p>x</p>`, `<p style="font:&#34;x&gt;&lt;script&gt;&#34;;">x</p>`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := inlineStyleBlocks(tt.in); got != tt.want {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
		})
	}
}

// The HTML of a message is written by its sender. Neither many rules on many
// elements nor formatting that an HTML tree would repeat may multiply it.
func TestInlineStyleBlocksIsBounded(t *testing.T) {
	big := "x{" + strings.Repeat("a", 1<<20) + "}"
	tests := map[string]string{
		"many rules, many elements": "<style>" + strings.Repeat("p{color:red}", 20000) + "</style>" + strings.Repeat("<p>x", 20000),
		"one long rule":             "<style>" + strings.Replace(big, "x{", "p{", 1) + "</style>" + strings.Repeat("<p>x", 20000),
		"many matching classes":     "<style>" + strings.Repeat(".a{color:red}", 2000) + "</style>" + strings.Repeat(`<p class="`+strings.Repeat("a ", 2000)+`">x`, 200),
		"open formatting":           "<style>q{color:red}</style><p>" + strings.Repeat("<b a=1><b a=2><b a=3>", 160) + strings.Repeat("<p>x", 20000),
	}
	for name, in := range tests {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			out := inlineStyleBlocks(in)
			if d := time.Since(start); d > 5*time.Second {
				t.Errorf("took %v", d)
			}
			if limit := 2*len(in) + 2*maxInlinedStyle; len(out) > limit {
				t.Errorf("%d bytes became %d", len(in), len(out))
			}
			if !strings.Contains(out, "<p>x") && !strings.Contains(out, ">x<p") {
				t.Error("the text is gone")
			}
		})
	}
}

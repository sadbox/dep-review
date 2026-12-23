package artifact

import (
	"strings"
	"testing"
)

// semconv is a file of many lines with one of them for version v, as
// go.opentelemetry.io/otel's semconv/vX.Y.Z directories have.
func semconv(v string) string {
	var b strings.Builder
	b.WriteString("package semconv // " + v + "\n")
	for i := range 40 {
		b.WriteString("const Attr" + string(rune('A'+i%26)) + strings.Repeat("x", i) + " = \"attr\"\n")
	}
	return b.String()
}

// TestAddedFileComparedWithSibling: a file added under a directory named
// for a version is shown as its changes from the same file under the
// highest other version directory of the old version (amendment 94).
func TestAddedFileComparedWithSibling(t *testing.T) {
	old := map[string]string{
		"semconv/v1.43.0/attr.go": semconv("v1.43.0"),
		"semconv/v1.44.0/attr.go": semconv("v1.44.0"),
		"semconv/v1.9.0/attr.go":  semconv("v1.9.0"), // lower, though it sorts after as text
	}
	newFiles := map[string]string{
		"semconv/v1.43.0/attr.go": semconv("v1.43.0"),
		"semconv/v1.44.0/attr.go": semconv("v1.44.0"),
		"semconv/v1.9.0/attr.go":  semconv("v1.9.0"),
		"semconv/v1.45.0/attr.go": semconv("v1.45.0") + "func Evil() { run() }\n",
	}
	got := text(prepareNPM(t, old, newFiles, roomy))
	wantHeader := "== file: semconv/v1.45.0/attr.go (added; shown as its changes from semconv/v1.44.0/attr.go, a file of the same name in the old version under a directory named for another version)"
	if !strings.Contains(got, wantHeader) {
		t.Fatalf("no sibling header:\n%s", got)
	}
	for _, want := range []string{"-package semconv // v1.44.0", "+package semconv // v1.45.0", "+func Evil() { run() }"} {
		if !strings.Contains(got, want) {
			t.Errorf("read lacks %q:\n%s", want, got)
		}
	}
	if strings.Count(got, "+const Attr") != 0 {
		t.Errorf("lines the sibling has are shown as added:\n%s", got)
	}
}

// TestAddedFileShownWholeWithoutSibling: no version directory, a version
// directory with no other version in the old version, a sibling only the
// new version has, or a sibling unlike the new file: the file is shown
// whole, as before.
func TestAddedFileShownWholeWithoutSibling(t *testing.T) {
	tests := []struct {
		name     string
		old, new map[string]string
		path     string
	}{
		{"no version directory",
			map[string]string{"semconv/latest/attr.go": semconv("a")},
			map[string]string{"semconv/latest/attr.go": semconv("a"), "semconv/next/attr.go": semconv("a")},
			"semconv/next/attr.go"},
		{"another file name",
			map[string]string{"semconv/v1.44.0/other.go": semconv("v1.44.0")},
			map[string]string{"semconv/v1.44.0/other.go": semconv("v1.44.0"), "semconv/v1.45.0/attr.go": semconv("v1.45.0")},
			"semconv/v1.45.0/attr.go"},
		{"the sibling is new too",
			map[string]string{"README": "x\n"},
			map[string]string{"README": "x\n", "semconv/v1.44.0/attr.go": semconv("v1.44.0"), "semconv/v1.45.0/attr.go": semconv("v1.45.0")},
			"semconv/v1.45.0/attr.go"},
		{"under another parent",
			map[string]string{"other/v1.44.0/attr.go": semconv("v1.44.0")},
			map[string]string{"other/v1.44.0/attr.go": semconv("v1.44.0"), "semconv/v1.45.0/attr.go": semconv("v1.45.0")},
			"semconv/v1.45.0/attr.go"},
		{"a sibling unlike the file",
			map[string]string{"semconv/v1.44.0/attr.go": strings.Repeat("something else entirely\n", 200)},
			map[string]string{"semconv/v1.44.0/attr.go": strings.Repeat("something else entirely\n", 200), "semconv/v1.45.0/attr.go": "package semconv\n"},
			"semconv/v1.45.0/attr.go"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := text(prepareNPM(t, tc.old, tc.new, roomy))
			if !strings.Contains(got, "== file: "+tc.path+" (added)\n") {
				t.Errorf("%s is not shown whole:\n%s", tc.path, got)
			}
		})
	}
}

// TestAddedFileSameAsSibling: a file that is its sibling's text exactly
// shows no hunks, and says so.
func TestAddedFileSameAsSibling(t *testing.T) {
	old := map[string]string{"semconv/v1.44.0/attr.go": semconv("x")}
	newFiles := map[string]string{"semconv/v1.44.0/attr.go": semconv("x"), "semconv/v1.45.0/attr.go": semconv("x")}
	got := text(prepareNPM(t, old, newFiles, roomy))
	want := "== file: semconv/v1.45.0/attr.go (added; shown as its changes from semconv/v1.44.0/attr.go, a file of the same name in the old version under a directory named for another version; there are none: it is the same text)\n"
	if !strings.Contains(got, want) {
		t.Fatalf("read lacks %q:\n%s", want, got)
	}
}

// TestSiblingViewCountsTheHeader: when the comparison's hunks are a
// little smaller but its longer header makes the section larger, the
// file is shown whole.
func TestSiblingViewCountsTheHeader(t *testing.T) {
	// Shown whole: one hunk of two added lines. Against the sibling: one
	// line removed and one added, a little shorter as hunks, but the
	// header naming the sibling is far longer than that difference.
	// Twelve one-letter lines, the last one changed: the comparison is
	// six short lines, the whole file thirteen, some 15 bytes more, and
	// the header naming the sibling more than a hundred.
	lines := "a\nb\nc\nd\ne\nf\ng\nh\ni\nj\nk\n"
	old := map[string]string{"s/v1.0.0/a.go": lines + "l\n"}
	newFiles := map[string]string{"s/v1.0.0/a.go": lines + "l\n", "s/v1.1.0/a.go": lines + "m\n"}
	got := text(prepareNPM(t, old, newFiles, roomy))
	if !strings.Contains(got, "== file: s/v1.1.0/a.go (added)\n") {
		t.Fatalf("not shown whole:\n%s", got)
	}
	// The same file twice as long: now the comparison is the smaller.
	long := strings.Repeat(lines, 20)
	old = map[string]string{"s/v1.0.0/a.go": long + "l\n"}
	newFiles = map[string]string{"s/v1.0.0/a.go": long + "l\n", "s/v1.1.0/a.go": long + "m\n"}
	if got := text(prepareNPM(t, old, newFiles, roomy)); !strings.Contains(got, "(added; shown as its changes from s/v1.0.0/a.go") {
		t.Fatalf("a long file is not compared:\n%.300s", got)
	}
}

// TestSameAsSiblingInBundle: in the bundle view too, a file that is its
// sibling's text says so, not that lines were removed.
func TestSameAsSiblingInBundle(t *testing.T) {
	big := strings.Repeat("var bundled = 1;\n", bundleBytes/16+10)
	old := map[string]string{"dist/v1.0.0/index.js": big}
	newFiles := map[string]string{"dist/v1.0.0/index.js": big, "dist/v1.1.0/index.js": big}
	got := text(prepareNPM(t, old, newFiles, Limits{ChunkBytes: 1 << 20, MaxChunks: 4}))
	if !strings.Contains(got, "dist/v1.1.0/index.js (added; shown as its changes from dist/v1.0.0/index.js") ||
		!strings.Contains(got, "there are none: it is the same text)") {
		t.Fatalf("bundle header:\n%.400s", got)
	}
}

func TestSiblingIndex(t *testing.T) {
	old := &tree{files: map[string]file{
		"a/v1.2.0/b/f.go":        {},
		"a/1.10.0/b/f.go":        {}, // a version without its v
		"a/v2.0.0-rc1/b/f.go":    {},
		"a/v1.3.0/b/g.go":        {},
		"x/v1.0.0/y/v3.0.0/f.go": {},
		"x/v1.0.0/y/v2.0.0/f.go": {},
		"s/2025/f.go":            {},
		"t/v1.0.0+z/f.go":        {},
		"t/v1.0.0+long/f.go":     {},
		"u/v1/f.go":              {},
	}}
	x := newSiblingIndex(old)
	for _, tc := range []struct{ path, want string }{
		{"a/v1.11.0/b/f.go", "a/v2.0.0-rc1/b/f.go"},
		{"a/v2.0.0-rc1/b/f.go", "a/1.10.0/b/f.go"}, // not itself
		{"a/v1.11.0/b/h.go", ""},
		{"x/v1.0.0/y/v4.0.0/f.go", "x/v1.0.0/y/v3.0.0/f.go"},
		{"x/v9.0.0/y/v4.0.0/f.go", ""}, // only the nearest version directory counts
		{"f.go", ""},
		{"s/2026/f.go", ""},                     // a year is not a version
		{"t/v3.0.0/f.go", "t/v1.0.0+long/f.go"}, // a tie: the longer path
		{"u/v2/f.go", ""},                       // x/mod's shorthand is not a version here
	} {
		got, ok := x.sibling(tc.path)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("sibling(%q) = %q, %v; want %q", tc.path, got, ok, tc.want)
		}
	}
}

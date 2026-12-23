package main

import "testing"

// The documents refer to their list items by number, so the page must show the
// numbers of the source, also after a nested list.
func TestMarkdownKeepsListNumbers(t *testing.T) {
	got := markdown("1. a\n2. b\n   1. c\n   2. d\n3. e\n\n4. f\n")
	want := "<ol>\n<li>a</li>\n<li>b</li>\n<li value=\"1\" class=\"sub\">c</li>\n<li class=\"sub\">d</li>\n<li>e</li>\n</ol>\n<ol>\n<li value=\"4\">f</li>\n</ol>\n"
	if got != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

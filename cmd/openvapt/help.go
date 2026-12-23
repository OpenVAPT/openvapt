package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
)

// wantsHelp reports whether the arguments of a command ask for its help.
func wantsHelp(args []string) bool {
	for _, a := range args {
		switch a {
		case "-h", "-help", "--help":
			return true
		case "--":
			return false
		}
	}
	return false
}

// commandHelp prints the help of one command, built from the command table
// and the real flag set.
func commandHelp(w io.Writer, c *command) {
	fmt.Fprintf(w, "openvapt %s: %s\n\nUsage:\n  openvapt %s\n", c.Name, c.Summary, strings.TrimSpace(c.Name+" "+c.Args))
	var also []string
	for _, a := range c.Aliases {
		if !strings.HasPrefix(a, "-") {
			also = append(also, a)
		}
	}
	if len(also) > 0 {
		fmt.Fprintf(w, "  (also: openvapt %s)\n", strings.Join(also, ", openvapt "))
	}
	if len(c.Subs) > 0 {
		fmt.Fprint(w, "\nSubcommands:\n")
		for _, s := range c.Subs {
			fmt.Fprintf(w, "  %s\n      %s\n", strings.TrimSpace(s.Name+" "+s.Args), s.Summary)
			if s.Flags != nil {
				helpFlags(w, s.Flags(), "      ")
			}
		}
	}
	if c.Flags != nil {
		fmt.Fprint(w, "\nFlags:\n")
		helpFlags(w, c.Flags(), "  ")
	}
	if len(c.Examples) > 0 {
		fmt.Fprint(w, "\nExamples:\n")
		for _, e := range c.Examples {
			fmt.Fprintf(w, "  %s\n", e)
		}
	}
	fmt.Fprint(w, "\nAll commands: openvapt help\n")
}

func helpFlags(w io.Writer, fs *flag.FlagSet, pad string) {
	fs.VisitAll(func(f *flag.Flag) {
		def := ""
		if f.DefValue != "" && f.DefValue != "false" && f.DefValue != "0" && f.DefValue != "0s" {
			def = " (default: " + f.DefValue + ")"
		}
		fmt.Fprintf(w, "%s%s\n%s\n", pad, flagLine(f), wrap(f.Usage+def, 88, pad+"    "))
	})
}

func cmdHelp(args []string) error {
	if len(args) == 0 {
		usage(os.Stdout)
		return nil
	}
	c := lookup(args[0])
	if c == nil {
		return unknownCommand(args[0])
	}
	commandHelp(os.Stdout, c)
	return nil
}

// unknownCommand names the nearest real command, so a typo costs one retry.
func unknownCommand(name string) error {
	best, dist := "", 3
	for _, n := range visibleNames() {
		if d := editDistance(strings.ToLower(name), n); d < dist && d < len(n) {
			best, dist = n, d
		}
	}
	if best != "" {
		return usageErr("unknown command %q. Did you mean: openvapt %s\nAll commands: openvapt help", name, best)
	}
	return usageErr("unknown command %q. All commands: openvapt help", name)
}

// editDistance counts single-letter edits; a swap of two neighbours is one.
func editDistance(a, b string) int {
	d := make([][]int, len(a)+1)
	for i := range d {
		d[i] = make([]int, len(b)+1)
		d[i][0] = i
	}
	for j := range d[0] {
		d[0][j] = j
	}
	for i := 1; i <= len(a); i++ {
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			d[i][j] = min(d[i-1][j]+1, d[i][j-1]+1, d[i-1][j-1]+cost)
			if i > 1 && j > 1 && a[i-1] == b[j-2] && a[i-2] == b[j-1] {
				d[i][j] = min(d[i][j], d[i-2][j-2]+1)
			}
		}
	}
	return d[len(a)][len(b)]
}

// parseMixed parses flags that stand before, between or after the other
// arguments and returns those arguments in order.
func parseMixed(fs *flag.FlagSet, args []string) []string {
	var pos, literal []string
	// Everything after "--" is an argument, even when it starts with "-".
	if i := slices.Index(args, "--"); i >= 0 {
		args, literal = args[:i], args[i+1:]
	}
	for {
		_ = fs.Parse(args)
		if fs.NArg() == 0 {
			return append(pos, literal...)
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

// findChecks returns the checks that contain every word in their id, title,
// summary, category or standards.
func findChecks(words []string) []*check.Check {
	var out []*check.Check
	for _, c := range check.All() {
		text := strings.ToLower(strings.Join([]string{c.ID, c.Title, c.Summary, string(c.Category),
			strings.Join(c.Standards.CWE, " "), strings.Join(c.Standards.CIS, " "), strings.Join(c.Standards.CSF, " ")}, " "))
		ok := true
		for _, w := range words {
			ok = ok && strings.Contains(text, strings.ToLower(w))
		}
		if ok {
			out = append(out, c)
		}
	}
	return out
}

// unknownCheck explains a check id that does not exist and lists checks that
// match the words given, best effort.
func unknownCheck(args []string) error {
	name := strings.Join(args, " ")
	found := findChecks(strings.Fields(name))
	if len(found) == 0 {
		return usageErr("no check with id %q, and no check mentions it. List them: openvapt checks", name)
	}
	const most = 8
	var b strings.Builder
	fmt.Fprintf(&b, "no check with id %q. Checks that mention it:\n", name)
	for i, c := range found {
		if i == most {
			fmt.Fprintf(&b, "  ... and %d more: openvapt checks %s\n", len(found)-most, name)
			break
		}
		fmt.Fprintf(&b, "  %-13s %s\n", c.ID, c.Title)
	}
	fmt.Fprintf(&b, "Read one with: openvapt explain %s", found[0].ID)
	return usageErr("%s", b.String())
}

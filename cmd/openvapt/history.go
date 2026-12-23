package main

import (
	"flag"
	"os"
	"slices"
	"strings"

	"github.com/openvapt/openvapt/internal/report"
)

type historyFlags struct{ format string }

func historyFlagSet(f *historyFlags) *flag.FlagSet {
	fs := flag.NewFlagSet("history", flag.ExitOnError)
	fs.StringVar(&f.format, "format", "text", "text, or csv for a spreadsheet")
	return fs
}

// cmdHistory lists the reports in one folder the user names, oldest first. It
// reads report.json in that folder and in the folders directly inside it.
func cmdHistory(args []string) error {
	var f historyFlags
	pos := parseMixed(historyFlagSet(&f), args)
	if len(pos) != 1 {
		return usageErr("usage: openvapt history <folder with reports> [--format text|csv]")
	}
	if f.format != "text" && f.format != "csv" {
		return usageErr("--format must be text or csv (got %q)", f.format)
	}
	h, err := report.ReadHistory(pos[0])
	if err != nil {
		return usageErr("cannot read the reports: %v", err)
	}
	if f.format == "csv" {
		return h.WriteCSV(os.Stdout)
	}
	h.Print(os.Stdout)
	return nil
}

type controlsFlags struct{ framework, format string }

func frameworkKeys() []string {
	out := make([]string, len(report.ControlFrameworks))
	for i, f := range report.ControlFrameworks {
		out[i] = f.Key
	}
	return out
}

func controlsFlagSet(f *controlsFlags) *flag.FlagSet {
	fs := flag.NewFlagSet("controls", flag.ExitOnError)
	fs.StringVar(&f.framework, "framework", "", "comma-separated: "+strings.Join(frameworkKeys(), ", ")+" (all when not set)")
	fs.StringVar(&f.format, "format", "text", "text, or csv for a spreadsheet")
	return fs
}

// cmdControls counts the results of one report by control.
func cmdControls(args []string) error {
	var f controlsFlags
	pos := parseMixed(controlsFlagSet(&f), args)
	if len(pos) != 1 {
		return usageErr("usage: openvapt controls <report.json or its folder> [--framework F] [--format text|csv]")
	}
	if f.format != "text" && f.format != "csv" {
		return usageErr("--format must be text or csv (got %q)", f.format)
	}
	keys := splitList(strings.ToLower(f.framework))
	for _, k := range keys {
		if !slices.Contains(frameworkKeys(), k) {
			return usageErr("unknown --framework %q (use %s)", k, strings.Join(frameworkKeys(), ", "))
		}
	}
	r, err := report.Load(pos[0])
	if err != nil {
		return usageErr("cannot read the report: %v", err)
	}
	if f.format == "csv" {
		return r.WriteControlsCSV(os.Stdout, keys...)
	}
	r.PrintControls(os.Stdout, keys...)
	return nil
}

package main

import (
	"flag"
	"fmt"
	"os"
	"slices"

	"github.com/openvapt/openvapt/internal/report"
)

type exportFlags struct{ format, out string }

func exportFlagSet(f *exportFlags) *flag.FlagSet {
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	fs.StringVar(&f.format, "format", "csv", "comma-separated formats: csv, junit, sarif, html, md or json (cyclonedx is written by a scan only)")
	fs.StringVar(&f.out, "out", "", "directory to write the files into; without it, one format is printed")
	return fs
}

// cmdExport renders a report that already exists in other formats. It reads
// that one report, never the machine. The copies are not signed.
func cmdExport(args []string) error {
	var f exportFlags
	pos := parseMixed(exportFlagSet(&f), args)
	if len(pos) != 1 {
		return usageErr("usage: openvapt export <report.json or its folder> --format csv [--out DIR]")
	}
	formats, err := parseFormats(f.format)
	if err != nil {
		return err
	}
	if slices.Contains(formats, "cyclonedx") {
		return usageErr("%v", report.ErrNoInventory)
	}
	if f.out == "" && len(formats) > 1 {
		return usageErr("more than one format needs --out DIR")
	}
	r, err := report.Load(pos[0])
	if err != nil {
		return usageErr("cannot read the report: %v", err)
	}
	if f.out == "" {
		_, data, err := r.Render(formats[0])
		if err != nil {
			return err
		}
		if _, err = os.Stdout.Write(data); err != nil {
			return &exitError{6, err}
		}
		return nil
	}
	files, err := r.WriteAll(f.out, formats)
	if err != nil {
		return &exitError{6, err}
	}
	for _, p := range files {
		fmt.Println(p)
	}
	return nil
}

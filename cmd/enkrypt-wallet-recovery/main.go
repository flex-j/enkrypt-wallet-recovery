package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/testuser/testrepo/pkg/enkryptwallet"
)

func main() {
	dir := flag.String("dir", ".", "directory containing wallet backups")
	asJSON := flag.Bool("json", false, "emit the report as json")
	strict := flag.Bool("strict", false, "apply strict validation rules")
	flag.Parse()

	entries, err := loadEntries(*dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan failed: %v\n", err)
		os.Exit(1)
	}

	engine := enkryptwallet.NewEngine(enkryptwallet.Options{Strict: *strict})
	report := engine.ScanBatch(entries)

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(os.Stderr, "encode failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	sort.Slice(report.Artifacts, func(i, j int) bool {
		return report.Artifacts[i].Name < report.Artifacts[j].Name
	})
	for _, a := range report.Artifacts {
		status := "invalid"
		if a.Valid {
			status = "valid"
		}
		fmt.Printf("%-24s %-10s %s\n", a.Name, a.Kind, status)
		for _, f := range a.Findings {
			fmt.Printf("  %s [%s] %s\n", f.Level, f.Code, f.Message)
		}
	}
	fmt.Printf("total=%d valid=%d invalid=%d\n", report.Total, report.Valid, report.Invalid)
}

func loadEntries(dir string) (map[string]string, error) {
	entries := map[string]string{}
	items, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, item := range items {
		if item.IsDir() {
			continue
		}
		path := filepath.Join(dir, item.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		entries[item.Name()] = string(data)
	}
	return entries, nil
}

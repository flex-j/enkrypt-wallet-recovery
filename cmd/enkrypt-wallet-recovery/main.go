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

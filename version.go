package main

import "flag"

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

var showVersion = flag.Bool("version", false, "print the version and exit")

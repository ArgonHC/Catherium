// Package buildinfo holds version information set at build time via
// -ldflags "-X github.com/ArgonHC/Catherium/internal/buildinfo.Version=v0.1.0".
package buildinfo

// Version is the release version.
var Version = "v0.1.0-dev"

// Commit is the git commit of the build.
var Commit = "unknown"

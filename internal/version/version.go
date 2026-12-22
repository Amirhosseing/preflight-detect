package version

// These values can be overridden at build time with -ldflags.
var (
	Version = "0.4.0"
	Commit  = "unknown"
	Date    = "unknown"
)

func String() string {
	return Version + " (commit " + Commit + ", built " + Date + ")"
}

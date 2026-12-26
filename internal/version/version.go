package version

// These values can be overridden at build time with -ldflags.
var (
	Version = "0.4.1"
	Commit  = "unknown"
	Date    = "unknown"
)

func String() string {
	return Version + " (commit " + Commit + ", built " + Date + ")"
}

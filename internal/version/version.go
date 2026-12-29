package version

// Version is set at build time via:
// -ldflags "-X github.com/josemussa/outbox-cli/internal/version.Version=vX.Y.Z"
var Version = "dev"

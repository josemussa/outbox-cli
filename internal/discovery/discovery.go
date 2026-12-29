package discovery

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"time"

	"github.com/josemussa/outbox-cli/internal/configfile"
)

const (
	NetworkMetadataPath = "/.well-known/outbox-network.json"
	StreamableHTTP      = "streamable-http"
)

type MCPEndpoint struct {
	URL       string `json:"url"`
	Transport string `json:"transport"`
}

type NetworkMetadata struct {
	Network    string       `json:"network"`
	DefaultMCP *MCPEndpoint `json:"default_mcp,omitempty"`
}

type MCPSelection struct {
	Network string `json:"network"`
	MCPEndpoint
	Source string `json:"source"`
}

func isLocalOrPrivateIP(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate()
}

func ValidateMCPEndpoint(raw string) (*MCPEndpoint, error) {
	if raw == "" {
		return nil, nil
	}
	ep := &MCPEndpoint{URL: raw, Transport: StreamableHTTP}
	if err := ep.Validate(); err != nil {
		return nil, err
	}
	return ep, nil
}

func (ep MCPEndpoint) Validate() error {
	u, err := url.Parse(ep.URL)
	schemeOK := u != nil && (u.Scheme == "https" || (u.Scheme == "http" && isLocalOrPrivateIP(u.Hostname())))
	if err != nil || !schemeOK || u.Hostname() == "" || u.User != nil ||
		u.ForceQuery || u.RawQuery != "" || u.Fragment != "" ||
		u.Path == "" || u.Path == "/" || path.Clean(u.Path) != u.Path ||
		u.EscapedPath() != u.Path {
		return errors.New("MCP URL must be an HTTPS endpoint (or HTTP on loopback/LAN IP) without credentials, query, or fragment")
	}
	if ep.Transport != StreamableHTTP {
		return fmt.Errorf("unsupported MCP transport %q", ep.Transport)
	}
	return nil
}

func NewClient(timeout time.Duration) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// ResolveCAFile returns caFile if non-empty, otherwise OUTBOX_CA_FILE.
func ResolveCAFile(caFile string) string {
	if caFile != "" {
		return caFile
	}
	return os.Getenv("OUTBOX_CA_FILE")
}

// TrustCA configures client's TLS transport to trust additional PEM root
// certificates from caFile (or OUTBOX_CA_FILE if empty). No-op when unset.
func TrustCA(client *http.Client, caFile string) error {
	caFile = ResolveCAFile(caFile)
	if caFile == "" {
		return nil
	}
	data, err := os.ReadFile(caFile)
	if err != nil {
		return fmt.Errorf("read trusted CA %s: %w", caFile, err)
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if !roots.AppendCertsFromPEM(data) {
		return fmt.Errorf("trusted CA file %s does not contain a valid PEM certificate", caFile)
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		transport = http.DefaultTransport.(*http.Transport).Clone()
	} else {
		transport = transport.Clone()
	}
	client.Transport = transport
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		transport.TLSClientConfig = transport.TLSClientConfig.Clone()
		if transport.TLSClientConfig.MinVersion < tls.VersionTLS12 {
			transport.TLSClientConfig.MinVersion = tls.VersionTLS12
		}
	}
	transport.TLSClientConfig.RootCAs = roots
	return nil
}

// DiscoverMCP reads /.well-known/outbox-network.json from origin.
func DiscoverMCP(ctx context.Context, network, origin string, client *http.Client) (MCPSelection, error) {
	origin = strings.TrimRight(strings.TrimSpace(origin), "/")
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "https" && !(u.Scheme == "http" && isLocalOrPrivateIP(u.Hostname()))) || u.Hostname() == "" {
		return MCPSelection{}, errors.New("origin must be an HTTPS URL (or HTTP on loopback/LAN IP)")
	}
	if client == nil {
		client = NewClient(5 * time.Second)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+NetworkMetadataPath, nil)
	if err != nil {
		return MCPSelection{}, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return MCPSelection{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return MCPSelection{}, fmt.Errorf("metadata endpoint returned %s", resp.Status)
	}
	var meta NetworkMetadata
	if err := configfile.Decode(http.MaxBytesReader(nil, resp.Body, 16<<10), &meta); err != nil {
		return MCPSelection{}, err
	}
	if network != "" && meta.Network != network {
		return MCPSelection{}, fmt.Errorf("server advertises network %q, which does not match --network %q", meta.Network, network)
	}
	if meta.DefaultMCP == nil {
		return MCPSelection{}, errors.New("network has no published MCP endpoint")
	}
	if err := meta.DefaultMCP.Validate(); err != nil {
		return MCPSelection{}, err
	}
	netName := meta.Network
	if netName == "" {
		netName = "public"
	}
	return MCPSelection{Network: netName, MCPEndpoint: *meta.DefaultMCP, Source: "network"}, nil
}

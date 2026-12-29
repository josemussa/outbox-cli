package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/josemussa/outbox-cli/internal/version"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type authorizationTransport struct {
	base  http.RoundTripper
	token string
}

func (t authorizationTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	if t.token != "" {
		clone.Header.Set("Authorization", "Bearer "+t.token)
	}
	return t.base.RoundTrip(clone)
}

func Connect(ctx context.Context, endpoint, token string, httpClient *http.Client) (*mcp.ClientSession, error) {
	token = strings.TrimSpace(token)
	if strings.ContainsAny(token, " \r\n\t") {
		return nil, errors.New("MCP token cannot contain spaces or line breaks — copy the single obx_... passport")
	}
	var c http.Client
	if httpClient != nil {
		c = *httpClient
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	base := c.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	c.Transport = authorizationTransport{base: base, token: token}
	host := mcp.NewClient(&mcp.Implementation{Name: "outbox-cli", Version: version.Version}, nil)
	return host.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: &c}, nil)
}

func Call[T any](ctx context.Context, session *mcp.ClientSession, tool string, args any) (T, error) {
	var result T
	response, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		return result, err
	}
	if response.IsError {
		for _, content := range response.Content {
			if message, ok := content.(*mcp.TextContent); ok {
				return result, errors.New(message.Text)
			}
		}
		return result, fmt.Errorf("%s returned an error", tool)
	}
	data, err := json.Marshal(response.StructuredContent)
	if err != nil {
		return result, err
	}
	err = json.Unmarshal(data, &result)
	return result, err
}

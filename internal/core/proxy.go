package core

import (
	"net/url"
	"strings"
)

// ParseProxyURL parses a proxy address. An address without a scheme, such as
// "proxy.example.com:8080", is an HTTP proxy, as in curl.
func ParseProxyURL(value string) (*url.URL, error) {
	if !strings.Contains(value, "://") {
		value = "http://" + value
	}
	return url.Parse(value)
}

// redactedProxyAddress returns a proxy address without its credentials. The
// address can be invalid.
func redactedProxyAddress(value string) string {
	if strings.Contains(value, "://") {
		return redactedURLString(value)
	}
	authority := value
	if end := strings.IndexAny(value, "/?#"); end >= 0 {
		authority = value[:end]
	}
	if userinfoEnd := strings.LastIndexByte(authority, '@'); userinfoEnd >= 0 {
		value = value[userinfoEnd+1:]
	}
	return redactedURLString(value)
}

package client

import (
	"context"
	"net"
	"net/url"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// systemProxyForURL reads only the platform's ordinary user proxy settings.
// Commands use fixed arguments, no shell, a short deadline, and discarded
// stderr. Missing tools or malformed settings mean direct connection.
func systemProxyForURL(target *url.URL) *url.URL {
	if target == nil {
		return nil
	}
	switch runtime.GOOS {
	case "darwin":
		return macOSSystemProxy(target)
	case "linux":
		return linuxSystemProxy(target)
	case "windows":
		return windowsSystemProxy(target)
	default:
		return nil
	}
}

// systemCommandResults caches the output of each system settings command
// for the life of the process. Proxy selection runs for every request and
// redirect, and on some systems it needs several commands. A long session,
// such as interactive WebSocket mode, therefore keeps the proxy settings
// that it saw first.
var systemCommandResults sync.Map // map[string]*systemCommandResult

type systemCommandResult struct {
	once   sync.Once
	output string
	ok     bool
}

// runSystemCommandFunc runs a command. Tests replace it.
var runSystemCommandFunc = runSystemCommandUncached

// runSystemCommand returns the output of a system settings command. It runs
// each command, with its arguments, once per process after it succeeds. A
// failure, such as a timeout on a cold settings daemon, is not kept, so a
// later call runs the command again.
func runSystemCommand(name string, args ...string) (string, bool) {
	key := strings.Join(append([]string{name}, args...), "\x00")
	value, _ := systemCommandResults.LoadOrStore(key, &systemCommandResult{})
	result := value.(*systemCommandResult)
	result.once.Do(func() {
		result.output, result.ok = runSystemCommandFunc(name, args...)
	})
	if !result.ok {
		systemCommandResults.CompareAndDelete(key, result)
	}
	return result.output, result.ok
}

func runSystemCommandUncached(name string, args ...string) (string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	output, err := cmd.Output()
	if err != nil || ctx.Err() != nil {
		return "", false
	}
	return string(output), true
}

func linuxSystemProxy(target *url.URL) *url.URL {
	mode, ok := runSystemCommand("gsettings", "get", "org.gnome.system.proxy", "mode")
	if !ok || strings.Trim(strings.TrimSpace(mode), "'\"") != "manual" {
		return nil
	}

	// GNOME stores separate settings for HTTP and HTTPS. An HTTPS setting is
	// preferred for HTTPS/WSS, with the HTTP proxy as a safe fallback.
	scheme := "http"
	if strings.EqualFold(target.Scheme, "https") || strings.EqualFold(target.Scheme, "wss") {
		scheme = "https"
	}
	host, port := gsettingsProxy(scheme)
	if host == "" && scheme == "https" {
		host, port = gsettingsProxy("http")
	}
	if host == "" || systemProxyBypass(target, gsettingsIgnoreHosts()) {
		return nil
	}
	return makeSystemProxy(host, port)
}

func gsettingsProxy(scheme string) (string, int) {
	hostOutput, hostOK := runSystemCommand("gsettings", "get", "org.gnome.system.proxy."+scheme, "host")
	portOutput, portOK := runSystemCommand("gsettings", "get", "org.gnome.system.proxy."+scheme, "port")
	if !hostOK || !portOK {
		return "", 0
	}
	host := settingString(hostOutput)
	port, err := strconv.Atoi(strings.TrimSpace(portOutput))
	if err != nil || port <= 0 || port > 65535 {
		return "", 0
	}
	return host, port
}

func gsettingsIgnoreHosts() string {
	output, ok := runSystemCommand("gsettings", "get", "org.gnome.system.proxy", "ignore-hosts")
	if !ok {
		return ""
	}
	output = strings.TrimSpace(output)
	output = strings.TrimPrefix(output, "[")
	output = strings.TrimSuffix(output, "]")
	var entries []string
	for _, part := range strings.Split(output, ",") {
		part = settingString(part)
		if part != "" {
			entries = append(entries, part)
		}
	}
	return strings.Join(entries, ",")
}

func macOSSystemProxy(target *url.URL) *url.URL {
	output, ok := runSystemCommand("scutil", "--proxy")
	if !ok {
		return nil
	}
	values := parseColonSettings(output)
	prefix := "HTTP"
	if strings.EqualFold(target.Scheme, "https") || strings.EqualFold(target.Scheme, "wss") {
		prefix = "HTTPS"
	}
	if values[prefix+"Enable"] != "1" && prefix == "HTTPS" {
		prefix = "HTTP"
	}
	if values[prefix+"Enable"] != "1" || systemProxyBypass(target, values["ExceptionsList"]) {
		return nil
	}
	port, err := strconv.Atoi(values[prefix+"Port"])
	if err != nil || port <= 0 || port > 65535 {
		return nil
	}
	return makeSystemProxy(values[prefix+"Proxy"], port)
}

func windowsSystemProxy(target *url.URL) *url.URL {
	output, ok := runSystemCommand("reg", "query", `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`)
	if !ok {
		return nil
	}
	values := parseRegistrySettings(output)
	if values["ProxyEnable"] != "0x1" && values["ProxyEnable"] != "1" {
		return nil
	}
	if systemProxyBypass(target, values["ProxyOverride"]) {
		return nil
	}
	host, port := splitSystemProxy(windowsProxyServer(values["ProxyServer"], target))
	return makeSystemProxy(host, port)
}

// windowsProxyServer selects the address for target from a ProxyServer value.
// The value is one address for all protocols, or a list of protocol=address
// entries. A protocol without an entry connects directly.
func windowsProxyServer(server string, target *url.URL) string {
	if strings.ContainsAny(server, ";=") {
		targetScheme := strings.ToLower(target.Scheme)
		if targetScheme == "ws" {
			targetScheme = "http"
		} else if targetScheme == "wss" {
			targetScheme = "https"
		}
		for _, part := range strings.Split(server, ";") {
			name, value, found := strings.Cut(part, "=")
			if found && strings.EqualFold(strings.TrimSpace(name), targetScheme) {
				return value
			}
		}
		return ""
	}
	return server
}

func parseColonSettings(output string) map[string]string {
	values := make(map[string]string)
	arrayKey := ""
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if arrayKey != "" {
			if trimmed == ")" || strings.HasPrefix(trimmed, ")") || trimmed == "}" || strings.HasPrefix(trimmed, "}") {
				arrayKey = ""
				continue
			}
			if _, item, ok := strings.Cut(trimmed, ":"); ok {
				trimmed = item
			}
			item := settingString(strings.TrimSuffix(trimmed, ","))
			if item != "" {
				if values[arrayKey] != "" {
					values[arrayKey] += ","
				}
				values[arrayKey] += item
			}
			continue
		}
		key, value, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if value == "(" || (strings.Contains(value, "<array>") && strings.Contains(value, "{")) {
			arrayKey = key
			values[key] = ""
			continue
		}
		values[key] = value
	}
	return values
}

func parseRegistrySettings(output string) map[string]string {
	values := make(map[string]string)
	for _, line := range strings.Split(output, "\n") {
		// A line has a name, a type, and data that can contain spaces.
		name, rest, _ := strings.Cut(strings.TrimSpace(line), " ")
		kind, data, found := strings.Cut(strings.TrimSpace(rest), " ")
		if found && strings.HasPrefix(kind, "REG_") {
			values[name] = strings.TrimSpace(data)
		}
	}
	return values
}

func systemProxyBypass(target *url.URL, entries string) bool {
	for _, entry := range strings.FieldsFunc(entries, func(r rune) bool { return r == ',' || r == ';' }) {
		entry = strings.TrimSpace(entry)
		if entry == "<local>" && !strings.Contains(target.Hostname(), ".") {
			return true
		}
		entry = strings.TrimPrefix(entry, "*")
		if entry != "" {
			if matched, _ := noProxyMatchesURL(target, entry); matched {
				return true
			}
		}
	}
	return false
}

func settingString(value string) string {
	return strings.Trim(strings.TrimSpace(value), "'\"")
}

func splitSystemProxy(value string) (string, int) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", 0
	}
	if !strings.Contains(value, "://") {
		value = "http://" + value
	}
	if parsed, err := url.Parse(value); err == nil {
		port, _ := strconv.Atoi(parsed.Port())
		return parsed.Hostname(), port
	}
	return "", 0
}

func makeSystemProxy(host string, port int) *url.URL {
	if host == "" || port <= 0 || port > 65535 {
		return nil
	}
	host = strings.Trim(host, "[]")
	proxy, err := url.Parse("http://" + net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil
	}
	return proxy
}

package curl

import (
	"fmt"
	"strings"

	"golang.org/x/net/http/httpguts"
)

// parseHeader parses a -H value. "Name: value" sends a header, "Name:" removes
// a generated header, and "Name;" sends a header with an empty value.
func parseHeader(s string) (Header, error) {
	name, value, ok := strings.Cut(s, ":")
	if strings.Trim(name, " \t;") == "" {
		return Header{}, fmt.Errorf("invalid header: %q", s)
	}
	if !ok {
		if name, empty := strings.CutSuffix(s, ";"); empty && !strings.Contains(name, ";") {
			return Header{Name: strings.TrimSpace(name)}, nil
		}
		return Header{}, fmt.Errorf("invalid header: %q", s)
	}
	value = strings.TrimSpace(value)
	return Header{
		Name:   strings.TrimSpace(name),
		Value:  value,
		Remove: value == "",
	}, nil
}

// parseFormField parses a -F value: NAME=CONTENT[;type=TYPE][;filename=NAME].
// It returns an error for curl syntax that fetch cannot translate.
func parseFormField(s string) (formField, error) {
	name, rest, ok := strings.Cut(s, "=")
	if !ok {
		return formField{}, fmt.Errorf("invalid -F value %q: must be in the format NAME=CONTENT", s)
	}
	field := formField{Name: name}
	switch {
	case strings.HasPrefix(rest, "@"):
		field.Kind, rest = FormFile, rest[1:]
	case strings.HasPrefix(rest, "<"):
		field.Kind, rest = FormFileText, rest[1:]
	case strings.HasPrefix(rest, "("):
		return formField{}, fmt.Errorf("-F %q: nested multipart parts are not supported", s)
	}

	var quoted bool
	field.Value, rest, quoted = cutFormWord(rest)
	if field.Kind != FormText && field.Value == "-" {
		return formField{}, fmt.Errorf("-F %q: reading from stdin is not supported", s)
	}
	if field.Kind == FormFile && !quoted && strings.Contains(field.Value, ",") {
		return formField{}, fmt.Errorf("-F %q: multiple files in one field are not supported; quote a file name that contains a comma", s)
	}

	typeSet := false
	for rest != "" {
		param := strings.TrimLeft(rest[1:], " \t")
		key, value, hasValue := strings.Cut(param, "=")
		switch key = strings.ToLower(key); {
		case !hasValue && !typeSet:
			// curl ignores a parameter without a value.
			_, rest, _ = cutFormWord(param)
		case hasValue && key == "filename":
			field.Filename, rest, _ = cutFormWord(value)
			if field.Filename == "" {
				return formField{}, fmt.Errorf("-F %q: an empty filename is not supported", s)
			}
		case key == "type" && !typeSet:
			typeSet = true
			value, rest = cutFormParam(value)
			field.ContentType = strings.TrimSpace(value)
			if field.ContentType == "" || field.ContentType[0] == '"' {
				return formField{}, fmt.Errorf("-F %q: invalid type", s)
			}
		case hasValue && (key == "headers" || key == "encoder"):
			return formField{}, fmt.Errorf("-F %q: the %s parameter is not supported", s, key)
		case typeSet:
			// As in curl, an unknown parameter after the type is a parameter
			// of the media type, such as charset.
			before := rest
			_, rest = cutFormParam(rest[1:])
			field.ContentType += strings.TrimRight(before[:len(before)-len(rest)], " \t")
		default:
			// curl ignores an unknown parameter.
			_, rest, _ = cutFormWord(param)
		}
	}
	if !httpguts.ValidHeaderFieldValue(field.ContentType) {
		return formField{}, fmt.Errorf("-F %q: invalid type", s)
	}
	return field, nil
}

// cutFormParam splits s before its first ";".
func cutFormParam(s string) (value, rest string) {
	if i := strings.IndexByte(s, ';'); i >= 0 {
		return s[:i], s[i:]
	}
	return s, ""
}

// cutFormWord reads one -F word and returns the text from the next ";". As in
// curl, a word in double quotes can contain ";", and a backslash escapes only a
// double quote or a backslash. Other words lose their surrounding blanks.
func cutFormWord(s string) (word, rest string, quoted bool) {
	trimmed := strings.TrimLeft(s, " \t")
	if strings.HasPrefix(trimmed, `"`) {
		var b strings.Builder
		for i := 1; i < len(trimmed); i++ {
			c := trimmed[i]
			if c == '"' {
				// curl ignores the text between the closing quote and ";".
				_, rest = cutFormParam(trimmed[i+1:])
				return b.String(), rest, true
			}
			if c == '\\' && i+1 < len(trimmed) && (trimmed[i+1] == '"' || trimmed[i+1] == '\\') {
				i++
				c = trimmed[i]
			}
			b.WriteByte(c)
		}
		// Without a closing quote, the word is not a quoted word.
	}
	word, rest = cutFormParam(trimmed)
	return strings.TrimRight(word, " \t\r\n\v\f"), rest, false
}

// validateCookieValue checks if the -b/--cookie value looks like a cookie
// file path rather than an inline cookie string. In curl, if the value
// contains '=' it is treated as a cookie string (e.g. "name=value"); otherwise
// it is interpreted as a cookie jar file path (e.g. "cookies.txt"). Cookie jar
// files are not supported by this parser.
func validateCookieValue(v string) error {
	if !strings.Contains(v, "=") {
		return fmt.Errorf("cookie jar files are not supported; -b/--cookie value %q looks like a file path (use -b 'name=value' for inline cookies)", v)
	}
	return nil
}

// addCookie adds the inline cookies of one -b/--cookie value. Like curl, it
// joins the values of repeated options with "; ", so each value is sent.
func (r *Result) addCookie(v string) error {
	if err := validateCookieValue(v); err != nil {
		return err
	}
	if r.Cookie == "" {
		r.Cookie = v
	} else {
		r.Cookie += "; " + v
	}
	return nil
}

// curlProtocols are the protocol names that curl's --proto accepts.
var curlProtocols = map[string]struct{}{
	"dict": {}, "file": {}, "ftp": {}, "ftps": {}, "gopher": {}, "gophers": {},
	"http": {}, "https": {}, "imap": {}, "imaps": {}, "ipfs": {}, "ipns": {},
	"ldap": {}, "ldaps": {}, "mqtt": {}, "mqtts": {}, "pop3": {}, "pop3s": {},
	"rtsp": {}, "scp": {}, "sftp": {}, "smtp": {}, "smtps": {}, "telnet": {},
	"tftp": {}, "ws": {}, "wss": {},
}

// AllowedProtocols is the result of a curl --proto value, for the protocols
// that fetch supports.
type AllowedProtocols struct {
	allowed map[string]bool
}

// fetchProtocols are the protocols in AllowedProtocols.
var fetchProtocols = []string{"http", "https", "ws", "wss"}

// Allows reports whether the URL scheme is allowed.
func (p AllowedProtocols) Allows(scheme string) bool {
	return p.allowed[strings.ToLower(scheme)]
}

// ParseAllowedProto parses a curl --proto value. As in curl, the
// comma-separated items are evaluated left to right. Each item is a protocol
// name or "all", with an optional modifier: "+" permits it (the default),
// "-" denies it, and "=" denies every protocol and then permits it. Every
// protocol is allowed before the first item. For example, "=https" and
// "-all,https" allow only HTTPS. As in curl, an empty or unknown protocol
// name is an error.
func ParseAllowedProto(value string) (AllowedProtocols, error) {
	allowed := make(map[string]bool, len(fetchProtocols))
	setAll := func(permit bool) {
		for _, name := range fetchProtocols {
			allowed[name] = permit
		}
	}
	setAll(true)
	for item := range strings.SplitSeq(value, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		modifier := byte('+')
		if strings.IndexByte("+-=", item[0]) >= 0 {
			modifier, item = item[0], item[1:]
		}
		name := strings.ToLower(item)
		if _, known := curlProtocols[name]; !known && name != "all" {
			return AllowedProtocols{}, fmt.Errorf("--proto %q: unrecognized protocol %q", value, item)
		}
		permit := modifier != '-'
		if modifier == '=' {
			setAll(false)
		}
		if name == "all" {
			setAll(permit)
		} else if _, ok := allowed[name]; ok {
			allowed[name] = permit
		}
	}
	return AllowedProtocols{allowed: allowed}, nil
}

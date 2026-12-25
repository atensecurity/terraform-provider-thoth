package provider

import (
	"encoding/json"
	"errors"
	"strings"
	"unicode"
)

// Errors from reading a credential file. They describe the problem and never include the
// file's contents, so a diagnostic cannot leak a key.
var (
	errCredentialFileEmpty = errors.New("it is empty")

	errAPIKeyFileJSONWithoutKey = errors.New(
		`it is JSON without a non-empty "api_key" string; save the bare key, or the output of ` +
			"`thothctl api-keys create --json`")
	errAPIKeyFileNotASingleKey = errors.New(
		"it does not hold a single API key (it has spaces, line breaks or control characters); " +
			"save the bare key, or the output of `thothctl api-keys create --json`")

	errTokenFileJSONWithoutToken = errors.New(
		`it is JSON without a non-empty "token" string; save the bare token, or a JSON object with a "token" field`)
	errTokenFileNotASingleToken = errors.New(
		"it does not hold a single bearer token (it has spaces, line breaks or control characters); " +
			`save the bare token, or a JSON object with a "token" field`)
)

// parseAPIKeyFileContents reads an organisation API key from a file's contents by thothctl's
// rules (parse_api_key_file_contents in the thoth crate): the bare key, or a JSON object with an
// "api_key" string, as `thothctl api-keys create --json` prints it. Whitespace around the file
// and the key is trimmed; a value that still holds whitespace or control characters is refused,
// because it cannot be sent as the X-Api-Key header.
func parseAPIKeyFileContents(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errCredentialFileEmpty
	}
	value := trimmed
	if strings.HasPrefix(trimmed, "{") {
		field, ok := jsonStringField(trimmed, "api_key")
		if !ok {
			return "", errAPIKeyFileJSONWithoutKey
		}
		value = strings.TrimSpace(field)
		if value == "" {
			return "", errAPIKeyFileJSONWithoutKey
		}
	}
	if !isSingleHeaderToken(value) {
		return "", errAPIKeyFileNotASingleKey
	}
	return value, nil
}

// parseBearerTokenFileContents reads an admin bearer token by thothctl's rules
// (parse_auth_token_contents in the thoth crate): the bare token, or a JSON object with a
// "token" string. It also refuses a value with whitespace or control characters, which cannot be
// sent as an Authorization header, so the error names the file rather than an HTTP failure.
func parseBearerTokenFileContents(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errCredentialFileEmpty
	}
	value := trimmed
	if strings.HasPrefix(trimmed, "{") {
		field, ok := jsonStringField(trimmed, "token")
		if !ok {
			return "", errTokenFileJSONWithoutToken
		}
		value = strings.TrimSpace(field)
		if value == "" {
			return "", errTokenFileJSONWithoutToken
		}
	}
	if !isSingleHeaderToken(value) {
		return "", errTokenFileNotASingleToken
	}
	return value, nil
}

// jsonStringField reads one string field of a JSON object by its exact name. encoding/json matches struct field
// names case-insensitively, so {"API_KEY": ...} would be read as api_key; thothctl (serde) does not, and neither
// does this.
func jsonStringField(document, name string) (string, bool) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(document), &fields); err != nil {
		return "", false
	}
	raw, present := fields[name]
	if !present {
		return "", false
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", false
	}
	return value, true
}

func isSingleHeaderToken(value string) bool {
	for _, r := range value {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

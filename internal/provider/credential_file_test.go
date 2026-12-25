package provider

import (
	"errors"
	"strings"
	"testing"
)

const testKey = "thoth_live_abc123"

func TestParseAPIKeyFileContents(t *testing.T) {
	createOutput := "{\n  \"key_id\": \"key_1\",\n  \"api_key\": \"" + testKey + "\",\n" +
		"  \"permissions\": [\"read\", \"write\"],\n  \"organization\": true\n}\n"
	cases := []struct {
		name    string
		raw     string
		want    string
		wantErr error
	}{
		{name: "bare key", raw: testKey, want: testKey},
		{name: "bare key with surrounding whitespace", raw: "  " + testKey + "\n", want: testKey},
		{name: "api-keys create json output", raw: createOutput, want: testKey},
		{name: "json api_key is trimmed", raw: `{"api_key":"  ` + testKey + ` "}`, want: testKey},
		{name: "json without api_key", raw: `{"key_id":"k1","secret":"` + testKey + `"}`, wantErr: errAPIKeyFileJSONWithoutKey},
		{name: "json with empty api_key", raw: `{"api_key":"   "}`, wantErr: errAPIKeyFileJSONWithoutKey},
		{name: "json key names are exact-case", raw: `{"API_KEY":"` + testKey + `"}`, wantErr: errAPIKeyFileJSONWithoutKey},
		{name: "json key names are exact-case, mixed", raw: `{"Api_Key":"` + testKey + `"}`, wantErr: errAPIKeyFileJSONWithoutKey},
		{name: "json null api_key", raw: `{"api_key":null}`, wantErr: errAPIKeyFileJSONWithoutKey},
		{name: "json array", raw: `{"api_key":["` + testKey + `"]}`, wantErr: errAPIKeyFileJSONWithoutKey},
		{name: "json with non-string api_key", raw: `{"api_key":42}`, wantErr: errAPIKeyFileJSONWithoutKey},
		{name: "truncated json", raw: `{"api_key":"` + testKey + `"`, wantErr: errAPIKeyFileJSONWithoutKey},
		{name: "embedded newline", raw: testKey + "\nthoth_live_def", wantErr: errAPIKeyFileNotASingleKey},
		{name: "embedded space", raw: "thoth live", wantErr: errAPIKeyFileNotASingleKey},
		{name: "control character", raw: "thoth_live\x00abc", wantErr: errAPIKeyFileNotASingleKey},
		{name: "json api_key with newline", raw: `{"api_key":"thoth_live\nabc"}`, wantErr: errAPIKeyFileNotASingleKey},
		{name: "empty file", raw: "", wantErr: errCredentialFileEmpty},
		{name: "whitespace-only file", raw: " \n\t", wantErr: errCredentialFileEmpty},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseAPIKeyFileContents(tc.raw)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				if got != "" {
					t.Fatalf("got %q with an error, want empty", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestParseBearerTokenFileContents(t *testing.T) {
	const token = "eyJhbGciOiJSUzI1NiJ9.e30.sig"
	cases := []struct {
		name    string
		raw     string
		want    string
		wantErr error
	}{
		{name: "bare token", raw: token + "\n", want: token},
		{name: "json token", raw: "{\n  \"token\": \"" + token + "\"\n}\n", want: token},
		{name: "json without token", raw: `{"access_token":"` + token + `"}`, wantErr: errTokenFileJSONWithoutToken},
		{name: "json token name is exact-case", raw: `{"Token":"` + token + `"}`, wantErr: errTokenFileJSONWithoutToken},
		{name: "invalid json starting with a brace", raw: `{` + token, wantErr: errTokenFileJSONWithoutToken},
		{name: "json with empty token", raw: `{"token":""}`, wantErr: errTokenFileJSONWithoutToken},
		{name: "embedded newline", raw: token + "\n" + token, wantErr: errTokenFileNotASingleToken},
		{name: "empty file", raw: "", wantErr: errCredentialFileEmpty},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseBearerTokenFileContents(tc.raw)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// The diagnostics built from these errors must never echo a credential.
func TestCredentialFileErrorsNeverIncludeTheValue(t *testing.T) {
	for _, err := range []error{
		errCredentialFileEmpty,
		errAPIKeyFileJSONWithoutKey,
		errAPIKeyFileNotASingleKey,
		errTokenFileJSONWithoutToken,
		errTokenFileNotASingleToken,
	} {
		if strings.Contains(err.Error(), testKey) {
			t.Fatalf("error %q includes the key", err)
		}
	}
	for _, raw := range []string{testKey + "\nsecond", `{"secret":"` + testKey + `"}`} {
		if _, err := parseAPIKeyFileContents(raw); err == nil || strings.Contains(err.Error(), testKey) {
			t.Fatalf("parseAPIKeyFileContents error %v must exist and not include the key", err)
		}
		if _, err := parseBearerTokenFileContents(raw); err == nil || strings.Contains(err.Error(), testKey) {
			t.Fatalf("parseBearerTokenFileContents error %v must exist and not include the key", err)
		}
	}
}

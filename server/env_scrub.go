package server

import (
	"net/url"
	"os"
	"strings"
)

// startupSecretEnvVars are sensitive bootstrap variables that only the server
// process reads at startup. Scrubbing them right after initialization keeps
// agent Bash shells, custom scripts, and stdio MCP servers from inheriting
// host database or LLM credentials in os.Environ().
var startupSecretEnvVars = []string{
	"ARTEX_PG_DSN",
	"ANTHROPIC_API_KEY",
	"OPENAI_API_KEY",
	"GEMINI_API_KEY",
	"GOOGLE_API_KEY",
	"ARTEX_LLM_PROXY",
}

// ScrubStartupSecrets unsets bootstrap database, proxy, and LLM API key
// environment variables from the current process environment.
func ScrubStartupSecrets() {
	for _, key := range startupSecretEnvVars {
		_ = os.Unsetenv(key)
	}
}

// savedKeyAllowedForEndpoint reports whether a stored LLM API key saved for
// (savedProvider, savedBaseURL, savedProxy) may be reused when testing or
// listing models against (reqProvider, reqBaseURL, reqProxy). Empty request
// fields mean "keep saved".
func savedKeyAllowedForEndpoint(savedProvider, savedBaseURL, savedProxy, reqProvider, reqBaseURL, reqProxy string) bool {
	if rp := normalizeLLMProviderKey(reqProvider); rp != "" && rp != normalizeLLMProviderKey(savedProvider) {
		return false
	}
	if rb := normalizeLLMBaseURLKey(reqBaseURL); rb != "" && rb != normalizeLLMBaseURLKey(savedBaseURL) {
		return false
	}
	if rpx := normalizeLLMProxyKey(reqProxy); rpx != "" && rpx != normalizeLLMProxyKey(savedProxy) {
		return false
	}
	return true
}

func normalizeLLMProxyKey(raw string) string {
	s := strings.TrimRight(strings.TrimSpace(raw), "/")
	if s == "" {
		return ""
	}
	if u, err := url.Parse(s); err == nil && u.Scheme != "" && u.Host != "" {
		u.Scheme = strings.ToLower(u.Scheme)
		u.Host = strings.ToLower(u.Host)
		return strings.TrimRight(u.String(), "/")
	}
	return s
}

func normalizeLLMProviderKey(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	if p == "" {
		return ""
	}
	return p
}

func normalizeLLMBaseURLKey(raw string) string {
	s := strings.TrimRight(strings.TrimSpace(raw), "/")
	if s == "" {
		return ""
	}
	for _, suffix := range []string{"/v1/messages", "/chat/completions", "/responses"} {
		s = strings.TrimRight(strings.TrimSuffix(s, suffix), "/")
	}
	if u, err := url.Parse(s); err == nil && u.Scheme != "" && u.Host != "" {
		u.Scheme = strings.ToLower(u.Scheme)
		u.Host = strings.ToLower(u.Host)
		return strings.TrimRight(u.String(), "/")
	}
	return s
}

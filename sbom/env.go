package sbom

import (
	"path/filepath"
	"strings"
)

// NewEnv takes the folders that programs use from environment variables.
func NewEnv(home string, get func(string) string) Env {
	env := Env{Home: home, Path: get("PATH"), NpmCache: get("npm_config_cache"), UVCache: get("UV_CACHE_DIR"), UVTools: get("UV_TOOL_DIR"),
		ClaudeDir: get("CLAUDE_CONFIG_DIR"), ClaudePlugins: get("CLAUDE_CODE_PLUGIN_CACHE_DIR"), Config: get("XDG_CONFIG_HOME"),
		OllamaModels: get("OLLAMA_MODELS"), HuggingFace: get("HF_HUB_CACHE")}
	if d := get("HF_HOME"); env.HuggingFace == "" && d != "" {
		env.HuggingFace = filepath.Join(d, "hub")
	}
	if d := get("XDG_CACHE_HOME"); env.UVCache == "" && d != "" {
		env.UVCache = filepath.Join(d, "uv")
	}
	if d := get("XDG_DATA_HOME"); env.UVTools == "" && d != "" {
		env.UVTools = filepath.Join(d, "uv", "tools")
	}
	env.Indexes = map[string]string{}
	for _, k := range strings.Fields("npm_config_registry NPM_CONFIG_REGISTRY " + pipIndexes + " " + uvIndexes) {
		env.Indexes[k] = get(k)
	}
	return env
}

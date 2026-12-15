// AI seed list: the curated shadow-AI detector (docs/enrichment-scope.md S9).
// Name fragments of known AI products, classified WITHOUT any external source,
// so names the resolver chain will never know ("claude code url handler",
// "docker-mcp", "comfy desktop") still get their AI class. Categories are
// additive to whatever the source chain returns — an AI tool stays whatever
// Wikipedia says it is, plus its AI class.
package enrich

import "strings"

// aiSeedList entries are most-specific-first: "claude code" must match before
// bare "claude", "github copilot" before bare "copilot". Matching is
// word-boundary (keywordMatch), lowercased — "llama" hits "llama.cpp" but
// never "llamascopes". Conservative bar: every entry is a product whose
// primary identity is AI; ambiguous generic words stay out — a missed AI tool
// is worse than a late one, but a wrong category is worse than a miss.
//
// Deliberately EXCLUDED despite being real agent harnesses, because their
// names collide with non-AI software (checked against the live fleet, Dec
// 2026): bare "pi" (pi-hole, raspberry pi — use the qualified "pi coding
// agent" forms instead), "goose" (Goose Goose Duck), "amp" (audio/AMP
// tokens), "crush" (Candy Crush), "droid" (Android slang), "cursor" (the
// fleet's restore-cursor / cli-cursor node packages; also ruled out in I1).
var aiSeedList = []struct {
	keywords []string
	cats     []string
}{
	// Coding agents
	{[]string{"claude code", "claude desktop"}, []string{"AI Tool", "AI Coding Agent"}},
	{[]string{"github copilot", "github-copilot"}, []string{"AI Tool", "AI Coding Agent"}},
	{[]string{"codeium", "tabnine", "windsurf"}, []string{"AI Tool", "AI Coding Agent"}},
	// Agent harnesses / coding-agent CLIs (researched Dec 2026: the 18-CLI
	// landscape — Codex, Gemini CLI, Antigravity, opencode, Cline, Aider,
	// Kiro, Qwen Code, Kimi Code, Mistral Vibe, Pi, Hermes Agent). Both
	// space and hyphen spellings are listed: seedMatch is a literal
	// substring match, so "hermes agent" never hits "hermes-agent".
	{[]string{"codex"}, []string{"AI Tool", "AI Coding Agent"}}, // OpenAI Codex CLI
	{[]string{"gemini cli"}, []string{"AI Tool", "AI Coding Agent"}},
	{[]string{"antigravity"}, []string{"AI Tool", "AI Coding Agent"}}, // Google Antigravity CLI (agy)
	{[]string{"opencode"}, []string{"AI Tool", "AI Coding Agent"}},
	{[]string{"cline"}, []string{"AI Tool", "AI Coding Agent"}},
	{[]string{"aider"}, []string{"AI Tool", "AI Coding Agent"}},
	{[]string{"kiro"}, []string{"AI Tool", "AI Coding Agent"}}, // AWS Kiro
	{[]string{"qwen code"}, []string{"AI Tool", "AI Coding Agent"}},
	{[]string{"kimi code"}, []string{"AI Tool", "AI Coding Agent"}},
	{[]string{"mistral vibe"}, []string{"AI Tool", "AI Coding Agent"}},
	{[]string{"pi coding agent", "pi-coding-agent", "pi agent"}, []string{"AI Tool", "AI Coding Agent"}}, // earendil-works Pi
	// Bare "hermes": operator ruling (Dec 2026) — this fleet's hermes IS the
	// Nous Research Hermes Agent (~/.hermes/hermes-agent gateway). Meta's
	// Hermes JS engine shares the name but ships inside React Native apps,
	// never as a standalone inventory item.
	{[]string{"hermes", "hermes agent", "hermes-agent", "hermes_cli"}, []string{"AI Tool", "AI Coding Agent"}},
	// Agents / agent infrastructure
	{[]string{"copilot computer use", "computer use"}, []string{"AI Tool", "AI Agent"}},
	{[]string{"mcp"}, []string{"AI Tool", "AI Agent"}}, // Model Context Protocol servers
	// Assistants
	{[]string{"chatgpt", "openai", "perplexity"}, []string{"AI Tool", "AI Assistant"}},
	{[]string{"gemini"}, []string{"AI Tool", "AI Assistant"}},
	{[]string{"claude"}, []string{"AI Tool", "AI Assistant"}},
	{[]string{"copilot"}, []string{"AI Tool", "AI Assistant"}},
	{[]string{"kimi"}, []string{"AI Tool", "AI Assistant"}}, // Moonshot Kimi chat
	{[]string{"docker-ai"}, []string{"AI Tool", "AI Assistant"}},
	// Local LLM runners / fine-tuning
	{[]string{"ollama"}, []string{"AI Tool", "LLM"}},
	{[]string{"unsloth"}, []string{"AI Tool", "LLM"}},
	{[]string{"lm studio", "lmstudio", "gpt4all", "mistral", "deepseek", "qwen"}, []string{"AI Tool", "LLM"}},
	{[]string{"llama"}, []string{"AI Tool", "LLM"}},
	{[]string{"hugging face", "huggingface"}, []string{"AI Tool", "LLM"}},
	// Generative AI
	{[]string{"comfy"}, []string{"AI Tool", "Generative AI"}}, // ComfyUI / Comfy Desktop
	{[]string{"stable diffusion", "midjourney", "adobe firefly"}, []string{"AI Tool", "Generative AI"}},
}

// classifyAISeed reports the AI categories a known AI product name carries.
// Token-boundary substring match on the lowercased name; most-specific entry
// wins per category (first match of the entry list is kept, later entries can
// still add distinct categories).
func classifyAISeed(name string) ([]string, bool) {
	nm := strings.ToLower(name)
	var cats []string
	for _, e := range aiSeedList {
		for _, k := range e.keywords {
			if seedMatch(k, nm) {
				for _, c := range e.cats {
					if !contains(cats, c) {
						cats = append(cats, c)
					}
				}
				break
			}
		}
	}
	return cats, len(cats) > 0
}

// seedMatch matches keyword inside the lowercased name with product-name
// token boundaries: any non-alphanumeric character (- _ . space) delimits a
// token, so "dfd_mcp_server" carries the token "mcp" while "mcpmanager" does
// not. keywordMatch's python \b semantics treat "_" as a word rune, which
// hides tokens in the underscore-delimited binary names this fleet uses.
func seedMatch(keyword, nm string) bool {
	for off := 0; off <= len(nm)-len(keyword); {
		i := strings.Index(nm[off:], keyword)
		if i < 0 {
			return false
		}
		start, end := off+i, off+i+len(keyword)
		beforeOK := start == 0 || !isAlnumLower(nm[start-1])
		afterOK := end == len(nm) || !isAlnumLower(nm[end])
		if beforeOK && afterOK {
			return true
		}
		off = start + 1
	}
	return false
}

func isAlnumLower(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

// mergeCats is an additive, order-preserving, deduped union.
func mergeCats(base, add []string) []string {
	out := append([]string(nil), base...)
	for _, c := range add {
		if !contains(out, c) {
			out = append(out, c)
		}
	}
	return out
}

// mergeDerived folds re-derived categories into existing ones for the
// backfill pass. The ["Application"] fallback never merges — adding it to a
// specific taxonomy ("Remote Access") would pollute it — and existing
// categories are never removed: re-derivation only ever adds risk classes.
func mergeDerived(existing, derived []string) []string {
	if len(derived) == 1 && derived[0] == "Application" {
		return existing
	}
	return mergeCats(existing, derived)
}

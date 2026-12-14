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
// primary identity is AI; ambiguous generic words (cursor, jan) stay out —
// a missed AI tool is worse than a late one, but a wrong category is worse
// than a miss.
var aiSeedList = []struct {
	keywords []string
	cats     []string
}{
	// Coding agents
	{[]string{"claude code", "claude desktop"}, []string{"AI Tool", "AI Coding Agent"}},
	{[]string{"github copilot", "github-copilot"}, []string{"AI Tool", "AI Coding Agent"}},
	{[]string{"codeium", "tabnine", "windsurf"}, []string{"AI Tool", "AI Coding Agent"}},
	// Agents / agent infrastructure
	{[]string{"copilot computer use", "computer use"}, []string{"AI Tool", "AI Agent"}},
	{[]string{"mcp"}, []string{"AI Tool", "AI Agent"}}, // Model Context Protocol servers
	// Assistants
	{[]string{"chatgpt", "openai", "perplexity"}, []string{"AI Tool", "AI Assistant"}},
	{[]string{"gemini"}, []string{"AI Tool", "AI Assistant"}},
	{[]string{"claude"}, []string{"AI Tool", "AI Assistant"}},
	{[]string{"copilot"}, []string{"AI Tool", "AI Assistant"}},
	{[]string{"docker-ai"}, []string{"AI Tool", "AI Assistant"}},
	// Local LLM runners / fine-tuning
	{[]string{"ollama"}, []string{"AI Tool", "LLM"}},
	{[]string{"unsloth"}, []string{"AI Tool", "LLM"}},
	{[]string{"lm studio", "lmstudio", "gpt4all", "mistral", "deepseek"}, []string{"AI Tool", "LLM"}},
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

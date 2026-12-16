package httpx

import "fmt"

// SelfCheck guards the regex validator's Python-parity allowances so a real
// syntax error is still rejected while Python-only repeat syntax is passed to
// Memgraph.
func SelfCheck() (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("httpx self-check failed: %v", r)
		}
	}()
	for _, pat := range []string{"a{2}+", "a{2,3}+", "a++", "a*+", "a?+", "(?=x)", `\1`} {
		if msg, ok := ValidateUserRegex(pat); !ok {
			panic(fmt.Sprintf("python-valid regex %q rejected: %s", pat, msg))
		}
	}
	for _, pat := range []string{"(unclosed", "a{2}{3}", "[z-a]"} {
		if _, ok := ValidateUserRegex(pat); ok {
			panic(fmt.Sprintf("invalid regex %q accepted", pat))
		}
	}
	return nil
}

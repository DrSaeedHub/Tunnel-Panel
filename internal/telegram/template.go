package telegram

import (
	"sort"
	"strings"
)

// Render substitutes {placeholder} tokens in a message template with the given
// values. Keys are named without braces; Render adds them. A key with no value
// is left as its literal "{key}" rather than blanked, so a template that names
// something the event did not supply is visible in the message instead of
// silently losing a word.
//
// Longer keys are substituted first: when two placeholders match at the same
// position -- {to} inside {to}} -- the replacer takes the earlier argument, so
// the order must not depend on the random iteration order of the vars map.
//
// The template is rendered at send time, not when the message is queued, so an
// edit to the template applies to messages already waiting.
func Render(tmpl string, vars map[string]string) string {
	if tmpl == "" {
		tmpl = "{event}: {detail}"
	}
	if len(vars) == 0 {
		return tmpl
	}
	keys := make([]string, 0, len(vars))
	for key := range vars {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	pairs := make([]string, 0, len(keys)*2)
	for _, key := range keys {
		pairs = append(pairs, "{"+key+"}", vars[key])
	}
	return strings.NewReplacer(pairs...).Replace(tmpl)
}
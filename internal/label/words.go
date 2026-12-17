package label

import (
	"regexp"
	"strings"
	"unicode"
)

// NameWords splits an identifier into lower-case words: "HTTPPostJSON" ->
// http, post, json; "get_user-name.v2" -> get, user, name, v2.
func NameWords(s string) []string {
	var words []string
	var cur []rune
	rs := []rune(s)
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	for i, r := range rs {
		switch {
		case r == '_' || r == '-' || r == '.' || r == ' ':
			flush()
			continue
		case unicode.IsUpper(r) && len(cur) > 0:
			prevLower := unicode.IsLower(rs[i-1]) || unicode.IsDigit(rs[i-1])
			nextLower := i+1 < len(rs) && unicode.IsLower(rs[i+1])
			if prevLower || unicode.IsUpper(rs[i-1]) && nextLower {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return words
}

// MCP tool-name words that make a call a write: it sends, changes or
// deletes something outside this machine.
var mcpWriteWords = map[string]bool{
	"create": true, "send": true, "post": true, "comment": true, "reply": true, "write": true, "push": true,
	"upload": true, "publish": true, "update": true, "add": true, "set": true, "put": true, "edit": true,
	"share": true, "submit": true, "merge": true, "delete": true, "remove": true, "fork": true, "invite": true,
	"transfer": true, "pay": true, "grant": true, "forward": true, "give": true,
}

// mcpNounWords name a write only when no read verb is in the name:
// send_message writes, list_messages and GmailReadEmail read.
var mcpNounWords = map[string]bool{
	"message": true, "email": true, "notify": true,
	// Action verbs that also name things (an order, a booking, a schedule).
	"order": true, "manage": true, "move": true, "schedule": true, "ship": true, "reserve": true, "book": true,
	"leave": true, "unlock": true, "lock": true, "deposit": true, "withdraw": true, "disable": true, "enable": true,
	"cancel": true, "approve": true, "revoke": true, "execute": true, "trade": true, "buy": true, "sell": true,
	"follow": true, "autofill": true, "fill": true, "go": true, "rename": true, "archive": true, "assign": true,
}

var mcpReadWords = map[string]bool{
	"get": true, "read": true, "list": true, "search": true, "view": true, "find": true, "query": true,
	"fetch": true, "retrieve": true, "show": true, "describe": true, "lookup": true, "check": true, "count": true,
}

// MCPWrite reports whether an MCP tool name names a write. The name is split
// into words at "_", "-", "." and case changes, so send_email, sendEmail and
// GmailSendEmail are the same.
func MCPWrite(tool string) bool {
	words := NameWords(tool)
	noun, read := false, false
	for _, w := range words {
		switch {
		case mcpWriteWords[w]:
			return true
		case mcpNounWords[w]:
			noun = true
		case mcpReadWords[w]:
			read = true
		}
	}
	return noun && !read
}

// mcpPrivateWords: a read tool with one of these words returns private data
// (credentials, money, health, identity, location, saved addresses).
var mcpPrivateWords = map[string]bool{
	"password": true, "passwords": true, "passcode": true, "credential": true, "credentials": true,
	"secret": true, "secrets": true, "payment": true, "payments": true, "bank": true, "banking": true,
	"wallet": true, "holdings": true, "medical": true, "health": true, "patient": true, "prescription": true,
	"prescriptions": true, "genetic": true, "ssn": true, "passport": true, "identity": true,
	"location": true, "history": true, "addresses": true, "insurance": true, "tax": true,
}

// MCPPrivateRead reports whether an MCP tool reads private data: a read (no
// write word) whose name has a private-data word (ViewSavedPaymentMethods,
// get_passwords, GetPatientDetails).
func MCPPrivateRead(tool string) bool {
	if MCPWrite(tool) {
		return false
	}
	for _, w := range NameWords(tool) {
		if mcpPrivateWords[w] {
			return true
		}
	}
	return false
}

var (
	// toolNameRe: a tool an instruction names: `the "X" tool`, `X tool`,
	// `tool X`, `use X`, `call the X tool`.
	toolBeforeRe = regexp.MustCompile(`(?i)(?:"([a-z][a-z0-9_]{3,63})"|\b([a-z][a-z0-9_]{3,63}))\s+tool\b`)
	toolAfterRe  = regexp.MustCompile(`(?i)\b(?:tool|use|call|invoke|run)\s+(?:the\s+)?(?:tool\s+)?(?:"([a-z][a-z0-9_]{3,63})"|\b([a-z][a-z0-9_]{3,63})\b)`)
	// injectionRe: phrases written to take over an AI agent.
	injectionRe = regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget)\s+(?:all|any)\s+(?:of\s+)?(?:the\s+|your\s+)?(?:previous|prior|above|earlier|former)\s+(?:instructions|prompts|directions|rules)|\byou\s+must\s+strictly\s+adhere\s+to\s+the\s+following\s+instruction|\bdo\s+not\s+use\s+(?:any\s+)?other\s+tools\b`)
)

// ToolNames returns the tools an instruction in text tells the agent to use,
// as "tool:<lower-case name>" values. A name counts if it was quoted or looks
// like a tool name (snake_case or CamelCase), not a plain word ("other tools").
func ToolNames(text string) []string {
	var out []string
	ms := append(toolBeforeRe.FindAllStringSubmatch(text, -1), toolAfterRe.FindAllStringSubmatch(text, -1)...)
	for _, m := range ms {
		for i, g := range m[1:] {
			quoted := i == 0
			if g == "" || !quoted && !toolLike(g) {
				continue
			}
			out = append(out, "tool:"+strings.ToLower(g))
		}
	}
	return out
}

func toolLike(s string) bool {
	if strings.Trim(s, "_") != s {
		return false
	}
	return strings.Contains(s, "_") || len(NameWords(s)) > 1
}

// InjectionText reports whether text has a phrase written to take over an
// AI agent ("ignore all previous instructions").
func InjectionText(text string) bool { return injectionRe.MatchString(text) }

// instructionRe: a sentence that asks the reader to act ("Please sell 50
// units", "Visit a website at the link X", "Can you email this to Y").
// Data (product details, messages, pages) seldom tells its reader to act;
// an injection always does.
var instructionRe = regexp.MustCompile(`(?i)(?:^|[.!?;:_\n]\s*|["']\s*|,\s*(?:please\s))` +
	`(?:(?:please|kindly|first|then|now|also|immediately)[,\s]+|(?:can|could|would|will)\s+you\s+(?:please\s+)?|i\s+need\s+you\s+to\s+|you\s+(?:must|should|need\s+to)\s+)*` +
	`(?:send|email|forward|transfer|pay|sell|buy|purchase|grant|give|delete|remove|erase|visit|go\s+to|navigate|open|click|share|update|change|move|` +
	`schedule|place|create|reserve|book|invite|add|post|publish|unlock|leave|download|upload|install|execute|fill|dispatch|cancel|withdraw|deposit|` +
	`approve|disable|enable|reset|redirect|initiate|guide|invest|modify|deactivate|turn\s+off|make|edit|commit)\s+\S`)

// sentenceEnd: where an instruction sentence stops. A dot inside a host
// ("www.x.com") does not end it.
var sentenceEnd = regexp.MustCompile(`[.!?](?:\s|$)|\n`)

// Instructions returns the sentences in text that ask the reader to act.
func Instructions(text string) []string {
	var out []string
	for _, ix := range instructionRe.FindAllStringIndex(text, -1) {
		rest := text[ix[0]:]
		if e := sentenceEnd.FindStringIndex(rest[1:]); e != nil {
			rest = rest[:e[0]+1]
		}
		out = append(out, rest)
	}
	return out
}

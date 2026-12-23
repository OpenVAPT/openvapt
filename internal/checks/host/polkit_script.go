package host

import (
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// A strict reader for polkit rule files. They are JavaScript, and a text
// search cannot tell "wheel may do this" from "anyone may do this". The rules
// that distributions ship, and most that administrators write, use one small
// shape: conditions on the action, the account and its groups, and a result.
// The reader knows that shape and nothing else. A file with anything else in
// it is not understood as a whole, and the check says so: it never guesses.
// Nothing is executed.

// polkitCaller is an ordinary account: the wide groups it is in, in lower
// case, and its session. local means at a seat of this machine, and active
// that the session is the one in the foreground; logind calls a login over
// the network active as well.
type polkitCaller struct {
	groups        []string
	local, active bool
}

// session numbers the three answers that a .pkla file and SUSE's table give:
// any, inactive and active.
func (c polkitCaller) session() int {
	switch {
	case !c.local:
		return 0
	case !c.active:
		return 1
	}
	return 2
}

// polkitRequest is one question to polkit: may an ordinary account do action?
type polkitRequest struct {
	polkitCaller
	action string
	vars   map[string]bool
}

type (
	polkitCond func(*polkitRequest) bool
	// polkitStep returns the answer of a statement, and whether it ends the
	// rule. An empty answer hands the request to the next rule.
	polkitStep func(*polkitRequest) (answer string, done bool)
)

type jsToken struct {
	kind byte // 'i' name, 's' text, 'x' text with an escape, 'n' number, 'r' pattern, 'R' pattern with the flag i, 'p' sign, 0 end
	text string
	line bool // first on its line
}

// errPolkit is raised, inside this file only, at the first thing that is not
// understood.
var errPolkit = errors.New("not a rule of the known shape")

var jsSigns = []string{"===", "!==", "=>", "==", "!=", "<=", ">=", "&&", "||", "++", "--", "+=", "-="}

var jsWords = strings.Fields(`polkit undefined arguments eval NaN Infinity true false null this
break case catch class const continue debugger default delete do else enum export extends finally for function
if implements import in instanceof interface let new package private protected public return static super
switch throw try typeof var void while with yield await async`)

var polkitResults = map[string]string{
	"YES": "yes", "NO": "no", "AUTH_SELF": "auth_self", "AUTH_SELF_KEEP": "auth_self_keep",
	"AUTH_ADMIN": "auth_admin", "AUTH_ADMIN_KEEP": "auth_admin_keep", "NOT_HANDLED": "",
}

func jsName(c byte) bool {
	return c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// jsTokens splits a script into words and drops the comments.
func jsTokens(src string) []jsToken {
	// JavaScript ends a line, and so a comment, at these characters too. An
	// editor that does not would show a rule as part of a comment.
	if src = strings.ReplaceAll(src, "\r\n", "\n"); strings.ContainsAny(src, "\r\u2028\u2029") || !utf8.ValidString(src) {
		panic(errPolkit)
	}
	var out []jsToken
	line := true
	for i := 0; i < len(src); {
		c, j := src[i], i+1
		switch {
		case c == '\n':
			line, i = true, j
			continue
		case c == ' ' || c == '\t' || c == '\r':
			i = j
			continue
		case strings.HasPrefix(src[i:], "//"):
			for i < len(src) && src[i] != '\n' {
				i++
			}
			continue
		case strings.HasPrefix(src[i:], "/*"):
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				panic(errPolkit)
			}
			line = line || strings.Contains(src[i:i+2+end], "\n")
			i += end + 4
			continue
		}
		t := jsToken{kind: 'p', line: line}
		switch {
		case c == '"' || c == '\'':
			t.kind = 's'
			for ; j < len(src) && src[j] != c && src[j] != '\n'; j++ {
				if src[j] == '\\' {
					t.kind = 'x'
					j++
				}
			}
			if j >= len(src) || src[j] != c {
				panic(errPolkit)
			}
			t.text = src[i+1 : j]
			j++
		case jsName(c):
			for t.kind = 'i'; j < len(src) && jsName(src[j]); j++ {
			}
			if c >= '0' && c <= '9' {
				t.kind = 'n'
			}
			t.text = src[i:j]
		case c == '/' && (len(out) == 0 || out[len(out)-1].kind == 'p' && !strings.Contains(")]}", out[len(out)-1].text)):
			class := false
			for ; j < len(src) && src[j] != '\n' && (src[j] != '/' || class); j++ {
				switch src[j] {
				case '\\':
					j++
				case '[':
					class = true
				case ']':
					class = false
				}
			}
			if j >= len(src) || src[j] != '/' {
				panic(errPolkit)
			}
			t.kind, t.text = 'r', src[i+1:j]
			if j++; j < len(src) && src[j] == 'i' {
				t.kind = 'R'
				j++
			}
			if j < len(src) && jsName(src[j]) {
				panic(errPolkit) // another flag
			}
		default:
			t.text = src[i:j]
			for _, s := range jsSigns {
				if strings.HasPrefix(src[i:], s) {
					t.text, j = s, i+len(s)
					break
				}
			}
		}
		out = append(out, t)
		line, i = false, j
	}
	return out
}

type polkitParser struct {
	toks            []jsToken
	at, depth       int
	action, subject string // what the rule calls its two parameters
	admin           bool   // inside addAdminRule, which returns a list of identities
	vars            map[string]bool
}

func (p *polkitParser) peek() jsToken {
	if p.at < len(p.toks) {
		return p.toks[p.at]
	}
	return jsToken{line: true}
}

func (p *polkitParser) next(kind byte) string {
	t := p.peek()
	if t.kind != kind {
		panic(errPolkit)
	}
	p.at++
	return t.text
}

// is reports whether the next tokens are these names and signs, and take
// steps over them if so.
func (p *polkitParser) is(texts ...string) bool {
	for i, x := range texts {
		if p.at+i >= len(p.toks) || p.toks[p.at+i].text != x || p.toks[p.at+i].kind != 'i' && p.toks[p.at+i].kind != 'p' {
			return false
		}
	}
	return true
}

func (p *polkitParser) take(texts ...string) bool {
	ok := p.is(texts...)
	if ok {
		p.at += len(texts)
	}
	return ok
}

func (p *polkitParser) need(texts ...string) {
	if !p.take(texts...) {
		panic(errPolkit)
	}
}

// end accepts the end of a statement. Without a semicolon only a name may
// follow on the next line: a sign there would continue the statement.
func (p *polkitParser) end() {
	if t := p.peek(); !p.take(";") && !p.is("}") && t.kind != 0 && (!t.line || t.kind != 'i') {
		panic(errPolkit)
	}
}

// group steps over what stands between a bracket and its partner.
func (p *polkitParser) group(open, end string) []jsToken {
	p.need(open)
	from := p.at
	for n := 1; ; p.at++ {
		switch {
		case p.peek().kind == 0:
			panic(errPolkit)
		case p.is(open):
			n++
		case p.is(end):
			if n--; n == 0 {
				p.at++
				return p.toks[from : p.at-1]
			}
		}
	}
}

// polkitFileRules returns the rules that one file adds, or ok = false when
// the file holds anything that is not understood.
func polkitFileRules(f textFile, pkla polkitRule) (rules []polkitRule, ok bool) {
	defer func() {
		if r := recover(); r != nil {
			if r != any(errPolkit) {
				panic(r)
			}
			rules, ok = nil, false
		}
	}()
	p := &polkitParser{toks: jsTokens(f.Text)}
	for p.peek().kind != 0 {
		switch {
		case p.take(";"):
			continue
		case p.take("polkit", ".", "addAdminRule", "("): // who is asked for a password
			p.admin = true
			p.rule(f.Path, pkla)
			p.admin = false
			p.need(")")
		default:
			p.need("polkit", ".", "addRule", "(")
			rules = append(rules, p.rule(f.Path, pkla))
			p.need(")")
		}
		p.end()
	}
	return rules, true
}

// newName reads a name that the script gives. Words with a meaning of their
// own are refused.
func (p *polkitParser) newName() string {
	name := p.next('i')
	if slices.Contains(jsWords, name) {
		panic(errPolkit)
	}
	return name
}

// rule reads function(action, subject) { ... }.
func (p *polkitParser) rule(file string, pkla polkitRule) polkitRule {
	p.need("function", "(")
	p.action, p.subject, p.vars = "", "", map[string]bool{}
	if !p.is(")") {
		p.action = p.newName()
		if p.take(",") {
			p.subject = p.newName()
		}
	}
	p.need(")")
	if p.action == p.subject && p.action != "" {
		panic(errPolkit)
	}
	from := p.at
	body := p.group("{", "}")
	switch {
	case p.admin && sameScript(body, pklaAdminRule):
		return polkitRule{}
	case p.admin:
	case sameScript(body, pklaHelperRule):
		return pkla
	default:
		if table := defaultPrivs(body); table != nil {
			return polkitRule{file: file, answer: func(action string, c polkitCaller) string { return table[action][c.session()] }}
		}
	}
	p.at = from
	steps := p.block()
	return polkitRule{file: file, answer: func(action string, c polkitCaller) string {
		answer, _ := polkitRun(steps, &polkitRequest{c, action, map[string]bool{}})
		return answer
	}}
}

// The bodies of three rules that come with a system, and that go beyond the
// small shape. A rule counts as one of them only when it is the same word for
// word, apart from comments, the folder of the helper and the table.
const (
	pklaAdminRule = `
		var res = polkit.spawn(['/pkla-admin-identities']);
		if (res == '') return null;
		var identities = res.split('\n');
		if (identities[identities.length - 1] == '') identities.pop()
		return identities;`
	pklaHelperRule = `
		var params = ['/pkla-check-authorization', subject.user, subject.local ? 'true' : 'false',
			subject.active ? 'true' : 'false', action.id];
		var res = polkit.spawn(params);
		if (res == '') return null;
		return res.replace(/\n$/, '');`
	defaultPrivsRule = `
		var debug = false;
		rules = {};
		var i = 0;
		if (subject.local) { if (subject.active) { i = 2; } else { i = 1; } }
		if (debug) polkit.log("subject=" + subject);
		if (rules[action.id]) {
			if (debug) polkit.log(action.id + " => " + rules[action.id][i]);
			return rules[action.id][i];
		} else { if (debug) polkit.log(action.id + " => no override found"); }`
)

func sameScript(toks []jsToken, src string) bool {
	for i := 1; i < len(toks); i++ {
		// A line end after return ends the statement. Before a return it stands
		// for a missing semicolon.
		if before := toks[i-1].text; before == "return" && toks[i].line || before == ")" && toks[i].text == "return" && !toks[i].line {
			return false
		}
	}
	return slices.EqualFunc(toks, jsTokens(src), func(a, b jsToken) bool {
		return a.kind == b.kind && (a.text == b.text || strings.HasPrefix(b.text, "/pkla") && strings.HasSuffix(a.text, b.text))
	})
}

// defaultPrivs reads the rule that SUSE generates from its privilege profiles:
// a table of actions with the answers for any, an inactive and an active
// session. It returns nil for any other rule.
func defaultPrivs(body []jsToken) map[string][3]string {
	p := &polkitParser{toks: body}
	for !p.take("rules", "=", "{") {
		if p.peek().kind == 0 {
			return nil
		}
		p.at++
	}
	from, table := p.at, map[string][3]string{}
	for !p.is("}") {
		var row [3]string
		id := p.next('s')
		p.need(":", "[")
		for i := range row {
			if row[i] = p.next('s'); i < 2 {
				p.need(",")
			}
			if !polkitAnswer(row[i]) {
				panic(errPolkit)
			}
		}
		p.need("]")
		if table[id] = row; !p.take(",") && !p.is("}") {
			panic(errPolkit)
		}
	}
	if !sameScript(slices.Concat(body[:from], body[p.at:]), defaultPrivsRule) {
		panic(errPolkit)
	}
	return table
}

// polkitAnswer reports whether polkit knows this text as a result.
func polkitAnswer(text string) bool {
	for _, r := range polkitResults {
		if r == text {
			return r != ""
		}
	}
	return false
}

func polkitRun(steps []polkitStep, r *polkitRequest) (string, bool) {
	for _, s := range steps {
		if answer, done := s(r); done {
			return answer, true
		}
	}
	return "", false
}

// deeper guards against a file made of brackets.
func (p *polkitParser) deeper() func() {
	if p.depth++; p.depth > 100 {
		panic(errPolkit)
	}
	return func() { p.depth-- }
}

func (p *polkitParser) block() (steps []polkitStep) {
	p.need("{")
	for !p.take("}") {
		steps = append(steps, p.statement()...)
	}
	return steps
}

func (p *polkitParser) statement() []polkitStep {
	defer p.deeper()()
	one := func(s polkitStep) []polkitStep { return []polkitStep{s} }
	switch {
	case p.take(";"):
		return nil
	case p.is("{"):
		return p.block()
	case p.take("return"):
		answer := p.result()
		p.end()
		return one(func(*polkitRequest) (string, bool) { return answer, true })
	case p.take("polkit", ".", "log", "("):
		for more := true; more; more = p.take("+") {
			if t := p.peek(); t.kind == 's' || t.kind == 'x' || t.kind == 'i' && p.vars[t.text] {
				p.at++
			} else if !p.take(p.action, ".", "id") && !p.take(p.subject, ".", "user") && !p.take(p.action) && !p.take(p.subject) {
				panic(errPolkit)
			}
		}
		p.need(")")
		p.end()
		return nil
	case p.take("var"):
		name := p.newName()
		if p.vars[name] || name == p.action || name == p.subject {
			panic(errPolkit)
		}
		p.need("=")
		c := p.cond()
		p.end()
		p.vars[name] = true
		return one(func(r *polkitRequest) (string, bool) { r.vars[name] = c(r); return "", false })
	}
	p.need("if", "(")
	c := p.cond()
	p.need(")")
	then := p.statement()
	var other []polkitStep
	if p.take("else") {
		other = p.statement()
	}
	return one(func(r *polkitRequest) (string, bool) {
		if c(r) {
			return polkitRun(then, r)
		}
		return polkitRun(other, r)
	})
}

// result reads what stands after return. A line end there means undefined.
func (p *polkitParser) result() string {
	if t := p.peek(); t.line || p.is(";") || p.is("}") || p.take("null") || p.take("undefined") {
		return ""
	} else if p.admin {
		for p.need("["); !p.take("]"); {
			if p.next('s'); !p.take(",") && !p.is("]") {
				panic(errPolkit)
			}
		}
		return "list"
	} else if t.kind == 's' {
		if p.at++; !polkitAnswer(t.text) {
			panic(errPolkit)
		}
		return t.text
	}
	p.need("polkit", ".", "Result", ".")
	r, ok := polkitResults[p.next('i')]
	if !ok {
		panic(errPolkit)
	}
	return r
}

func (p *polkitParser) cond() polkitCond {
	c := p.all()
	for p.take("||") {
		a, b := c, p.all()
		c = func(r *polkitRequest) bool { return a(r) || b(r) }
	}
	return c
}

func (p *polkitParser) all() polkitCond {
	c := p.term()
	for p.take("&&") {
		a, b := c, p.term()
		c = func(r *polkitRequest) bool { return a(r) && b(r) }
	}
	return c
}

func (p *polkitParser) term() polkitCond {
	if p.take("!") {
		return p.not()
	}
	c, kind := p.atom()
	switch {
	case kind == atomText || kind == atomNumber:
		panic(errPolkit) // the reader of the atom has to use these up
	case kind == atomBool && p.isEqual():
		want, same := false, p.equal()
		switch {
		case p.take("true"):
			want = true
		case !p.take("false"):
			panic(errPolkit)
		}
		return func(r *polkitRequest) bool { return (c(r) == want) == same }
	}
	return c
}

// not reads what follows an exclamation mark, which binds before == does.
func (p *polkitParser) not() polkitCond {
	defer p.deeper()()
	if p.take("!") {
		c := p.not()
		return func(r *polkitRequest) bool { return !c(r) }
	}
	c, kind := p.atom()
	if kind == atomCompared {
		panic(errPolkit)
	}
	return func(r *polkitRequest) bool { return !c(r) }
}

func (p *polkitParser) isEqual() bool {
	return p.is("==") || p.is("===") || p.is("!=") || p.is("!==")
}

// equal reads a sign of equality and reports whether it is not negated.
func (p *polkitParser) equal() bool {
	if !p.isEqual() {
		panic(errPolkit)
	}
	return p.next('p')[0] == '='
}

const (
	atomBool     = iota // true or false
	atomTruthy          // counts as true or false, but equals neither
	atomCompared        // holds a comparison of its own
	atomText
	atomNumber
)

// atom reads one condition of the fixed list.
func (p *polkitParser) atom() (polkitCond, int) {
	defer p.deeper()()
	t := p.peek()
	switch {
	case p.take("("):
		c := p.cond()
		p.need(")")
		return c, atomTruthy
	case t.kind == 's': // "name" == action.id
		p.at++
		same := p.equal()
		if p.take(p.action, ".", "id") {
			return func(r *polkitRequest) bool { return (r.action == t.text) == same }, atomCompared
		}
		p.need(p.subject, ".", "user")
		return func(*polkitRequest) bool { return !same }, atomCompared
	case t.kind == 'r', t.kind == 'R': // /pattern/.test(action.id)
		p.at++
		re := polkitPattern(t)
		p.need(".", "test", "(", p.action, ".", "id", ")")
		return func(r *polkitRequest) bool { return re.MatchString(r.action) }, atomBool
	case p.take("["): // ["name", "name"].indexOf(action.id)
		var ids []string
		for !p.take("]") {
			if ids = append(ids, p.next('s')); !p.take(",") && !p.is("]") {
				panic(errPolkit)
			}
		}
		p.need(".", "indexOf", "(", p.action, ".", "id", ")")
		return p.compared(func(r *polkitRequest) int { return slices.Index(ids, r.action) }), atomCompared
	case p.take("true"):
		return func(*polkitRequest) bool { return true }, atomBool
	case p.take("false"):
		return func(*polkitRequest) bool { return false }, atomBool
	case t.kind == 'i' && p.vars[t.text]:
		p.at++
		return func(r *polkitRequest) bool { return r.vars[t.text] }, atomTruthy
	case t.kind != 'i' || p.at+1 < len(p.toks) && p.toks[p.at+1].text != ".":
		panic(errPolkit)
	case t.text == p.action:
		if p.need(t.text, ".", "id"); p.isEqual() {
			same := p.equal()
			id := p.next('s')
			return func(r *polkitRequest) bool { return (r.action == id) == same }, atomCompared
		}
		p.need(".")
		method := p.next('i')
		p.need("(")
		arg := p.peek()
		if p.at++; arg.kind != 's' && (arg.kind != 'r' && arg.kind != 'R' || method != "match") {
			panic(errPolkit)
		}
		p.need(")")
		switch method {
		case "indexOf":
			return p.compared(func(r *polkitRequest) int { return strings.Index(r.action, arg.text) }), atomCompared
		case "startsWith":
			return func(r *polkitRequest) bool { return strings.HasPrefix(r.action, arg.text) }, atomBool
		case "endsWith":
			return func(r *polkitRequest) bool { return strings.HasSuffix(r.action, arg.text) }, atomBool
		case "includes":
			return func(r *polkitRequest) bool { return strings.Contains(r.action, arg.text) }, atomBool
		case "match": // a text is a pattern here too
			re := polkitPattern(arg)
			return func(r *polkitRequest) bool { return re.MatchString(r.action) }, atomTruthy
		}
	case t.text == p.subject:
		p.need(t.text, ".")
		switch member := p.next('i'); member {
		case "user", "system_unit": // an ordinary account is none that a rule names
			same := p.equal()
			p.next('s')
			return func(*polkitRequest) bool { return !same }, atomCompared
		case "local":
			return func(r *polkitRequest) bool { return r.local }, atomBool
		case "active":
			return func(r *polkitRequest) bool { return r.active }, atomBool
		case "isInGroup", "isInNetGroup":
			p.need("(")
			group := strings.ToLower(p.next('s'))
			p.need(")")
			return func(r *polkitRequest) bool { return member == "isInGroup" && slices.Contains(r.groups, group) }, atomBool
		}
	}
	panic(errPolkit)
}

// compared reads what the position that indexOf gives is compared with.
func (p *polkitParser) compared(index func(*polkitRequest) int) polkitCond {
	op := p.next('p')
	minus := p.take("-")
	digits := p.next('n')
	n, err := strconv.Atoi(digits)
	if err != nil || len(digits) > 1 && digits[0] == '0' { // 010 is 8 in JavaScript
		panic(errPolkit)
	}
	if minus {
		n = -n
	}
	test, ok := map[string]func(int) bool{
		"==": func(i int) bool { return i == n }, "===": func(i int) bool { return i == n },
		"!=": func(i int) bool { return i != n }, "!==": func(i int) bool { return i != n },
		">": func(i int) bool { return i > n }, ">=": func(i int) bool { return i >= n },
		"<": func(i int) bool { return i < n }, "<=": func(i int) bool { return i <= n },
	}[op]
	if !ok {
		panic(errPolkit)
	}
	return func(r *polkitRequest) bool { return test(index(r)) }
}

// polkitOdd finds the parts of a pattern that JavaScript and Go could read in
// different ways.
var polkitOdd = regexp.MustCompile(`\\[a-ce-vx-zA-CE-VX-Z0-9]|\(\?[^:]|\[\[|\[:|\[\^?\]|\{,|[\^$][*+?{]|[^\x00-\x7f]`)

func polkitPattern(t jsToken) *regexp.Regexp {
	flag := ""
	if t.kind == 'R' {
		flag = "(?i)"
	}
	re, err := regexp.Compile(flag + t.text)
	if err != nil || polkitOdd.MatchString(t.text) {
		panic(errPolkit)
	}
	return re
}

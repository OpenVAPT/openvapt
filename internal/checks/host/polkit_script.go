package host

import (
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// A small reader for polkit rule files. They are JavaScript, and a text
// search cannot tell "wheel may do this" from "anyone may do this". Each rule
// is therefore worked out for one ordinary account and one action. The reader
// knows the parts of the language that rules use (conditions, comparisons,
// text and list searches, helper functions, switch). Whatever it does not
// know, such as a loop or a helper program, has the value jsUnknown, and a
// condition on it counts as "may be true, may be false". Nothing is executed.

type (
	jsUnknown struct{}
	jsList    struct {
		items   []any
		unknown bool // the content is not known
	}
	jsFunc struct {
		params []string
		body   []jsStmt
		scope  *jsScope
	}
	// jsObject is one of the objects polkit provides: a method or property
	// is looked up by name.
	jsObject struct {
		props   map[string]any
		methods map[string]func(args []any) any
	}
	jsScope struct {
		vars   map[string]any
		parent *jsScope
		run    *jsRun
	}
	// jsRun is the state shared by all rule files.
	jsRun struct {
		maybe int // above 0 inside a branch that may not be taken
		depth int
		steps int
	}
	jsExpr func(*jsScope) any
	jsStmt func(*jsScope) jsOutcome
	// jsOutcome says how a statement can end: go on to the next one, leave a
	// switch, or return one of vals.
	jsOutcome struct {
		next, brk bool
		vals      []any
	}
)

const (
	jsMaxDepth = 200
	jsMaxSteps = 200000 // function calls, for all rules and actions together
	jsMaxText  = 65536  // bytes in a joined text
)

func (s *jsScope) find(name string) *jsScope {
	for ; s != nil; s = s.parent {
		if _, ok := s.vars[name]; ok {
			return s
		}
	}
	return nil
}

func (s *jsScope) set(name string, v any) {
	if s.run.maybe > 0 {
		v = jsUnknown{}
	}
	s.vars[name] = v
}

// ---------- words ----------

type jsToken struct {
	kind byte // 'i' name, 's' text, 'n' number, 'r' pattern, 'p' sign, 0 end
	text string
	line bool // first on its line
}

var errJS = errors.New("unsupported script")

var jsSigns = []string{"===", "!==", "=>", "==", "!=", "<=", ">=", "&&", "||", "++", "--", "+=", "-="}

func jsTokens(src string) ([]jsToken, error) {
	var out []jsToken
	line := true
	add := func(kind byte, text string) {
		out = append(out, jsToken{kind, text, line})
		line = false
	}
	isName := func(c byte) bool {
		return c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
	}
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == '\n':
			line = true
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case strings.HasPrefix(src[i:], "//"):
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case strings.HasPrefix(src[i:], "/*"):
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				return out, errJS
			}
			line = line || strings.Contains(src[i:i+2+end], "\n")
			i += end + 4
		case c == '"' || c == '\'':
			var b strings.Builder
			j := i + 1
			for ; j < len(src) && src[j] != c; j++ {
				if src[j] == '\n' {
					return out, errJS
				}
				if src[j] == '\\' && j+1 < len(src) {
					j++
					if strings.IndexByte("nrtbfv0xu\n", src[j]) >= 0 {
						return out, errJS // not used in names of actions or groups
					}
				}
				b.WriteByte(src[j])
			}
			if j >= len(src) {
				return out, errJS
			}
			add('s', b.String())
			i = j + 1
		case c >= '0' && c <= '9':
			j := i
			for j < len(src) && (isName(src[j]) || src[j] == '.') {
				j++
			}
			add('n', src[i:j])
			i = j
		case isName(c):
			j := i
			for j < len(src) && isName(src[j]) {
				j++
			}
			add('i', src[i:j])
			i = j
		case c == '/' && jsPatternMayStart(out):
			j, class := i+1, false
			for ; j < len(src) && (src[j] != '/' || class); j++ {
				switch src[j] {
				case '\n':
					return out, errJS
				case '\\':
					j++
				case '[':
					class = true
				case ']':
					class = false
				}
			}
			if j >= len(src) {
				return out, errJS
			}
			k := j + 1
			for k < len(src) && isName(src[k]) {
				k++
			}
			pat := src[i+1 : j]
			if strings.Contains(src[j+1:k], "i") {
				pat = "(?i)" + pat
			}
			add('r', pat)
			i = k
		case c < 0x20 || c >= 0x7f || strings.IndexByte("`@#", c) >= 0:
			return out, errJS
		default:
			sign := src[i : i+1]
			for _, s := range jsSigns {
				if strings.HasPrefix(src[i:], s) {
					sign = s
					break
				}
			}
			add('p', sign)
			i += len(sign)
		}
	}
	return out, nil
}

// jsPatternMayStart tells a pattern from a division by the word before it.
func jsPatternMayStart(out []jsToken) bool {
	if len(out) == 0 {
		return true
	}
	t := out[len(out)-1]
	return t.kind == 'p' && t.text != ")" && t.text != "]" && t.text != "}" || t.kind == 'i' && t.text == "return"
}

// ---------- grammar ----------

type jsParser struct {
	toks  []jsToken
	pos   int
	depth int
}

func (p *jsParser) peek() jsToken {
	if p.pos < len(p.toks) {
		return p.toks[p.pos]
	}
	return jsToken{}
}

// is reports whether the next word is a sign or a name equal to text.
func (p *jsParser) is(text string) bool {
	t := p.peek()
	return (t.kind == 'p' || t.kind == 'i') && t.text == text
}

func (p *jsParser) take(text string) bool {
	if p.is(text) {
		p.pos++
		return true
	}
	return false
}

func (p *jsParser) need(text string) {
	if !p.take(text) {
		panic(errJS)
	}
}

var jsReserved = strings.Fields("if else for while do switch case default break continue return var let const function try catch finally throw new typeof in instanceof void delete with class this")

func (p *jsParser) name() string {
	t := p.peek()
	if t.kind != 'i' || slices.Contains(jsReserved, t.text) {
		panic(errJS)
	}
	p.pos++
	return t.text
}

func (p *jsParser) deeper() func() {
	if p.depth++; p.depth > jsMaxDepth {
		panic(errJS)
	}
	return func() { p.depth-- }
}

// end takes the end of a statement: a semicolon, or what JavaScript accepts
// in its place.
func (p *jsParser) end() {
	if t := p.peek(); !p.take(";") && t.kind != 0 && !p.is("}") && !t.line {
		panic(errJS)
	}
}

// statement reads one statement. One that the reader does not know is passed
// over, and may then return whatever result it mentions.
func (p *jsParser) statement() (st jsStmt) {
	start, depth := p.pos, p.depth
	defer func() {
		if r := recover(); r != nil {
			if r != errJS {
				panic(r)
			}
			p.pos, p.depth = start, depth
			st = p.skip()
		}
	}()
	defer p.deeper()()
	switch {
	case p.take(";"):
		return func(*jsScope) jsOutcome { return jsOutcome{next: true} }
	case p.take("{"):
		return jsBlock(p.block())
	case p.take("if"):
		p.need("(")
		cond := p.comma()
		p.need(")")
		yes := p.statement()
		no := jsStmt(func(*jsScope) jsOutcome { return jsOutcome{next: true} })
		if p.take("else") {
			no = p.statement()
		}
		return func(s *jsScope) jsOutcome {
			switch jsTruth(cond(s)) {
			case jsTrue:
				return yes(s)
			case jsFalse:
				return no(s)
			}
			s.run.maybe++
			defer func() { s.run.maybe-- }()
			return yes(s).or(no(s))
		}
	case p.take("return"):
		if t := p.peek(); t.line || t.kind == 0 || p.is(";") || p.is("}") {
			p.end()
			return func(*jsScope) jsOutcome { return jsOutcome{vals: []any{nil}} }
		}
		v := p.comma()
		p.end()
		return func(s *jsScope) jsOutcome { return jsOutcome{vals: []any{v(s)}} }
	case p.take("break"):
		p.end()
		return func(*jsScope) jsOutcome { return jsOutcome{brk: true} }
	case p.take("var"), p.take("let"), p.take("const"):
		var sts []jsStmt
		for {
			n := p.name()
			v := jsExpr(func(*jsScope) any { return nil })
			if p.take("=") {
				v = p.assign()
			}
			sts = append(sts, func(s *jsScope) jsOutcome {
				s.set(n, v(s))
				return jsOutcome{next: true}
			})
			if !p.take(",") {
				break
			}
		}
		p.end()
		return jsBlock(sts)
	case p.is("function"):
		p.pos++
		n := p.name()
		f := p.function()
		return func(s *jsScope) jsOutcome {
			s.set(n, f(s))
			return jsOutcome{next: true}
		}
	case p.take("try"):
		p.need("{")
		body := jsBlock(p.block())
		p.need("catch")
		if p.take("(") {
			p.name()
			p.need(")")
		}
		p.need("{")
		caught := jsBlock(p.block())
		return func(s *jsScope) jsOutcome {
			s.run.maybe++
			defer func() { s.run.maybe-- }()
			return body(s).or(caught(s))
		}
	case p.take("switch"):
		return p.choice()
	}
	v := p.comma()
	p.end()
	return func(s *jsScope) jsOutcome {
		v(s)
		return jsOutcome{next: true}
	}
}

// block reads statements up to and including the closing brace.
func (p *jsParser) block() []jsStmt {
	var out []jsStmt
	for !p.take("}") {
		if p.peek().kind == 0 {
			panic(errJS)
		}
		out = append(out, p.statement())
	}
	return out
}

func jsBlock(sts []jsStmt) jsStmt {
	return func(s *jsScope) (o jsOutcome) {
		before := s.run.maybe
		defer func() { s.run.maybe = before }()
		for _, st := range sts {
			r := st(s)
			o.brk = o.brk || r.brk
			o.vals = append(o.vals, r.vals...)
			if !r.next {
				return o
			}
			if r.brk || len(r.vals) > 0 {
				s.run.maybe++ // the rest is reached only sometimes
			}
		}
		o.next = true
		return o
	}
}

func (o jsOutcome) or(q jsOutcome) jsOutcome {
	return jsOutcome{next: o.next || q.next, brk: o.brk || q.brk, vals: append(slices.Clone(o.vals), q.vals...)}
}

// choice reads a switch after its keyword.
func (p *jsParser) choice() jsStmt {
	p.need("(")
	subject := p.comma()
	p.need(")")
	p.need("{")
	type arm struct {
		match jsExpr // nil for default
		at    int
	}
	var arms []arm
	var body []jsStmt
	for !p.take("}") {
		switch {
		case p.take("case"):
			arms = append(arms, arm{p.comma(), len(body)})
			p.need(":")
		case p.take("default"):
			arms = append(arms, arm{nil, len(body)})
			p.need(":")
		case len(arms) == 0 || p.peek().kind == 0:
			panic(errJS)
		default:
			body = append(body, p.statement())
		}
	}
	return func(s *jsScope) jsOutcome {
		before := s.run.maybe
		defer func() { s.run.maybe = before }()
		v := subject(s)
		out := jsOutcome{}
		other := -1
		settled := false
		for _, a := range arms {
			if a.match == nil {
				other = a.at
				continue
			}
			eq := jsEqual(v, a.match(s))
			if eq == jsFalse {
				continue
			}
			if eq == jsMaybe {
				s.run.maybe++
			}
			out = out.or(jsBlock(body[a.at:])(s))
			if eq == jsTrue {
				settled = true
				break
			}
		}
		if !settled {
			if other >= 0 {
				out = out.or(jsBlock(body[other:])(s))
			} else {
				out.next = true
			}
		}
		out.next, out.brk = out.next || out.brk, false
		return out
	}
}

// skip passes over one statement and returns a stand-in for it.
func (p *jsParser) skip() jsStmt {
	depth := 0
	yes, returns := false, false
	var assigned []string
	for start := p.pos; p.pos < len(p.toks); {
		t := p.toks[p.pos]
		if depth == 0 && p.is("}") && p.pos > start {
			break
		}
		p.pos++
		yes = yes || jsMentionsYes(t)
		returns = returns || t.kind == 'i' && t.text == "return"
		if t.kind == 'i' {
			assigned = append(assigned, t.text)
		}
		if t.kind != 'p' {
			continue
		}
		switch t.text {
		case "(", "[", "{":
			depth++
			continue
		case ")", "]", "}":
			depth--
		}
		if depth < 0 || depth == 0 && (t.text == ";" || t.text == "}") {
			break
		}
	}
	return func(s *jsScope) jsOutcome {
		for _, n := range assigned {
			if at := s.find(n); at != nil && !jsProvided[n] {
				at.vars[n] = jsUnknown{}
			}
		}
		o := jsOutcome{next: true}
		if returns {
			o.vals = append(o.vals, "other")
		}
		if yes {
			o.vals = append(o.vals, jsUnknown{})
		}
		return o
	}
}

var jsProvided = map[string]bool{"polkit": true, "action": true, "subject": true}

// jsMentionsYes reports whether a word can be the result that grants an action.
func jsMentionsYes(t jsToken) bool {
	return t.kind == 'i' && t.text == "YES" || t.kind == 's' && (t.text == "yes" || t.text == "YES")
}

// function reads a parameter list and a body.
func (p *jsParser) function() jsExpr {
	if p.peek().kind == 'i' {
		p.name()
	}
	p.need("(")
	params := p.params()
	p.need("{")
	return jsClosure(params, p.block())
}

func (p *jsParser) params() (out []string) {
	for !p.take(")") {
		out = append(out, p.name())
		if !p.take(",") && !p.is(")") {
			panic(errJS)
		}
	}
	return out
}

func jsClosure(params []string, body []jsStmt) jsExpr {
	return func(s *jsScope) any { return &jsFunc{params, body, s} }
}

// arrow reads (a, b) => ... and a => ..., or returns nil.
func (p *jsParser) arrow() jsExpr {
	at := p.pos
	end := at
	switch {
	case p.is("("):
		for end < len(p.toks) && p.toks[end].text != ")" {
			end++
		}
	case p.peek().kind != 'i':
		return nil
	}
	if end+1 >= len(p.toks) || p.toks[end+1].kind != 'p' || p.toks[end+1].text != "=>" {
		return nil
	}
	var params []string
	if p.take("(") {
		params = p.params()
	} else {
		params = []string{p.name()}
	}
	p.need("=>")
	if p.take("{") {
		return jsClosure(params, p.block())
	}
	v := p.assign()
	return jsClosure(params, []jsStmt{func(s *jsScope) jsOutcome { return jsOutcome{vals: []any{v(s)}} }})
}

func (p *jsParser) comma() jsExpr {
	v := p.assign()
	for p.take(",") {
		first, second := v, p.assign()
		v = func(s *jsScope) any { first(s); return second(s) }
	}
	return v
}

func (p *jsParser) assign() jsExpr {
	defer p.deeper()()
	if f := p.arrow(); f != nil {
		return f
	}
	if p.peek().kind == 'i' && p.pos+1 < len(p.toks) {
		if op := p.toks[p.pos+1]; op.kind == 'p' && (op.text == "=" || op.text == "+=" || op.text == "-=") {
			n := p.name()
			p.pos++
			v := p.assign()
			return func(s *jsScope) any {
				x := v(s)
				at := s.find(n)
				if at == nil {
					at = s
				}
				if op.text != "=" {
					x = jsUnknown{}
				}
				at.set(n, x)
				return x
			}
		}
	}
	cond := p.binary(0)
	if !p.take("?") {
		return cond
	}
	yes := p.assign()
	p.need(":")
	no := p.assign()
	return func(s *jsScope) any {
		switch jsTruth(cond(s)) {
		case jsTrue:
			return yes(s)
		case jsFalse:
			return no(s)
		}
		return jsUnknown{}
	}
}

// jsLevels are the binary operators from loose to tight.
var jsLevels = [][]string{{"||"}, {"&&"}, {"|"}, {"^"}, {"&"}, {"==", "!=", "===", "!=="}, {"<", ">", "<=", ">=", "in", "instanceof"}, {"+", "-"}, {"*", "/", "%"}}

func (p *jsParser) binary(level int) jsExpr {
	if level == len(jsLevels) {
		return p.unary()
	}
	left := p.binary(level + 1)
	for {
		op := p.peek()
		if op.kind != 'p' && op.kind != 'i' || !slices.Contains(jsLevels[level], op.text) {
			return left
		}
		p.pos++
		a, b := left, p.binary(level+1)
		left = func(s *jsScope) any { return jsBinary(op.text, a, b, s) }
	}
}

func (p *jsParser) unary() jsExpr {
	defer p.deeper()()
	switch {
	case p.take("!"):
		v := p.unary()
		return func(s *jsScope) any {
			switch jsTruth(v(s)) {
			case jsTrue:
				return false
			case jsFalse:
				return true
			}
			return jsUnknown{}
		}
	case p.is("-"), p.is("~"):
		op := p.peek().text
		p.pos++
		v := p.unary()
		return func(s *jsScope) any {
			n, ok := v(s).(float64)
			switch {
			case !ok:
				return jsUnknown{}
			case op == "~":
				return -n - 1
			}
			return -n
		}
	case p.take("typeof"), p.take("new"), p.take("void"):
		v := p.unary()
		return func(s *jsScope) any { v(s); return jsUnknown{} }
	}
	return p.postfix()
}

func (p *jsParser) postfix() jsExpr {
	v := p.primary()
	for {
		base := v
		switch {
		case p.take("."):
			t := p.peek()
			if t.kind != 'i' {
				panic(errJS)
			}
			p.pos++
			if p.take("(") {
				args := p.list(")")
				v = func(s *jsScope) any { return jsMethod(base(s), t.text, jsEval(args, s)) }
				continue
			}
			v = func(s *jsScope) any { return jsProperty(base(s), t.text) }
		case p.take("["):
			key := p.comma()
			p.need("]")
			v = func(s *jsScope) any {
				if k, ok := key(s).(string); ok {
					return jsProperty(base(s), k)
				}
				return jsUnknown{}
			}
		case p.take("("):
			args := p.list(")")
			v = func(s *jsScope) any { return jsCall(base(s), jsEval(args, s)) }
		default:
			return v
		}
	}
}

func (p *jsParser) list(end string) (out []jsExpr) {
	for !p.take(end) {
		out = append(out, p.assign())
		if !p.take(",") && !p.is(end) {
			panic(errJS)
		}
	}
	return out
}

func (p *jsParser) primary() jsExpr {
	t := p.peek()
	constant := func(v any) jsExpr {
		p.pos++
		return func(*jsScope) any { return v }
	}
	switch t.kind {
	case 's':
		return constant(t.text)
	case 'n':
		n, err := strconv.ParseFloat(t.text, 64)
		if err != nil {
			return constant(jsUnknown{})
		}
		return constant(n)
	case 'r':
		re, err := regexp.Compile(t.text)
		if err != nil {
			return constant(jsUnknown{})
		}
		return constant(re)
	case 'i':
		switch t.text {
		case "true", "false":
			return constant(t.text == "true")
		case "null", "undefined":
			return constant(nil)
		case "function":
			p.pos++
			return p.function()
		}
		n := p.name()
		return func(s *jsScope) any {
			if at := s.find(n); at != nil {
				return at.vars[n]
			}
			return jsUnknown{}
		}
	}
	switch {
	case p.take("("):
		v := p.comma()
		p.need(")")
		return v
	case p.take("["):
		items := p.list("]")
		return func(s *jsScope) any { return &jsList{items: jsEval(items, s)} }
	}
	panic(errJS)
}

// ---------- values ----------

func jsEval(args []jsExpr, s *jsScope) []any {
	out := make([]any, len(args))
	for i, a := range args {
		out[i] = a(s)
	}
	return out
}

type jsAnswer int

const (
	jsFalse jsAnswer = iota
	jsTrue
	jsMaybe
)

func jsAnswerOf(b bool) jsAnswer {
	if b {
		return jsTrue
	}
	return jsFalse
}

func jsTruth(v any) jsAnswer {
	switch x := v.(type) {
	case nil:
		return jsFalse
	case jsUnknown:
		return jsMaybe
	case bool:
		return jsAnswerOf(x)
	case string:
		return jsAnswerOf(x != "")
	case float64:
		return jsAnswerOf(x != 0)
	}
	return jsTrue
}

func jsEqual(a, b any) jsAnswer {
	for _, v := range []any{a, b} {
		if _, ok := v.(jsUnknown); ok {
			return jsMaybe
		}
	}
	if a == nil || b == nil {
		return jsAnswerOf(a == nil && b == nil)
	}
	switch a.(type) {
	case string, float64, bool:
		switch b.(type) {
		case string, float64, bool:
			return jsAnswerOf(a == b)
		}
	}
	return jsMaybe
}

func jsBinary(op string, a, b jsExpr, s *jsScope) any {
	x := a(s)
	switch op {
	case "&&", "||":
		stop := jsAnswerOf(op == "||") // the answer of the left side that settles it
		switch jsTruth(x) {
		case stop:
			return x
		case jsMaybe:
			if y := b(s); jsTruth(y) == stop {
				return stop == jsTrue
			}
			return jsUnknown{}
		}
		return b(s)
	}
	y := b(s)
	switch op {
	case "==", "===", "!=", "!==":
		switch jsEqual(x, y) {
		case jsTrue:
			return op[0] == '='
		case jsFalse:
			return op[0] == '!'
		}
		return jsUnknown{}
	}
	m, ok1 := x.(float64)
	n, ok2 := y.(float64)
	if ok1 && ok2 {
		switch op {
		case "<":
			return m < n
		case ">":
			return m > n
		case "<=":
			return m <= n
		case ">=":
			return m >= n
		case "+":
			return m + n
		case "-":
			return m - n
		}
		return jsUnknown{}
	}
	t, ok1 := x.(string)
	u, ok2 := y.(string)
	if ok1 && ok2 && op == "+" && len(t)+len(u) <= jsMaxText {
		return t + u
	}
	return jsUnknown{}
}

func jsProperty(base any, name string) any {
	switch b := base.(type) {
	case *jsObject:
		if v, ok := b.props[name]; ok {
			return v
		}
	case string:
		if name == "length" {
			return float64(len(b))
		}
	case *jsList:
		if name == "length" && !b.unknown {
			return float64(len(b.items))
		}
	}
	return jsUnknown{}
}

func jsMethod(base any, name string, args []any) any {
	switch b := base.(type) {
	case *jsObject:
		if m, ok := b.methods[name]; ok {
			return m(args)
		}
	case *jsList:
		if name == "indexOf" || name == "includes" {
			return jsListFind(b, name, args)
		}
		if !slices.Contains([]string{"join", "slice", "concat", "some", "every", "filter", "map", "find", "toString"}, name) {
			b.unknown = true // it may change the list
		}
	case *regexp.Regexp:
		if t, ok := jsText(args); ok && name == "test" {
			return b.MatchString(t)
		}
	case string:
		return jsTextMethod(b, name, args)
	}
	return jsUnknown{}
}

func jsText(args []any) (string, bool) {
	if len(args) == 0 {
		return "", false
	}
	t, ok := args[0].(string)
	return t, ok
}

func jsListFind(l *jsList, name string, args []any) any {
	if l.unknown || len(args) != 1 {
		return jsUnknown{}
	}
	unsure := false
	for i, v := range l.items {
		switch jsEqual(v, args[0]) {
		case jsTrue:
			if unsure {
				return jsUnknown{}
			}
			if name == "includes" {
				return true
			}
			return float64(i)
		case jsMaybe:
			unsure = true
		}
	}
	switch {
	case unsure:
		return jsUnknown{}
	case name == "includes":
		return false
	}
	return float64(-1)
}

func jsTextMethod(s, name string, args []any) any {
	switch name {
	case "toString", "valueOf":
		return s
	case "toLowerCase":
		return strings.ToLower(s)
	case "toUpperCase":
		return strings.ToUpper(s)
	}
	if len(args) != 1 {
		return jsUnknown{}
	}
	if re, ok := args[0].(*regexp.Regexp); ok {
		at := re.FindStringIndex(s)
		switch {
		case name == "search" && at == nil:
			return float64(-1)
		case name == "search":
			return float64(at[0])
		case name == "match" && at == nil:
			return nil
		case name == "match":
			return &jsList{unknown: true}
		}
		return jsUnknown{}
	}
	t, ok := args[0].(string)
	if !ok {
		return jsUnknown{}
	}
	switch name {
	case "indexOf":
		return float64(strings.Index(s, t))
	case "startsWith":
		return strings.HasPrefix(s, t)
	case "endsWith":
		return strings.HasSuffix(s, t)
	case "includes":
		return strings.Contains(s, t)
	}
	return jsUnknown{}
}

// jsCall works out a call of a function written in the rules.
func jsCall(fn any, args []any) any {
	f, ok := fn.(*jsFunc)
	if !ok {
		return jsUnknown{}
	}
	o := f.outcome(args)
	switch {
	case o.next && len(o.vals) == 0:
		return nil
	case !o.next && len(o.vals) == 1:
		return o.vals[0]
	}
	return jsUnknown{}
}

func (f *jsFunc) outcome(args []any) jsOutcome {
	run := f.scope.run
	if run.steps++; run.depth > 20 || run.steps > jsMaxSteps {
		return jsOutcome{vals: []any{jsUnknown{}}}
	}
	run.depth++
	defer func() { run.depth-- }()
	s := &jsScope{vars: map[string]any{}, parent: f.scope, run: run}
	for i, p := range f.params {
		s.vars[p] = nil
		if i < len(args) {
			s.vars[p] = args[i]
		}
	}
	return jsBlock(f.body)(s)
}

// jsLoad reads one rule file into scope. ok is false when a part of it at the
// top level could not be read and mentions the result that grants an action.
func jsLoad(src string, scope *jsScope) (ok bool) {
	toks, err := jsTokens(src)
	if err != nil {
		return !strings.Contains(strings.ToLower(src), "yes")
	}
	p := &jsParser{toks: toks}
	ok = true
	for p.pos < len(p.toks) {
		start := p.pos
		if o := p.statement()(scope); len(o.vals) > 0 {
			ok = ok && !slices.ContainsFunc(p.toks[start:p.pos], jsMentionsYes)
		}
	}
	return ok
}

package web

import (
	"context"
	"errors"
	"io/fs"
	"strings"

	"github.com/openvapt/openvapt/internal/sys"
)

// A small nginx configuration parser. It turns nginx.conf and the files it
// includes into a tree of directives and blocks, so a rule can be judged per
// server block and with nginx's own inheritance, instead of "this directive
// appears somewhere". Quoted strings are honoured: a ';' or '{' inside
// quotes does not end a statement. Nothing is executed or reloaded.

// ngxNode is one nginx directive. A block directive (http, server, location,
// if and so on) has Block set and carries its content in Children.
type ngxNode struct {
	Name     string   // lower-case directive name
	Args     []string // arguments with surrounding quotes removed
	File     string   // file the directive was read from
	Block    bool
	Children []*ngxNode
	Parent   *ngxNode
}

// raw renders the directive on one line for evidence.
func (n *ngxNode) raw() string {
	var b strings.Builder
	b.WriteString(n.Name)
	for _, a := range n.Args {
		b.WriteByte(' ')
		if a == "" || strings.ContainsAny(a, " \t;{}") {
			b.WriteString(`"` + a + `"`)
		} else {
			b.WriteString(a)
		}
	}
	return b.String()
}

// evidence is raw for a directive that may hold an address with a query
// string. That part can carry a key, so it never reaches the report.
func (n *ngxNode) evidence() string {
	c := *n
	c.Args = append([]string(nil), n.Args...)
	for i, a := range c.Args {
		if n.Name == "rewrite" && i == 0 {
			continue // a pattern, where ? is an operator
		}
		c.Args[i] = noQuery(a)
	}
	return c.raw()
}

// noQuery cuts the query string off an address.
func noQuery(a string) string {
	if q := strings.IndexByte(a, '?'); q >= 0 {
		return a[:q] + "?..."
	}
	return a
}

// ngxDataBlocks hold table entries (a MIME type, a map key), not directives,
// so rules never look inside them.
var ngxDataBlocks = map[string]bool{"types": true, "map": true, "geo": true, "charset_map": true, "split_clients": true}

// walk visits every directive below n in file order.
func (n *ngxNode) walk(fn func(*ngxNode)) {
	for _, c := range n.Children {
		fn(c)
		if c.Block && !ngxDataBlocks[c.Name] {
			c.walk(fn)
		}
	}
}

// own returns the directives named name directly inside n.
func (n *ngxNode) own(name string) []*ngxNode {
	var out []*ngxNode
	for _, c := range n.Children {
		if c.Name == name {
			out = append(out, c)
		}
	}
	return out
}

// effective returns the directives named name that apply inside n under the
// nginx rule for array-type directives such as add_header and
// proxy_set_header: the set on the nearest level that defines any. A level
// that defines one replaces everything inherited from the levels above it.
// The same lookup gives the right answer for single-value directives.
func (n *ngxNode) effective(name string) []*ngxNode {
	for b := n; b != nil; b = b.Parent {
		if d := b.own(name); len(d) > 0 {
			return d
		}
	}
	return nil
}

// effectiveOn reports whether the nearest definition of an on/off directive
// is "on".
func (n *ngxNode) effectiveOn(name string) bool {
	d := n.effective(name)
	return len(d) > 0 && len(d[len(d)-1].Args) > 0 && strings.EqualFold(d[len(d)-1].Args[0], "on")
}

// find returns every descendant block or directive named name.
func (n *ngxNode) find(name string) []*ngxNode {
	var out []*ngxNode
	n.walk(func(c *ngxNode) {
		if c.Name == name {
			out = append(out, c)
		}
	})
	return out
}

// arg returns argument i, or "".
func (n *ngxNode) arg(i int) string {
	if i < len(n.Args) {
		return n.Args[i]
	}
	return ""
}

// ngxServers returns every server block (not the "server" lines of an
// upstream block, which are plain directives).
func (c serverConf) ngxServers() []*ngxNode {
	if c.tree == nil {
		return nil
	}
	var out []*ngxNode
	for _, s := range c.tree.find("server") {
		if s.Block {
			out = append(out, s)
		}
	}
	return out
}

// ngxLabel names a server or location block for evidence.
func ngxLabel(n *ngxNode) string {
	switch n.Name {
	case "server":
		name := "(no server_name)"
		if d := n.own("server_name"); len(d) > 0 && len(d[0].Args) > 0 {
			name = strings.Join(d[0].Args, " ")
		}
		listen := ""
		if d := n.own("listen"); len(d) > 0 {
			listen = ", listen " + strings.Join(d[0].Args, " ")
		}
		return n.File + ": server " + name + listen
	default:
		return n.File + ": " + n.raw()
	}
}

// ngxParser reads one file into the children of a block.
type ngxParser struct {
	ctx   context.Context
	s     sys.System
	c     *serverConf
	stack map[string]bool // files being parsed, to stop include loops
	files int             // files parsed in total, including repeats
}

// parseFile reads path and appends its directives to parent. It clears
// c.Complete, so rules answer Incomplete instead of guessing, when part of
// the configuration was not seen: the include depth or file limit was
// reached, a file exists but cannot be read, or a file is truncated or
// malformed (an unterminated quote or unbalanced braces). An include that
// points outside the nginx configuration folders sets c.Outside instead
// (see include), and rules answer Incomplete for that too.
func (p *ngxParser) parseFile(path string, parent *ngxNode, depth int) {
	if depth > 16 || p.stack[path] || p.files >= 200 {
		p.c.Complete = false
		return
	}
	r, err := p.c.read(p.ctx, p.s, path)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			p.c.Complete = false
		}
		return
	}
	p.files++
	seen := false
	for _, have := range p.c.Paths {
		if have == path {
			seen = true
			break
		}
	}
	if !seen {
		p.c.Paths = append(p.c.Paths, path)
	}
	p.stack[path] = true
	ok := p.parse(string(r.Data), path, parent, depth)
	delete(p.stack, path)
	p.c.Complete = p.c.Complete && r.Complete && ok
}

func (p *ngxParser) parse(src, path string, top *ngxNode, depth int) bool {
	cur := top
	var words []string
	i := 0
	for i < len(src) {
		ch := src[i]
		switch {
		case ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n':
			i++
		case ch == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case ch == ';':
			i++
			if len(words) > 0 {
				n := &ngxNode{Name: strings.ToLower(words[0]), Args: words[1:], File: path, Parent: cur}
				cur.Children = append(cur.Children, n)
				if n.Name == "include" {
					p.include(n, cur, path, depth)
				}
			}
			words = nil
		case ch == '{':
			i++
			if len(words) == 0 {
				return false
			}
			n := &ngxNode{Name: strings.ToLower(words[0]), Args: words[1:], File: path, Parent: cur, Block: true}
			cur.Children = append(cur.Children, n)
			words = nil
			if strings.HasSuffix(n.Name, "_by_lua_block") {
				// Embedded Lua is code, not configuration: skip to the
				// matching brace without reading it as directives.
				next, ok := ngxSkipLua(src, i)
				if !ok {
					return false
				}
				i = next
				continue
			}
			cur = n
		case ch == '}':
			i++
			if cur == top || len(words) > 0 {
				return false
			}
			cur = cur.Parent
		case ch == '"' || ch == '\'':
			w, next, ok := ngxQuoted(src, i)
			if !ok {
				return false
			}
			words = append(words, w)
			i = next
		default:
			w, next := ngxWord(src, i)
			words = append(words, w)
			i = next
		}
	}
	return cur == top && len(words) == 0
}

// ngxSkipLua returns the index after the brace that closes a Lua block whose
// content starts at src[i]. Braces inside Lua strings ("..", '..', [[..]])
// and after a Lua comment marker are not counted.
func ngxSkipLua(src string, i int) (int, bool) {
	level := 1
	for i < len(src) {
		switch ch := src[i]; {
		case ch == '"' || ch == '\'':
			for i++; i < len(src) && src[i] != ch; i++ {
				if src[i] == '\\' {
					i++
				}
			}
		case strings.HasPrefix(src[i:], "[["):
			end := strings.Index(src[i:], "]]")
			if end < 0 {
				return len(src), false
			}
			i += end + 1
		case strings.HasPrefix(src[i:], "-"+"-"):
			for i < len(src) && src[i] != '\n' {
				i++
			}
			continue
		case ch == '{':
			level++
		case ch == '}':
			if level--; level == 0 {
				return i + 1, true
			}
		}
		i++
	}
	return len(src), false
}

// ngxQuoted reads a quoted string that starts at src[i]. A backslash before
// the quote character or another backslash is removed, as nginx does; every
// other backslash sequence (for example \. in a regular expression) is kept.
func ngxQuoted(src string, i int) (string, int, bool) {
	q := src[i]
	var b strings.Builder
	for j := i + 1; j < len(src); j++ {
		switch {
		case src[j] == '\\' && j+1 < len(src):
			if src[j+1] != q && src[j+1] != '\\' {
				b.WriteByte('\\')
			}
			b.WriteByte(src[j+1])
			j++
		case src[j] == q:
			return b.String(), j + 1, true
		default:
			b.WriteByte(src[j])
		}
	}
	return "", len(src), false
}

// ngxWord reads an unquoted argument. A "${name}" variable keeps its braces,
// and a backslash keeps the next character in the word.
func ngxWord(src string, i int) (string, int) {
	j := i
	for j < len(src) {
		ch := src[j]
		if ch == '\\' && j+1 < len(src) {
			j += 2
			continue
		}
		if ch == '{' && j > i && src[j-1] == '$' {
			if end := strings.IndexByte(src[j:], '}'); end >= 0 {
				j += end + 1
				continue
			}
		}
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == ';' || ch == '{' || ch == '}' {
			break
		}
		j++
	}
	return src[i:j], j
}

// include follows one include directive. Targets must stay under the nginx
// configuration folders or match one of the exact patterns in kind.extra
// (one that does not is not read and is recorded in Outside); the included
// directives become part of the block that holds the include, which is what
// nginx does.
func (p *ngxParser) include(n, parent *ngxNode, path string, depth int) {
	for _, pat := range n.Args {
		if !strings.HasPrefix(pat, "/") {
			pat = p.c.baseDir(path) + "/" + pat
		}
		for _, file := range p.c.includeFiles(p.s, pat) {
			p.parseFile(file, parent, depth+1)
		}
	}
}

// readNginxTree parses the nginx configuration into c.tree and fills the
// flat c.Lines view from it, so rules that only ask "is this directive set
// anywhere" keep working on correctly split statements.
func readNginxTree(ctx context.Context, s sys.System, c *serverConf) {
	root := &ngxNode{Name: "(main)", Block: true}
	p := &ngxParser{ctx: ctx, s: s, c: c, stack: map[string]bool{}}
	for _, r := range c.kind.roots {
		for _, path := range c.expand(s, r) {
			p.parseFile(path, root, 0)
		}
	}
	c.tree = root
	root.walk(func(n *ngxNode) {
		c.Lines = append(c.Lines, confLine{Key: n.Name, Value: strings.Join(n.Args, " "), Raw: n.raw(), File: n.File})
	})
}

package vulndb

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

//go:embed data/snapshot.json.gz
var files embed.FS

type Source struct {
	Name    string
	URL     string
	Licence string
}
type Counts struct {
	Advisories int
	Affected   int
}
type Header struct {
	Schema    int
	Generated string
	Fixture   bool
	Sources   []Source
	Counts    Counts
	// Releases tells how current the advisories of each distribution release are.
	Releases map[string]Release `json:",omitempty"`
}

// Release describes the advisories of one distribution release.
type Release struct {
	Newest      string // publication date of the newest advisory
	NoticesOnly bool   `json:",omitempty"` // Debian: no record for single CVEs, so a flaw without a notice is absent
}

// quietDays is how long a release can go without a new advisory before the
// data counts as ended. Supported releases get several each week.
const quietDays = 60

// ReleaseEnded says why the advisories of a distribution release no longer
// give a full answer, or "" when they are current.
func (h Header) ReleaseEnded(ecosystem string) string {
	r, ok := h.Releases[ecosystem]
	if !ok {
		return ""
	}
	made, e1 := time.Parse("2006-01-02", h.Generated)
	last, e2 := time.Parse("2006-01-02", r.Newest)
	switch {
	case e1 != nil || e2 != nil:
		return "The snapshot does not say how current its advisories for " + ecosystem + " are"
	case made.Sub(last) > quietDays*24*time.Hour:
		return "The advisories for " + ecosystem + " stopped on " + r.Newest + ", so newer vulnerabilities are not known here"
	case r.NoticesOnly:
		return "The snapshot holds only the security notices for " + ecosystem + ", so a vulnerability without a notice is not known here"
	}
	return ""
}

// Event is one OSV range event. Exactly one field is normally set.
type Event struct {
	Introduced   string `json:",omitempty"`
	Fixed        string `json:",omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}
type Range struct {
	Type   string
	Events []Event
}
type Affected struct {
	Ecosystem string
	Package   string
	Ranges    []Range
	Versions  []string `json:",omitempty"`
	// Also names further packages with exactly these ranges: the binary
	// packages of a Red Hat or SUSE erratum, or the many kernels of Ubuntu.
	Also []string `json:",omitempty"`
	// Pro marks a row that Ubuntu publishes for its Ubuntu Pro subscription.
	Pro bool `json:",omitempty"`
}

// names reports whether the row is for the package.
func (a Affected) names(pkg string) bool {
	return a.Package == pkg || slices.Contains(a.Also, pkg)
}

// Exploited is one entry of the CISA Known Exploited Vulnerabilities
// catalogue. Dates are YYYY-MM-DD, or empty when the feed gave none.
type Exploited struct {
	CVE        string
	Added      string `json:",omitempty"`
	Due        string `json:",omitempty"`
	Ransomware bool   `json:",omitempty"`
}
type Advisory struct {
	ID         string
	Aliases    []string `json:",omitempty"`
	Summary    string   `json:",omitempty"`
	Severity   string
	CVSSScore  float64  `json:",omitempty"`
	CVSSVector string   `json:",omitempty"`
	Published  string   `json:",omitempty"`
	Modified   string   `json:",omitempty"`
	References []string `json:",omitempty"`
	KEV        bool     `json:",omitempty"`
	Affected   []Affected
	// Exploited holds the catalogue entries behind KEV. A snapshot built
	// before this field existed has none, even where KEV is true.
	Exploited []Exploited `json:",omitempty"`
	// Streams names the module streams (nodejs:14) an erratum is for.
	Streams []string `json:",omitempty"`
}

// Unrated is the severity of an advisory whose publisher gives no rating and
// whose CVEs no other publisher in the snapshot rates.
const Unrated = "unrated"

type Snapshot struct {
	Header     Header
	Advisories []Advisory

	// index maps ecosystem + package to the positions of the advisories
	// that name it, so Match never scans the whole snapshot. It is built
	// once by Decode and shared read-only between copies of the Snapshot.
	index map[string][]int32
	// Long lists of further packages repeat across thousands of advisories
	// (Ubuntu kernels), so they are indexed once: lists gives the list numbers
	// of an ecosystem + package, byList the advisories that use a list.
	lists  map[string][]int32
	byList [][]int32
}

// Matcher names how a version was matched, in the style of other
// vulnerability scanners, so a reader can weigh the evidence.
const (
	MatcherExact = "exact version"
	MatcherRange = "range"
	// MatcherApproximate marks a range match in which the installed version
	// or a range boundary is not in the form the ecosystem's comparator
	// understands, so the versions were ordered by their leading numbers.
	MatcherApproximate = "range, approximate (version format not recognised)"
)

// Newer reports whether version a is above version b in the ecosystem's order.
func Newer(ecosystem, a, b string) bool {
	cmp := comparator(ecosystem, "ECOSYSTEM")
	return cmp != nil && cmp(a, b) > 0
}

// VersionUnderstood reports whether version is in the form the comparator
// for ecosystem orders exactly. It is false for an Alpine version outside
// the apk form and a PyPI version outside PEP 440; such versions are still
// compared, by their leading numbers, but the result is an approximation.
// Like Covers and HasEcosystem, this is a coverage signal: a check that
// passes for an installed version this function rejects has not established
// that the package is free of known vulnerabilities and must report
// Incomplete, never a clean Pass.
func VersionUnderstood(ecosystem, version string) bool {
	switch {
	case strings.HasPrefix(ecosystem, "Alpine:"):
		return AlpineValid(version)
	case ecosystem == "PyPI":
		return PEP440Valid(version)
	}
	return true
}

// Match is one advisory that applies to a package version, with the way
// the version was matched.
type Match struct {
	Advisory Advisory
	Matcher  string
}

var embedded struct {
	sync.Mutex
	snap  Snapshot
	err   error
	ready bool
	with  map[string]bool // the distribution releases loaded so far
}

// EmbeddedFor returns the snapshot compiled into the binary, with the
// advisories of the named distribution releases and of every language
// ecosystem. Distribution releases hold most of the data and a server needs
// one of them, so the others stay out of memory. Checks share one copy, which
// is loaded again when a check names a further release. Covers is false for a
// release that was not named.
func EmbeddedFor(ecosystems ...string) (Snapshot, error) {
	embedded.Lock()
	defer embedded.Unlock()
	need := map[string]bool{}
	for e := range embedded.with {
		need[e] = true
	}
	for _, e := range ecosystems {
		if e != "" {
			need[e] = true
		}
	}
	if embedded.ready && len(need) == len(embedded.with) {
		return embedded.snap, embedded.err
	}
	embedded.ready, embedded.with = true, need
	embedded.snap = Snapshot{} // free the smaller copy first
	b, e := files.ReadFile("data/snapshot.json.gz")
	if e != nil {
		embedded.err = e
		return embedded.snap, e
	}
	embedded.snap, embedded.err = decodeGzip(bytes.NewReader(b), func(eco string) bool { return !distribution(eco) || need[eco] })
	return embedded.snap, embedded.err
}

// EmbeddedRelease returns the advisories of one distribution release. A copy
// that EmbeddedFor already holds is reused; any other is not kept, so a check
// that goes through many releases needs the memory of one at a time.
func EmbeddedRelease(ecosystem string) (Snapshot, error) {
	embedded.Lock() // one load at a time keeps the peak low
	defer embedded.Unlock()
	if embedded.ready && (embedded.err != nil || embedded.with[ecosystem]) {
		return embedded.snap, embedded.err
	}
	b, e := files.ReadFile("data/snapshot.json.gz")
	if e != nil {
		return Snapshot{}, e
	}
	return decodeGzip(bytes.NewReader(b), func(eco string) bool { return eco == ecosystem })
}

// distribution reports whether an ecosystem is a release of a Linux
// distribution, which only hosts and image layers of that release need.
func distribution(ecosystem string) bool {
	name, _, _ := strings.Cut(ecosystem, ":")
	switch name {
	case "Debian", "Ubuntu", "AlmaLinux", "Rocky Linux", "Alpine", "Red Hat", "SUSE", "openSUSE":
		return true
	}
	return false
}

// maxSnapshot caps uncompressed snapshot bytes.
const maxSnapshot = 512 << 20

// Decode reads a gzip-compressed JSON snapshot.
func Decode(r io.Reader) (Snapshot, error) { return decodeGzip(r, nil) }

func decodeGzip(r io.Reader, want func(string) bool) (Snapshot, error) {
	z, e := gzip.NewReader(r)
	if e != nil {
		return Snapshot{}, e
	}
	defer z.Close()
	s, e := decode(z, false, want)
	if e != nil {
		return s, e
	}
	s.buildIndex()
	return s, nil
}

// DecodeJSON reads an uncompressed JSON snapshot (the simulated labs carry
// one in memory) and builds the package index.
func DecodeJSON(r io.Reader) (Snapshot, error) {
	s, e := decode(r, false, nil)
	if e != nil {
		return s, e
	}
	s.buildIndex()
	return s, nil
}

// Encode writes a snapshot as JSON with one advisory on each line, so that
// decode can pass over a line it does not need without parsing it.
func Encode(w io.Writer, s Snapshot) error {
	b := bufio.NewWriter(w)
	put := func(before string, v any) error {
		j, e := json.Marshal(v)
		if e == nil {
			_, _ = b.WriteString(before) // bufio keeps the error for Flush
			_, e = b.Write(j)
		}
		return e
	}
	if e := put(`{"Header":`, s.Header); e != nil {
		return e
	}
	_, _ = b.WriteString(linesStart)
	for i, a := range s.Advisories {
		before := ""
		if i > 0 {
			before = ",\n"
		}
		if e := put(before, a); e != nil {
			return e
		}
	}
	_, _ = b.WriteString("\n" + linesEnd + "\n")
	return b.Flush()
}

const (
	linesStart = `,"Lines":true,"Advisories":[` + "\n" // "Lines" says that each advisory has its own line
	linesEnd   = "]}"
)

// wanted reports whether the line of one advisory names an ecosystem to keep.
func wanted(line []byte, want func(string) bool) bool {
	const mark = `"Ecosystem":"`
	for {
		i := bytes.Index(line, []byte(mark))
		if i < 0 {
			return false
		}
		line = line[i+len(mark):]
		end := bytes.IndexByte(line, '"')
		if end < 0 || want(string(line[:end])) {
			return true // a line that is not as expected is parsed, and fails there
		}
	}
}

// decode reads advisories one at a time, so the decoder buffers one record
// and not the whole file: a full snapshot must load on a small server.
// headerOnly stops at the header, which the generator writes first. want
// chooses the ecosystems to keep; nil keeps all.
func decode(r io.Reader, headerOnly bool, want func(string) bool) (Snapshot, error) {
	var s Snapshot
	// A tighter collector for the load keeps the peak low on small servers.
	defer debug.SetGCPercent(debug.SetGCPercent(25))
	read := 0 // advisories in the file, kept or not
	strs := map[string]string{}
	lists := map[string][]string{}
	intern := func(v string) string {
		if c, ok := strs[v]; ok {
			return c
		}
		strs[v] = v
		return v
	}
	// keep shares the strings of an advisory and adds it to the snapshot.
	keep := func(a Advisory) {
		read++
		if want != nil {
			a.Affected = slices.DeleteFunc(a.Affected, func(x Affected) bool { return !want(x.Ecosystem) })
			if len(a.Affected) == 0 {
				return
			}
		}
		for i := range a.Affected { // these repeat across hundreds of thousands of rows
			x := &a.Affected[i]
			x.Ecosystem, x.Package = intern(x.Ecosystem), intern(x.Package)
			for j := range x.Ranges {
				x.Ranges[j].Type = intern(x.Ranges[j].Type)
			}
			if len(x.Also) > 0 {
				key := strings.Join(x.Also, "\x00")
				if lists[key] == nil {
					for j := range x.Also {
						x.Also[j] = intern(x.Also[j])
					}
					lists[key] = slices.Clip(x.Also)
				}
				x.Also = lists[key]
			}
		}
		a.Severity = intern(a.Severity)
		s.Advisories = append(s.Advisories, a)
	}
	in := bufio.NewReaderSize(io.LimitReader(r, maxSnapshot), 64<<10)
	if head, _ := in.Peek(64 << 10); bytes.Contains(head, []byte(linesStart)) {
		e := decodeLines(in, &s, headerOnly, want, keep, &read)
		if e == nil && !headerOnly {
			e = s.Header.complete(read)
		}
		return s, e
	}
	d := json.NewDecoder(in)
	if _, e := d.Token(); e != nil {
		return s, e
	}
	for d.More() {
		key, e := d.Token()
		if e != nil {
			return s, e
		}
		name, _ := key.(string)
		switch {
		case strings.EqualFold(name, "Header"):
			if e = d.Decode(&s.Header); e != nil {
				return s, e
			}
			if s.Header.Schema != 1 {
				return s, errors.New("unsupported vulnerability snapshot schema")
			}
			if headerOnly {
				return s, nil
			}
		case strings.EqualFold(name, "Advisories"):
			t, e := d.Token()
			if e != nil {
				return s, unexpected(e)
			}
			if t != json.Delim('[') { // null
				continue
			}
			for d.More() {
				var a Advisory
				if e = d.Decode(&a); e != nil {
					return s, unexpected(e)
				}
				keep(a)
			}
			if _, e = d.Token(); e != nil { // ]
				return s, unexpected(e)
			}
		default:
			var skip json.RawMessage
			if e = d.Decode(&skip); e != nil {
				return s, e
			}
		}
	}
	// A cut file must never load as a smaller clean snapshot: that would turn
	// missing advisories into a Pass.
	if _, e := d.Token(); e != nil { // }
		return s, unexpected(e)
	}
	if s.Header.Schema != 1 {
		return s, errors.New("unsupported vulnerability snapshot schema")
	}
	// Reading to the end lets gzip compare its checksum.
	if _, e := d.Token(); e != io.EOF {
		return s, errors.Join(errDamaged, e)
	}
	return s, s.Header.complete(read)
}

var errDamaged = errors.New("vulnerability snapshot: data after the end or a wrong checksum")

// complete compares the number of advisories read with the number the
// generator wrote. A header without a number is hand-written test data.
func (h Header) complete(read int) error {
	if n := h.Counts.Advisories; n != 0 && n != read {
		return fmt.Errorf("vulnerability snapshot: %d advisories read, %d expected", read, n)
	}
	return nil
}

// decodeLines reads the form Encode writes.
func decodeLines(in *bufio.Reader, s *Snapshot, headerOnly bool, want func(string) bool, keep func(Advisory), read *int) error {
	head, e := in.ReadBytes('\n')
	if e != nil {
		return unexpected(e)
	}
	head, ok := bytes.CutSuffix(head, []byte(linesStart))
	if !ok {
		return errors.New("vulnerability snapshot: unexpected first line")
	}
	var h struct{ Header Header }
	if e = json.Unmarshal(append(head, '}'), &h); e != nil {
		return e
	}
	s.Header = h.Header
	if s.Header.Schema != 1 {
		return errors.New("unsupported vulnerability snapshot schema")
	}
	if headerOnly {
		return nil
	}
	for {
		line, e := in.ReadBytes('\n')
		if e != nil { // a cut file never loads as a smaller clean snapshot
			return unexpected(e)
		}
		line = bytes.TrimSpace(line)
		if string(line) == linesEnd {
			break
		}
		if want != nil && !wanted(line, want) {
			*read++
			continue
		}
		var a Advisory
		if e = json.Unmarshal(bytes.TrimSuffix(line, []byte(",")), &a); e != nil {
			return e
		}
		keep(a)
	}
	// Reading to the end lets gzip compare its checksum.
	if n, e := io.Copy(io.Discard, in); e != nil || n != 0 {
		return errors.Join(errDamaged, e)
	}
	return nil
}

func unexpected(e error) error {
	if e == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return e
}

// EmbeddedHeader reads only the embedded snapshot's header, for commands
// that do not match anything.
func EmbeddedHeader() (Header, error) {
	b, e := files.ReadFile("data/snapshot.json.gz")
	if e != nil {
		return Header{}, e
	}
	z, e := gzip.NewReader(bytes.NewReader(b))
	if e != nil {
		return Header{}, e
	}
	defer z.Close()
	s, e := decode(z, true, nil)
	return s.Header, e
}

func indexKey(eco, pkg string) string { return eco + "\x00" + pkg }

// Covers reports whether the snapshot holds advisories for exactly this
// ecosystem. An uncovered host must report Incomplete, never a clean Pass.
func (s Snapshot) Covers(ecosystem string) bool {
	for _, a := range s.Advisories {
		for _, p := range a.Affected {
			if p.Ecosystem == ecosystem {
				return true
			}
		}
	}
	return false
}

func (s *Snapshot) buildIndex() {
	s.index = make(map[string][]int32, len(s.Advisories))
	s.lists = map[string][]int32{}
	numbers := map[string]int32{} // ecosystem and list to the list number
	add := func(at map[string][]int32, k string, v int32) {
		if l := at[k]; len(l) == 0 || l[len(l)-1] != v {
			at[k] = append(l, v)
		}
	}
	for i, a := range s.Advisories {
		n := int32(i) // #nosec G115 -- a snapshot of at most 512 MiB holds far fewer advisories
		for _, p := range a.Affected {
			add(s.index, indexKey(p.Ecosystem, p.Package), n)
			if len(p.Also) == 0 {
				continue
			}
			key := indexKey(p.Ecosystem, strings.Join(p.Also, "\x00"))
			id, ok := numbers[key]
			if !ok {
				id = int32(len(s.byList)) // #nosec G115 -- fewer lists than rows
				numbers[key] = id
				s.byList = append(s.byList, nil)
				for _, name := range p.Also {
					add(s.lists, indexKey(p.Ecosystem, name), id)
				}
			}
			if l := s.byList[id]; len(l) == 0 || l[len(l)-1] != n {
				s.byList[id] = append(l, n)
			}
		}
	}
}

// naming returns the positions of the advisories that name the package, in
// snapshot order.
func (s Snapshot) naming(ecosystem, pkg string) []int32 {
	k := indexKey(ecosystem, pkg)
	out := slices.Clone(s.index[k])
	for _, id := range s.lists[k] {
		out = append(out, s.byList[id]...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// HasEcosystem reports whether any advisory in the snapshot names an
// ecosystem equal to, or starting with, prefix (for example "WordPress").
// A check that inventories an ecosystem the snapshot never covers must
// report Incomplete, not Pass.
func (s Snapshot) HasEcosystem(prefix string) bool {
	for _, a := range s.Advisories {
		for _, p := range a.Affected {
			if strings.HasPrefix(p.Ecosystem, prefix) {
				return true
			}
		}
	}
	return false
}

// Size is the number of advisories in the whole snapshot, including those
// EmbeddedFor left out of memory.
func (s Snapshot) Size() int { return max(s.Header.Counts.Advisories, len(s.Advisories)) }

// AgeDays returns how many days old the snapshot is at now, or -1 when the
// generation date cannot be parsed.
func (s Snapshot) AgeDays(now time.Time) int {
	d, e := time.Parse("2006-01-02", s.Header.Generated)
	if e != nil {
		return -1
	}
	return int(now.UTC().Sub(d).Hours() / 24)
}
func (s Snapshot) Age(now time.Time) (bool, error) {
	d, e := time.Parse("2006-01-02", s.Header.Generated)
	if e != nil {
		return true, e
	}
	return s.Header.Fixture || now.UTC().Sub(d) > 90*24*time.Hour, nil
}
func (s Snapshot) Notice() string {
	n := "Snapshot date " + s.Header.Generated + ". An outdated snapshot misses newer vulnerabilities."
	if s.Header.Fixture {
		n += " Test fixture data - coverage is deliberately limited."
	}
	return n
}

// Match returns every advisory that applies to the package version, with
// the matcher that decided it.
func (s Snapshot) Match(ecosystem, packageName, version string) []Match {
	return s.MatchStream(ecosystem, packageName, version, "")
}

// MatchStream is Match for a package built from a module stream: an erratum
// for another stream does not apply. An empty stream means not known.
func (s Snapshot) MatchStream(ecosystem, packageName, version, stream string) []Match {
	var out []Match
	visit := func(a Advisory) {
		if stream != "" && len(a.Streams) > 0 && !slices.Contains(a.Streams, stream) {
			return
		}
		if how, ok := a.applies(ecosystem, packageName, version, stream); ok {
			out = append(out, Match{Advisory: a, Matcher: how})
		}
	}
	if s.index != nil {
		for _, i := range s.naming(ecosystem, packageName) {
			visit(s.Advisories[i])
		}
		return out
	}
	for _, a := range s.Advisories {
		visit(a)
	}
	return out
}

// applies says how the advisory matches a package version. Ubuntu can give two
// rows for one package, public and Ubuntu Pro. Then the public one decides,
// except that a build from Ubuntu Pro, which has "esm" in its version, is also
// clear when it holds the fix of the other row.
func (a Advisory) applies(ecosystem, pkg, version, stream string) (how string, ok bool) {
	var public, pro bool // the advisory has such a row
	var proHow string
	proHit := false
	for _, p := range a.Affected {
		if p.Ecosystem != ecosystem || !p.names(pkg) {
			continue
		}
		public, pro = public || !p.Pro, pro || p.Pro
		h, hit := affectedBy(p, version, a.sameStream(stream))
		switch {
		case hit && p.Pro && !proHit:
			proHow, proHit = h, true
		case hit && !p.Pro && !ok:
			how, ok = h, true
		}
	}
	switch {
	case pro && !public:
		return proHow, proHit
	case pro && !proHit && strings.Contains(version, "esm"):
		return "", false
	}
	return how, ok
}

// sameStream reports whether every fix in the advisory for the module of an
// installed stream is a fix for that stream. An erratum that names two streams
// of one module does not say which fix belongs to which.
func (a Advisory) sameStream(stream string) bool {
	module, _, ok := strings.Cut(stream, ":")
	return ok && slices.Contains(a.Streams, stream) && !slices.ContainsFunc(a.Streams, func(x string) bool {
		return x != stream && strings.HasPrefix(x, module+":")
	})
}

// FixedVersion returns the first fix above version for the package, from the
// ranges that apply to it, or "" when none is published. pro means that only
// Ubuntu Pro has it.
func FixedVersion(a Advisory, ecosystem, packageName, version, stream string) (fixed string, pro bool) {
	if fixed = a.fixedIn(false, ecosystem, packageName, version, stream); fixed == "" {
		fixed = a.fixedIn(true, ecosystem, packageName, version, stream)
		pro = fixed != ""
	}
	return fixed, pro
}

func (a Advisory) fixedIn(pro bool, ecosystem, packageName, version, stream string) string {
	best := ""
	for _, p := range a.Affected {
		if p.Pro != pro || p.Ecosystem != ecosystem || !p.names(packageName) {
			continue
		}
		for _, r := range p.Ranges {
			cmp := comparator(p.Ecosystem, r.Type)
			if cmp == nil {
				continue
			}
			if otherModuleStream(r, version, a.sameStream(stream)) || !rangeAffects(r.Events, version, cmp) {
				continue
			}
			for _, e := range r.Events {
				if e.Fixed != "" && cmp(e.Fixed, version) > 0 && (best == "" || cmp(e.Fixed, best) < 0) {
					best = e.Fixed
				}
			}
		}
	}
	return best
}

// CVEs returns the CVE names an advisory stands for, so one flaw published by
// several sources (DSA and DEBIAN-CVE, USN and UBUNTU-CVE) can be told apart
// from a new one.
func CVEs(a Advisory) []string {
	var out []string
	for _, id := range append([]string{a.ID}, a.Aliases...) {
		if i := strings.Index(id, "CVE-"); i >= 0 {
			out = append(out, id[i:])
		}
	}
	return out
}

// ExploitNotes gives one evidence line per CISA catalogue entry behind an
// advisory, or none when the snapshot holds no entry details.
func (a Advisory) ExploitNotes() []string {
	var out []string
	for _, x := range a.Exploited {
		line := x.CVE + ": listed in the CISA Known Exploited Vulnerabilities catalogue"
		if x.Added != "" {
			line = x.CVE + ": added to the CISA Known Exploited Vulnerabilities catalogue on " + x.Added
		}
		if x.Due != "" {
			line += "; the due date " + x.Due + " applies to US federal agencies"
		}
		if x.Ransomware {
			line += "; known ransomware use: yes"
		} else {
			line += "; known ransomware use: unknown"
		}
		out = append(out, line)
	}
	return out
}

// Advisories returns only the advisories of Match.
func Advisories(ms []Match) []Advisory {
	out := make([]Advisory, 0, len(ms))
	for _, m := range ms {
		out = append(out, m.Advisory)
	}
	return out
}

func affected(a Affected, v string) bool {
	_, ok := affectedBy(a, v, false)
	return ok
}

// affectedBy says how version v matches. sameStream means that the module
// stream of the package is known to be the stream of the fix.
func affectedBy(a Affected, v string, sameStream bool) (string, bool) {
	for _, x := range a.Versions {
		if x == v {
			return MatcherExact, true
		}
	}
	for _, r := range a.Ranges {
		cmp := comparator(a.Ecosystem, r.Type)
		if cmp == nil {
			continue
		}
		if otherModuleStream(r, v, sameStream) {
			continue
		}
		if a.Ecosystem == "Packagist" && strings.HasPrefix(strings.ToLower(v), "dev-") {
			continue // a branch name has no place on a version line
		}
		if rangeAffects(r.Events, v, cmp) {
			if !VersionUnderstood(a.Ecosystem, v) || !eventsUnderstood(a.Ecosystem, r.Events) {
				return MatcherApproximate, true
			}
			return MatcherRange, true
		}
	}
	return "", false
}

// eventsUnderstood reports whether every boundary of a range is in the form
// the ecosystem's comparator orders exactly ("0" and "*" are markers).
func eventsUnderstood(eco string, events []Event) bool {
	for _, e := range events {
		if v, _ := eventVersion(e); v != "" && v != "0" && v != "*" && !VersionUnderstood(eco, v) {
			return false
		}
	}
	return true
}

// otherModuleStream reports a Red Hat, Rocky or AlmaLinux range fixed by a module build
// (nodejs:14) that cannot apply to version v: v is not a module build, or has
// a different leading version number. OSV ranges name no stream, so every
// older stream would otherwise fall below a newer stream's fix. The number is
// a guess, used only when the stream is not known: packages can change it
// inside one stream (podman 3 to 4 in container-tools:rhel8), and streams can
// share it (php:7.2, php:7.4).
func otherModuleStream(r Range, v string, sameStream bool) bool {
	for _, e := range r.Events {
		if strings.Contains(e.Fixed, ".module") {
			return !strings.Contains(v, ".module") || !sameStream && leadingNumber(e.Fixed) != leadingNumber(v)
		}
	}
	return false
}

// leadingNumber returns the first version component, without any epoch.
func leadingNumber(v string) string {
	if _, rest, ok := strings.Cut(v, ":"); ok {
		v = rest
	}
	if i := strings.IndexAny(v, ".-"); i >= 0 {
		v = v[:i]
	}
	return v
}

// eventVersion returns the version an event refers to and its kind.
func eventVersion(e Event) (string, string) {
	switch {
	case e.Introduced != "":
		return e.Introduced, "introduced"
	case e.Fixed != "":
		return e.Fixed, "fixed"
	case e.LastAffected != "":
		return e.LastAffected, "last_affected"
	case e.Limit != "":
		return e.Limit, "limit"
	}
	return "", ""
}

// rangeAffects implements the OSV evaluation algorithm: sort the events by
// version with the ecosystem comparator, then v is affected when the last
// event at or below v is "introduced" (a "last_affected" event closes the
// range only for versions above it). "limit" events bound the range from
// above. See https://ossf.github.io/osv-schema/#evaluation
func rangeAffects(events []Event, v string, cmp func(string, string) int) bool {
	type ev struct{ ver, kind string }
	var evs, limits []ev
	for _, e := range events {
		ver, kind := eventVersion(e)
		switch kind {
		case "":
			continue
		case "limit":
			limits = append(limits, ev{ver, kind})
		default:
			evs = append(evs, ev{ver, kind})
		}
	}
	vcmp := func(a, b string) int {
		if a == b {
			return 0
		}
		if a == "0" {
			return -1
		}
		if b == "0" {
			return 1
		}
		return cmp(a, b)
	}
	sort.SliceStable(evs, func(i, j int) bool { return vcmp(evs[i].ver, evs[j].ver) < 0 })
	if len(limits) > 0 {
		under := false
		for _, l := range limits {
			if l.ver == "*" || vcmp(v, l.ver) < 0 {
				under = true
				break
			}
		}
		if !under {
			return false
		}
	}
	affected := false
	for _, e := range evs {
		switch e.kind {
		case "introduced":
			if vcmp(v, e.ver) >= 0 {
				affected = true
			}
		case "fixed":
			if vcmp(v, e.ver) >= 0 {
				affected = false
			}
		case "last_affected":
			if vcmp(v, e.ver) > 0 {
				affected = false
			}
		}
	}
	return affected
}

func comparator(eco, kind string) func(string, string) int {
	if kind != "ECOSYSTEM" && kind != "SEMVER" {
		return nil
	}
	switch {
	case strings.HasPrefix(eco, "Debian:"), strings.HasPrefix(eco, "Ubuntu:"):
		return DebianCompare
	case strings.HasPrefix(eco, "AlmaLinux:"), strings.HasPrefix(eco, "Rocky Linux:"), strings.HasPrefix(eco, "Red Hat:"):
		return RPMCompare
	case strings.HasPrefix(eco, "SUSE:"), strings.HasPrefix(eco, "openSUSE:"):
		return SUSECompare
	case strings.HasPrefix(eco, "Alpine:"):
		return AlpineCompare
	case eco == "npm", eco == "Go", eco == "crates.io":
		return SemverCompare
	case eco == "PyPI":
		return PEP440Compare
	case eco == "RubyGems":
		return GemCompare
	case eco == "Packagist":
		return ComposerCompare
	case eco == "WordPress" || strings.HasPrefix(eco, "WordPress:"):
		return WordPressCompare
	}
	return nil
}

package sys

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"sync"
)

// Recorder implements System for --dry-run. It performs nothing and prints
// every operation a scan would perform, so the user can review it first.
type Recorder struct {
	mu   sync.Mutex
	W    io.Writer
	seen map[string]bool
}

func (r *Recorder) log(kind, what string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seen == nil {
		r.seen = map[string]bool{}
	}
	// One operation is one line: the tab and newline in a query format
	// argument are shown as \t and \n.
	line := fmt.Sprintf("%-6s %s", kind, strings.NewReplacer("\t", `\t`, "\n", `\n`).Replace(what))
	if !r.seen[line] {
		r.seen[line] = true
		fmt.Fprintln(r.W, line)
	}
}

// Planner is implemented by the dry-run Recorder. A caller that performs an
// operation only when something it read from the machine allows it (a
// firewall listing that runs only when its kernel tables are loaded) calls
// Plan first, so the dry run still lists the operation with its condition.
type Planner interface {
	Plan(kind, what, condition string)
}

// Plan logs an operation a real scan performs only under a condition.
func (r *Recorder) Plan(kind, what, condition string) {
	r.log(kind, what+" (only when "+condition+")")
}

// Plan tells a dry run about a conditional operation; on any other System
// it does nothing.
func Plan(s System, kind, what, condition string) {
	if p, ok := Base(s).(Planner); ok {
		p.Plan(kind, what, condition)
	}
}

// Planned is a group of operations of one kind that a real scan performs
// only when one shared condition holds.
type Planned struct {
	Kind string // read, stat, link, glob, run or tls
	When string // the condition, in plain words
	What []string
}

// PlanAll tells a dry run about every operation in ps.
func PlanAll(s System, ps []Planned) {
	for _, p := range ps {
		for _, w := range p.What {
			Plan(s, p.Kind, w, p.When)
		}
	}
}

func (r *Recorder) ReadFile(_ context.Context, p string) (ReadResult, error) {
	r.log("read", p)
	return ReadResult{}, fs.ErrNotExist
}
func (r *Recorder) Stat(p string) (FileInfo, error) {
	r.log("stat", p)
	return FileInfo{}, fs.ErrNotExist
}
func (r *Recorder) Glob(p string) ([]string, error) { r.log("glob", p); return nil, nil }
func (r *Recorder) Walk(_ context.Context, root string, n int) (WalkResult, error) {
	r.log("walk", fmt.Sprintf("%s (max %d files, metadata only)", root, n))
	return WalkResult{Complete: true}, nil
}
func (r *Recorder) WalkPrune(_ context.Context, root string, n int, prune []string) (WalkResult, error) {
	if len(prune) == 0 {
		r.log("walk", fmt.Sprintf("%s (max %d files, metadata only)", root, n))
		return WalkResult{Complete: true}, nil
	}
	r.log("walk", fmt.Sprintf("%s (max %d files, metadata only, skipping %s)", root, n, strings.Join(prune, " ")))
	return WalkResult{Complete: true}, nil
}
func (r *Recorder) Run(_ context.Context, name string, args ...string) (string, error) {
	if !IsAllowed(name, args) {
		r.log("DENY", name+" "+strings.Join(args, " "))
		return "", ErrNotAllowed
	}
	r.log("run", name+" "+strings.Join(args, " "))
	return "", fs.ErrNotExist
}
func (r *Recorder) HTTPDo(_ context.Context, req HTTPRequest) (HTTPResponse, error) {
	if err := req.Validate(); err != nil {
		r.log("DENY", fmt.Sprintf("http %s://127.0.0.1:%s%s (Host: %s)", req.Scheme, req.Port, req.Path, req.Vhost))
		return HTTPResponse{}, err
	}
	method, port, extra := "GET", "", ""
	if req.HeadersOnly {
		method = "HEAD"
		extra += ", headers only, no body"
	}
	if p := req.EffectivePort(); p != DefaultPort(req.Scheme) {
		port = ":" + p
	}
	if req.Origin {
		extra += ", Origin: " + ProbeOrigin
	}
	r.log("http", fmt.Sprintf("%s %s://127.0.0.1%s%s (Host: %s%s)", method, req.Scheme, port, req.Path, req.HostHeader(), extra))
	return HTTPResponse{}, fs.ErrNotExist
}

// refuseTLS logs and reports a TLS probe the live system would refuse.
func (r *Recorder) refuseTLS(port, sni string) (TLSInfo, error) {
	r.log("DENY", fmt.Sprintf("tls handshake 127.0.0.1:%s (SNI %s)", port, sni))
	return TLSInfo{}, ErrBadRequest
}
func (r *Recorder) TLS(_ context.Context, port, sni string, minV, maxV uint16) (TLSInfo, error) {
	if !ValidPort(port) {
		return r.refuseTLS(port, sni)
	}
	suites := ""
	if maxV < tls.VersionTLS12 {
		suites = fmt.Sprintf(", offering all %d legacy cipher suites Go implements", len(LegacyProbeSuites()))
	}
	r.log("tls", fmt.Sprintf("handshake 127.0.0.1:%s (SNI %s, versions %#x-%#x%s)", port, sni, minV, maxV, suites))
	return TLSInfo{}, fs.ErrNotExist
}
func (r *Recorder) TLSWithCiphers(_ context.Context, port, sni string, suites []uint16) (TLSInfo, error) {
	if !ValidPort(port) {
		return r.refuseTLS(port, sni)
	}
	r.log("tls", fmt.Sprintf("TLS 1.2 handshake 127.0.0.1:%s (SNI %s, restricted cipher suites %v)", port, sni, suites))
	return TLSInfo{}, fs.ErrNotExist
}
func (r *Recorder) TLSWithGroups(_ context.Context, port, sni string, groups []tls.CurveID) (TLSInfo, error) {
	if !ValidPort(port) || len(groups) == 0 {
		return r.refuseTLS(port, sni)
	}
	names := make([]string, len(groups))
	for i, g := range groups {
		names[i] = g.String()
	}
	r.log("tls", fmt.Sprintf("TLS 1.3 handshake 127.0.0.1:%s (SNI %s, key exchange groups %s)", port, sni, strings.Join(names, " ")))
	return TLSInfo{}, fs.ErrNotExist
}

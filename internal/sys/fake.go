package sys

import (
	"context"
	"crypto/tls"
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Fake is an in-memory System used by unit tests. Each check is tested
// against a "vulnerable" fake and a "hardened" fake, proving it both fires
// and stays silent.
type Fake struct {
	Files           map[string]string
	Infos           map[string]FileInfo
	Commands        map[string]string       // "name arg1 arg2" -> output
	HTTPResp        map[string]HTTPResponse // "scheme://vhost/path"
	TLSResp         map[string]TLSInfo      // "port/sni/maxVersion"
	TLSCipherResp   map[string]TLSInfo      // "port/sni/cipher"
	IncompleteFiles map[string]bool
	IncompleteWalks map[string]bool
	Links           map[string]string // "/proc/<pid>/exe" or "/proc/<pid>/fd/<n>" -> target
	Caps            map[string][]byte // path -> security.capability attribute
	Denied          map[string]bool   // paths the user running the scan may not read
	HTTPErr         map[string]error  // "scheme://vhost/path" -> error the request fails with
	// HTTPResp and HTTPErr keys carry ":port" after the vhost only for a
	// port that is not the scheme default. A request with the fixed Origin
	// header uses the key with "#origin" appended when that entry exists,
	// else the plain key (a site that ignores the header).
	TLSGroupResp map[string]TLSInfo // "port/sni/groupID"
	StartTLSResp map[string]MailTLS // "port/sni/maxVersion" or "port/sni/cipher"
	// Requests records every HTTPDo request, so tests can assert the port,
	// the Origin flag and headers-only fetches.
	Requests []HTTPRequest
	reqMu    sync.Mutex
}

func (f *Fake) ReadFile(ctx context.Context, p string) (ReadResult, error) {
	if err := ctx.Err(); err != nil {
		return ReadResult{}, err
	}
	if f.Denied[p] {
		return ReadResult{}, fs.ErrPermission
	}
	if s, ok := f.Files[p]; ok {
		return ReadResult{Data: []byte(s), Complete: !f.IncompleteFiles[p]}, nil
	}
	// Like the live system, a read follows a symbolic link to its target.
	if i, ok := f.Infos[p]; ok && i.Mode&fs.ModeSymlink != 0 && i.Target != nil && i.Target.Path != p {
		if s, ok := f.Files[i.Target.Path]; ok {
			return ReadResult{Data: []byte(s), Complete: !f.IncompleteFiles[i.Target.Path]}, nil
		}
	}
	return ReadResult{}, fs.ErrNotExist
}

// ReadFileNoFollow refuses a path whose Infos entry is a symbolic link, as
// the live system does, and otherwise reads it like ReadFile.
func (f *Fake) ReadFileNoFollow(ctx context.Context, p string) (ReadResult, error) {
	if i, ok := f.Infos[p]; ok && i.Mode&fs.ModeSymlink != 0 {
		return ReadResult{}, ErrNotRegular
	}
	return f.ReadFile(ctx, p)
}
func (f *Fake) Stat(p string) (FileInfo, error) {
	if i, ok := f.Infos[p]; ok {
		return i, nil
	}
	if s, ok := f.Files[p]; ok {
		return FileInfo{Path: p, Mode: 0o644, Size: int64(len(s))}, nil
	}
	return FileInfo{}, fs.ErrNotExist
}
func (f *Fake) Glob(pattern string) ([]string, error) {
	var out []string
	for p := range f.Files {
		if ok, _ := filepath.Match(pattern, p); ok {
			out = append(out, p)
		}
	}
	for p := range f.Links {
		if ok, _ := filepath.Match(pattern, p); ok {
			out = append(out, p)
		}
	}
	return out, nil
}
func (f *Fake) Walk(ctx context.Context, root string, n int) (WalkResult, error) {
	return f.WalkPrune(ctx, root, n, nil)
}
func (f *Fake) WalkPrune(ctx context.Context, root string, n int, prune []string) (WalkResult, error) {
	var paths []string
	for p, i := range f.Infos {
		// The live walk lists regular entries only and never follows a link.
		if strings.HasPrefix(p, root) && !i.IsDir && i.Mode&fs.ModeSymlink == 0 && !underPruned(root, p, prune) {
			paths = append(paths, p)
		}
	}
	// Lexical order, like the live walk, so a file cap cuts the same way.
	sort.Strings(paths)
	var out []FileInfo
	for _, p := range paths {
		if err := ctx.Err(); err != nil {
			return WalkResult{}, err
		}
		out = append(out, f.Infos[p])
	}
	complete := !f.IncompleteWalks[root]
	if len(out) > n {
		out = out[:n]
		complete = false
	}
	linked := f.Infos[root].Mode&fs.ModeSymlink != 0
	return WalkResult{Files: out, Complete: complete, Linked: linked}, nil
}

// underPruned reports whether any folder between root and file p matches a
// prune pattern.
func underPruned(root, p string, prune []string) bool {
	for d := filepath.Dir(p); len(d) > len(root) && d != "/" && d != "."; d = filepath.Dir(d) {
		if Pruned(d, prune) {
			return true
		}
	}
	return false
}
func (f *Fake) Run(_ context.Context, name string, args ...string) (string, error) {
	if !IsAllowed(name, args) {
		return "", ErrNotAllowed
	}
	if out, ok := f.Commands[strings.Join(append([]string{name}, args...), " ")]; ok {
		return out, nil
	}
	return "", fs.ErrNotExist
}
func (f *Fake) HTTPDo(_ context.Context, req HTTPRequest) (HTTPResponse, error) {
	if err := req.Validate(); err != nil {
		return HTTPResponse{}, err
	}
	f.reqMu.Lock()
	f.Requests = append(f.Requests, req)
	f.reqMu.Unlock()
	key := req.Scheme + "://" + req.HostHeader() + req.Path
	if err, ok := f.HTTPErr[key]; ok {
		return HTTPResponse{}, err
	}
	r, ok := f.HTTPResp[key]
	if req.Origin {
		if ro, has := f.HTTPResp[key+"#origin"]; has {
			r, ok = ro, true
		}
	}
	if !ok {
		return HTTPResponse{}, fs.ErrNotExist
	}
	if req.HeadersOnly {
		r.Body = "" // a HEAD response has no body
	}
	return r, nil
}
func (f *Fake) TLS(_ context.Context, port, sni string, minV, maxV uint16) (TLSInfo, error) {
	if !ValidPort(port) {
		return TLSInfo{}, ErrBadRequest
	}
	key := port + "/" + sni + "/" + versionKey(maxV)
	if r, ok := f.TLSResp[key]; ok {
		return r, nil
	}
	return TLSInfo{}, fs.ErrNotExist
}
func (f *Fake) TLSWithCiphers(_ context.Context, port, sni string, suites []uint16) (TLSInfo, error) {
	if !ValidPort(port) {
		return TLSInfo{}, ErrBadRequest
	}
	for _, suite := range suites {
		if r, ok := f.TLSCipherResp[port+"/"+sni+"/"+fmt.Sprint(suite)]; ok {
			return r, nil
		}
	}
	return TLSInfo{}, fs.ErrNotExist
}

func (f *Fake) TLSWithGroups(_ context.Context, port, sni string, groups []tls.CurveID) (TLSInfo, error) {
	if !ValidPort(port) || len(groups) == 0 {
		return TLSInfo{}, ErrBadRequest
	}
	for _, g := range groups {
		if r, ok := f.TLSGroupResp[port+"/"+sni+"/"+fmt.Sprint(uint16(g))]; ok {
			return r, nil
		}
	}
	return TLSInfo{}, fs.ErrNotExist
}

func versionKey(v uint16) string {
	switch v {
	case 0x0301:
		return "1.0"
	case 0x0302:
		return "1.1"
	case 0x0303:
		return "1.2"
	default:
		return "1.3"
	}
}

// LabFile returns the content of a lab's own file, such as its vulnerability
// snapshot, which no real system has.
func (f *Fake) LabFile(path string) string { return f.Files[path] }

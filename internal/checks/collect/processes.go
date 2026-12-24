package collect

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/openvapt/openvapt/internal/sys"
)

// Running programs. Three things are read for each process: the link to its
// program (/proc/<pid>/exe), the list of files loaded in its memory
// (/proc/<pid>/maps) and the links to its open files (/proc/<pid>/fd). The
// command line, the environment and the memory are never read.

// Limits for one pass over the processes. Reaching one leaves a gap.
var (
	maxProcesses = 20000
	maxOpenFiles = 500000
	processTime  = 30 * time.Second
)

// Process is one running program.
type Process struct {
	PID     int
	Exe     string // path of the program, as the process sees it
	Deleted bool   // the file at that path was deleted or replaced since
}

// Name is the file name of the program. rpm renames an old file to
// name;number for a moment, and that ending is dropped. A memory-only file
// has the name it was created with.
func (p Process) Name() string {
	if m, ok := strings.CutPrefix(p.Exe, "/memfd:"); ok {
		name, _, _ := strings.Cut(m, ":")
		return name
	}
	name, _, _ := strings.Cut(path.Base(p.Exe), ";")
	return name
}

const deletedMark = " (deleted)"

// processGap says why a pass did not see every process, or "" when it did.
type processGap struct {
	unreadable int
	hidden     bool // process 1 is always there, so its absence shows a filter
	cut        bool
}

func (g processGap) String() string {
	var why []string
	if g.unreadable > 0 {
		why = append(why, fmt.Sprintf("%d process(es) belong to other accounts or could not be read in full", g.unreadable))
	}
	if g.hidden {
		why = append(why, "the system hides processes from this account")
	}
	if g.cut {
		why = append(why, "the limit on processes, files or time was reached")
	}
	return strings.Join(why, "; ")
}

// eachProcess calls fn for every process that runs a program, in the order of
// the process numbers. Kernel threads and processes that ended have no
// program and are left out. fn returns false when it could not read a process.
func eachProcess(ctx context.Context, s sys.System, fn func(context.Context, Process) bool) (gap processGap) {
	ctx, cancel := context.WithTimeout(ctx, processTime)
	defer cancel()
	links, err := s.Glob("/proc/[0-9]*/exe")
	gap.cut = err != nil
	var pids []int
	for _, l := range links {
		if n, err := strconv.Atoi(strings.Split(l, "/")[2]); err == nil {
			pids = append(pids, n)
		}
	}
	sort.Ints(pids)
	gap.hidden = len(pids) == 0 || pids[0] != 1
	if len(pids) > maxProcesses {
		pids, gap.cut = pids[:maxProcesses], true
	}
	for _, pid := range pids {
		if ctx.Err() != nil {
			gap.cut = true
			break
		}
		p, err := readProcess(s, pid)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			gap.unreadable++
		case !fn(ctx, p):
			// A process that ended in the meantime is no gap.
			if _, err := readProcess(s, pid); !errors.Is(err, fs.ErrNotExist) {
				gap.unreadable++
			}
		}
	}
	return gap
}

func procPath(pid int, name string) string { return "/proc/" + strconv.Itoa(pid) + name }

func readProcess(s sys.System, pid int) (Process, error) {
	exe, err := s.Readlink(procPath(pid, "/exe"))
	if err != nil {
		return Process{}, err
	}
	exe, deleted := strings.CutSuffix(exe, deletedMark)
	return Process{PID: pid, Exe: exe, Deleted: deleted}, nil
}

// packageDirs are the folders where packages install programs and libraries.
var packageDirs = []string{
	"/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/", "/libx32/",
	"/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/lib32/", "/usr/lib64/", "/usr/libx32/", "/usr/libexec/",
}

// InPackageDir reports whether a program or library lies in a folder where
// packages install them.
func InPackageDir(p string) bool {
	for _, d := range packageDirs {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	return false
}

// StaleProcess is a process that still runs code from files that were
// deleted or replaced.
type StaleProcess struct {
	Process
	Files []string // sorted, without repeats, at most maxStaleFiles
	More  bool     // there are further files
}

// A process can load any number of deleted files, and any account can start
// processes, so only some names are kept: per process and for the whole scan.
const (
	maxStaleFiles = 20
	maxStaleNames = 10000
)

// StaleProcesses lists the processes that run a program or library from a
// package folder that is no longer on disk, which is what an update leaves
// behind until the program is restarted. It also returns the number of
// processes read, and why some were not (or "").
func StaleProcesses(ctx context.Context, s sys.System) (stale []StaleProcess, seen int, gap string) {
	names := 0
	g := eachProcess(ctx, s, func(ctx context.Context, p Process) bool {
		r, err := s.ReadFile(ctx, procPath(p.PID, "/maps"))
		if files := staleFiles(string(r.Data)); len(files) > 0 {
			keep := min(len(files), maxStaleFiles, maxStaleNames-names)
			names += keep
			sp := StaleProcess{Process: p, More: keep < len(files)}
			for _, f := range files[:keep] {
				sp.Files = append(sp.Files, strings.Clone(f)) // not the whole maps file
			}
			stale = append(stale, sp)
		}
		if err != nil || !r.Complete || len(r.Data) == 0 {
			return false
		}
		seen++
		return true
	})
	return stale, seen, g.String()
}

// staleFiles returns the deleted files from package folders that a maps file
// lists as executable. Data files, shared memory, memory-only files and
// anonymous memory carry no executable mapping or no path in those folders.
func staleFiles(maps string) []string {
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(maps, "\n") {
		// address perms offset dev inode path
		file, deleted := strings.CutSuffix(line, deletedMark)
		f := strings.Fields(file)
		start := strings.Index(file, "/")
		if !deleted || len(f) < 6 || !strings.Contains(f[1], "x") || start < 0 {
			continue
		}
		file = file[start:]
		if InPackageDir(file) && !seen[file] {
			seen[file] = true
			out = append(out, file)
		}
	}
	sort.Strings(out)
	return out
}

var socketOwners sync.Map // per System, cached for one scan

// SocketOwners maps the inode number of each socket to the processes that
// hold it open. Process 1 comes last: with socket activation it holds the
// socket as well as the service that answers on it. gap says why some
// processes were not seen, or is "".
func SocketOwners(ctx context.Context, s sys.System) (owners map[string][]Process, gap string) {
	type result struct {
		owners map[string][]Process
		gap    string
	}
	s = sys.Base(s)
	if v, ok := socketOwners.Load(s); ok {
		return v.(result).owners, v.(result).gap
	}
	defer func() {
		if ctx.Err() == nil { // a check that ran out of time must not decide for the others
			socketOwners.Store(s, result{owners, gap})
		}
	}()
	owners = map[string][]Process{}
	files := 0
	var first map[string]bool // sockets of process 1
	var init Process
	cut := false
	g := eachProcess(ctx, s, func(ctx context.Context, p Process) bool {
		links, err := s.Glob(procPath(p.PID, "/fd/*"))
		if errors.Is(err, fs.ErrPermission) {
			return false
		}
		cut = cut || err != nil
		mine := map[string]bool{}
		for _, l := range links {
			if files++; files > maxOpenFiles || ctx.Err() != nil {
				cut = true
				break
			}
			target, err := s.Readlink(l)
			if errors.Is(err, fs.ErrNotExist) {
				continue // closed in the meantime
			}
			if err != nil {
				return false
			}
			if inode, ok := strings.CutPrefix(target, "socket:["); ok {
				mine[strings.TrimSuffix(inode, "]")] = true
			}
		}
		if p.PID == 1 {
			first, init = mine, p
			return true
		}
		for inode := range mine {
			owners[inode] = append(owners[inode], p)
		}
		return true
	})
	for inode := range first {
		owners[inode] = append(owners[inode], init)
	}
	g.cut = g.cut || cut
	return owners, g.String()
}

// Owners returns the processes that hold a listener open.
func (l Listener) Owners(owners map[string][]Process) []Process {
	var out []Process
	for _, inode := range l.Inodes {
		out = append(out, owners[inode]...)
	}
	return out
}

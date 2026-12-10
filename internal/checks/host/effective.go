package host

import (
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/openvapt/openvapt/internal/sys"
)

// Permission checks must never judge a symbolic link's own mode (always
// 0777) or a device node such as /dev/null (0666 by design). These helpers
// resolve the link and say whether the result carries permissions worth
// judging.

// statEffective returns the metadata of path with a final symbolic link
// resolved. ok is false when the path is missing or the link is broken.
func statEffective(s sys.System, path string) (sys.FileInfo, bool) {
	st, err := s.Stat(path)
	if err != nil {
		return sys.FileInfo{}, false
	}
	return st.Effective()
}

// isDirInfo reports whether fi is a directory.
func isDirInfo(fi sys.FileInfo) bool { return fi.IsDir || fi.Mode.IsDir() }

// isFileOrDir reports whether fi is a regular file or a directory, the only
// kinds whose permission bits these checks judge. Devices, sockets and
// FIFOs are ignored.
func isFileOrDir(fi sys.FileInfo) bool { return isDirInfo(fi) || fi.Mode.IsRegular() }

// interpreters are programs whose first script argument is the code that
// really runs, so that file needs the same protection as the program.
var interpreters = map[string]bool{
	"sh": true, "bash": true, "dash": true, "ash": true, "zsh": true, "ksh": true,
	"python": true, "python2": true, "python3": true, "perl": true, "node": true, "nodejs": true,
	"php": true, "ruby": true, "java": true, "env": true,
}

func isInterpreter(prog string) bool {
	b := filepath.Base(prog)
	if interpreters[b] {
		return true
	}
	// Versioned names: python3.12, php8.3, ruby3.2, perl5.38.
	for _, p := range []string{"python", "php", "ruby", "perl"} {
		if rest, ok := strings.CutPrefix(b, p); ok && rest != "" && strings.Trim(rest, "0123456789.") == "" {
			return true
		}
	}
	return false
}

// scriptArgument returns the script or archive an interpreter command line
// runs: the first absolute path argument that is not an option value, or the
// path after "java -jar". It returns "" for inline code (sh -c, python -m,
// perl -e) and when no absolute path is named.
func scriptArgument(fields []string) string {
	if len(fields) < 2 || !isInterpreter(fields[0]) {
		return ""
	}
	base := filepath.Base(fields[0])
	for i := 1; i < len(fields); i++ {
		a := strings.Trim(fields[i], `"'`)
		if base == "java" {
			if (a == "-jar" || a == "-cp" || a == "-classpath") && i+1 < len(fields) {
				next := strings.Trim(fields[i+1], `"'`)
				if a == "-jar" && strings.HasPrefix(next, "/") {
					return next
				}
				i++
			}
			continue
		}
		if base == "env" {
			// env VAR=value /path/to/program: the program is the first
			// absolute path.
			if strings.HasPrefix(a, "/") {
				return a
			}
			continue
		}
		if a == "-c" || a == "-m" || a == "-e" || a == "-r" || a == "-E" {
			return ""
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		if strings.HasPrefix(a, "/") {
			return a
		}
		return ""
	}
	return ""
}

// statResolved is Stat for permission checks: a final symbolic link is
// resolved and the metadata of the file it points to is returned. A broken
// link reports fs.ErrNotExist, as there is nothing to judge.
func statResolved(s sys.System, path string) (sys.FileInfo, error) {
	st, err := s.Stat(path)
	if err != nil {
		return sys.FileInfo{}, err
	}
	eff, ok := st.Effective()
	if !ok {
		return sys.FileInfo{}, fs.ErrNotExist
	}
	return eff, nil
}

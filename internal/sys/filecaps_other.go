//go:build !linux

package sys

import "errors"

// FileCaps has no meaning here: file capabilities exist on Linux only.
func (l *Live) FileCaps(string) ([]byte, error) { return nil, errors.ErrUnsupported }

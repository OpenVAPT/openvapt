// Package all imports every check package so their init functions register
// the checks. Import it once from main.
package all

import (
	"github.com/openvapt/openvapt/internal/checks/collect"
	"github.com/openvapt/openvapt/internal/checks/host"
	"github.com/openvapt/openvapt/internal/checks/network"
	"github.com/openvapt/openvapt/internal/checks/web"
	"github.com/openvapt/openvapt/internal/sys"
)

// PlanConditional tells a dry run about every operation a real scan performs
// only when something it read first allows it (a file that exists, a
// listener that is reachable, a package that is installed). A dry run reads
// nothing, so the checks never reach those operations on their own. On any
// System other than the dry-run recorder it does nothing.
func PlanConditional(s sys.System) {
	collect.PlanConditional(s)
	host.PlanConditional(s)
	network.PlanConditional(s)
	web.PlanConditional(s)
}

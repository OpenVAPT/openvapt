package main

// The main menu, in one place: the header shows it as drop-down groups on a
// wide screen and as one Menu button on a small one, from the same list.

// NavItem is one link. Section also marks it as current on pages that have no
// menu entry of their own (a check page belongs to the Check Catalogue).
type NavItem struct {
	Label, Path, Note, Section string
	Current                    string // aria-current: "page", "true" or ""
}

// NavGroup is a drop-down; a group without a label is a plain link.
type NavGroup struct {
	Label   string
	Items   []NavItem
	Current bool // the open page is in this group
}

func navGroups() []NavGroup {
	return []NavGroup{
		{Label: "Checks", Items: []NavItem{
			{Label: "Check Catalogue", Path: "checks/index.html", Note: "Every check, with its fix and source code", Section: "checks"},
			{Label: "Coverage", Path: "coverage.html", Note: "What is assessed, by area and severity"},
			{Label: "Standards", Path: "standards.html", Note: "NIST, OWASP, CVSS, CIS and CWE mappings"},
			{Label: "What It Does Not Do", Path: "limits.html", Note: "The deliberate limits of the tool"},
		}},
		{Label: "Learn", Items: []NavItem{
			{Label: "Academy", Path: "academy/index.html", Note: "Free modules, from first steps to advanced", Section: "academy"},
			{Label: "Quick Lessons", Path: "learn.html", Note: "Short lessons on a safe, simulated server"},
			{Label: "For Teachers", Path: "teach.html", Note: "Course plans, worksheets and practice labs", Section: "teach"},
			{Label: "VAPT Glossary", Path: "glossary.html", Note: "Assessment terms in plain language"},
			{Label: "FAQ", Path: "faq.html", Note: "Cost, licence, safety and data"},
		}},
		{Label: "Project", Items: []NavItem{
			{Label: "How It's Built", Path: "how-it-works.html", Note: "The source code, explained part by part"},
			{Label: "Release Gates", Path: "channels.html", Note: "What every release must pass, with the evidence"},
			{Label: "Compare With Other Tools", Path: "compare.html", Note: "Twelve similar tools, side by side"},
			{Label: "VAPT Skill for AI", Path: "vapt-skill.html", Note: "Teach an AI assistant to use OpenVAPT"},
			{Label: "Contribute", Path: "contribute.html", Note: "Report a bug or suggest a check"},
		}},
		{Items: []NavItem{{Label: "What's New", Path: "whats-new.html"}}},
	}
}

// navFor is the menu with the open page marked.
func navFor(path, section string) []NavGroup {
	gs := navGroups()
	mark := func(match func(NavItem) bool, value string) bool {
		for g := range gs {
			for i := range gs[g].Items {
				if match(gs[g].Items[i]) {
					gs[g].Items[i].Current, gs[g].Current = value, true
					return true
				}
			}
		}
		return false
	}
	if !mark(func(n NavItem) bool { return n.Path == path }, "page") && section != "" {
		mark(func(n NavItem) bool { return n.Section == section }, "true")
	}
	return gs
}

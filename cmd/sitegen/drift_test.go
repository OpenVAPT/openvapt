package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/openvapt/openvapt/internal/academy"
	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/engine"
	"github.com/openvapt/openvapt/internal/lab"
)

// graphNode returns the first JSON-LD node of a type from a page's graph.
func graphNode(t *testing.T, p Page, typ string) map[string]any {
	t.Helper()
	var doc struct {
		Graph []map[string]any `json:"@graph"`
	}
	if err := json.Unmarshal([]byte(jsonLD(p)), &doc); err != nil {
		t.Fatal(err)
	}
	for _, n := range doc.Graph {
		if n["@type"] == typ {
			return n
		}
	}
	t.Fatalf("%s has no %s node", p.Path, typ)
	return nil
}

// Every lesson page says it is part of the Academy course. That Course must
// carry the same name, address, description and provider as the Course on the
// Academy index, so search engines see one course, not two.
func TestLessonCourseMatchesIndexCourse(t *testing.T) {
	index := graphNode(t, Page{Path: "academy/index.html", Title: "Academy", Description: academyDescription()}, "Course")
	if index["description"] != academyDescription() || !strings.Contains(academyDescription(), fmt.Sprintf("%d-module", len(academy.Modules))) {
		t.Errorf("index Course description %q does not state the module count %d", index["description"], len(academy.Modules))
	}
	for _, id := range []string{"f1", "p32", "a11"} {
		lesson := graphNode(t, Page{Path: "academy/" + id + ".html", Title: id}, "LearningResource")
		part, ok := lesson["isPartOf"].(map[string]any)
		if !ok || part["@type"] != "Course" {
			t.Fatalf("%s: isPartOf is not a Course: %v", id, lesson["isPartOf"])
		}
		for _, k := range []string{"name", "description", "provider"} {
			if !reflect.DeepEqual(part[k], index[k]) {
				t.Errorf("%s: isPartOf Course %s = %v, index Course has %v", id, k, part[k], index[k])
			}
		}
		if part["url"] != index["url"] {
			t.Errorf("%s: isPartOf Course url %v, index Course url %v", id, part["url"], index["url"])
		}
	}
}

// The animated walkthrough and its text transcript quote the summary of
// "openvapt demo" on the vulnerable lab. Those figures are written in the
// layout by hand, so this pins them to what the lab gives today.
func TestWalkthroughQuotesTheDemoLab(t *testing.T) {
	b, err := os.ReadFile("../../site/templates/layout.html")
	if err != nil {
		t.Fatal(err)
	}
	layout := string(b)
	r := engine.Run(context.Background(), lab.Vulnerable(), engine.Options{Parallel: 4})
	s := r.Summary
	total := len(check.All())
	high := s.Critical + s.High
	for _, want := range []string{
		fmt.Sprintf("Scanning this machine with %d checks", total),
		fmt.Sprintf("Checks run:  %d   Passed: %d   Failed: %d   Incomplete: %d (plus %d targets)   Skipped: %d   Errors: %d", total, s.Passed, s.Failed, s.Incomplete, s.IncompleteTargets, s.Skipped, s.Errors),
		fmt.Sprintf(`Critical %d</span>   <span class="c-high">High %d</span>   <span class="c-med">Medium %d</span>   <span class="c-low">Low %d</span>`, s.Critical, s.High, s.Medium, s.Low),
		fmt.Sprintf("%d checks, %d Critical, %d High, %d Medium and %d Low", total, s.Critical, s.High, s.Medium, s.Low),
		fmt.Sprintf("%d checks run, %d passed, %d failed, %d skipped, %d incomplete; failed by severity Critical %d, High %d, Medium %d, Low %d.", total, s.Passed, s.Failed, s.Skipped, s.Incomplete, s.Critical, s.High, s.Medium, s.Low),
		fmt.Sprintf("openvapt: %d finding(s) at or above high severity", high),
		fmt.Sprintf("[the other %d failed checks are listed here, trimmed]", s.Failed-4),
	} {
		if !strings.Contains(layout, want) {
			t.Errorf("site/templates/layout.html does not contain %q", want)
		}
	}
	levels := map[academy.Level]int{}
	for _, m := range academy.Modules {
		levels[m.Level]++
	}
	want := fmt.Sprintf("%d Foundations, %d Practitioner and %d Applied modules", levels[academy.Foundation], levels[academy.Practitioner], levels[academy.Applied])
	if !strings.Contains(layout, want) {
		t.Errorf("site/templates/layout.html does not contain %q", want)
	}
}

// The skill page reads its version from SKILL.md.
func TestSkillVersionComesFromTheSkill(t *testing.T) {
	t.Chdir("../..")
	b, err := os.ReadFile(skillDir + "/SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	v := skillVersion()
	if v == "" || !strings.Contains(string(b), `version: "`+v+`"`) {
		t.Errorf("skillVersion() = %q, not the version in SKILL.md", v)
	}
	body, _ := renderSkill(t.TempDir())
	if !strings.Contains(string(body), "Version "+v+" is served from the main branch") {
		t.Errorf("the skill page does not state version %s", v)
	}
}

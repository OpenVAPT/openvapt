// Command vulndbgen builds an offline release snapshot. It is never used by scans.
package main

import (
	"archive/zip"
	"compress/gzip"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/vulndb"
)

func main() {
	out := flag.String("out", "internal/vulndb/data/snapshot.json.gz", "snapshot path")
	ecos := flag.String("ecosystems", "Debian:12,Ubuntu:24.04:LTS,AlmaLinux:9,Rocky Linux:9,Packagist,npm", "OSV ecosystems")
	packages := flag.String("packages", "", "optional file, one package per line; empty keeps every package")
	flag.Parse()
	var allow map[string]bool // nil keeps every package
	if *packages != "" {
		b, e := os.ReadFile(*packages)
		if e != nil {
			panic(e)
		}
		allow = map[string]bool{}
		for _, p := range strings.Split(string(b), "\n") {
			p = strings.TrimSpace(strings.SplitN(p, "#", 2)[0])
			if p != "" {
				allow[p] = true
			}
		}
	}
	s, e := build(strings.Split(*ecos, ","), allow, fetch)
	if e != nil {
		panic(e)
	}
	f, e := os.Create(*out)
	if e != nil {
		panic(e)
	}
	z := gzip.NewWriter(f)
	if e = vulndb.Encode(z, s); e != nil {
		panic(e)
	}
	if e = z.Close(); e != nil {
		panic(e)
	}
	// Prove a scan can load what was written, before anything ships it.
	if e = f.Close(); e != nil {
		panic(e)
	}
	back, e := os.Open(*out)
	if e != nil {
		panic(e)
	}
	defer back.Close()
	if _, e = vulndb.Decode(back); e != nil {
		panic(e)
	}
	fmt.Printf("Snapshot %s: %d advisories, %d affected entries\n", s.Header.Generated, s.Header.Counts.Advisories, s.Header.Counts.Affected)
}

// Limits on what one release build will accept from the public feeds. They
// are far above today's sizes and exist so a hostile or broken mirror fails
// the build loudly instead of exhausting the runner or shrinking the data.
const (
	maxDownload      = 4 << 30   // bytes per downloaded file (Ubuntu is about 1 GB)
	maxEntry         = 64 << 20  // uncompressed bytes per OSV record (SUSE has one of 19 MiB)
	maxEntries       = 2_000_000 // OSV records per export
	maxUncompressed  = 40 << 30  // uncompressed bytes per export (Ubuntu is about 10 GB)
	maxParseFailures = 0.01      // fraction of records that may fail to parse

	// maxFeedAge is how old the newest change in an export may be. Every feed
	// used here changes within days; an older one has stopped, and shipping it
	// would hide every later advisory behind today's snapshot date.
	maxFeedAge = 30 * 24 * time.Hour
)

var client = &http.Client{
	Timeout: 15 * time.Minute,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return fmt.Errorf("refusing redirect to non-https URL %s", req.URL.Redacted())
		}
		if len(via) >= 5 {
			return fmt.Errorf("too many redirects")
		}
		return nil
	},
}

// fetch streams url into a new temporary file and returns its path. The
// caller removes it. It refuses anything that is not https, any answer other
// than 200, and any body larger than maxDownload, whether announced by
// Content-Length or discovered while copying.
func fetch(u string) (string, error) {
	if !strings.HasPrefix(u, "https://") {
		return "", fmt.Errorf("refusing non-https URL %s", u)
	}
	r, e := client.Get(u)
	if e != nil {
		return "", e
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return "", fmt.Errorf("%s: HTTP %d", u, r.StatusCode)
	}
	if r.ContentLength > maxDownload {
		return "", fmt.Errorf("%s: %d bytes exceeds the %d byte limit", u, r.ContentLength, maxDownload)
	}
	f, e := os.CreateTemp("", "vulndbgen-*")
	if e != nil {
		return "", e
	}
	n, e := io.Copy(f, io.LimitReader(r.Body, maxDownload+1))
	if ce := f.Close(); e == nil {
		e = ce
	}
	if e == nil && n > maxDownload {
		e = fmt.Errorf("%s: body exceeds the %d byte limit", u, maxDownload)
	}
	if e != nil {
		_ = os.Remove(f.Name())
		return "", e
	}
	return f.Name(), nil
}

type osvRecord struct {
	ID         string
	Aliases    []string
	Upstream   []string
	Summary    string
	Published  string
	Modified   string
	Withdrawn  string
	References []struct{ URL string }
	Severity   []struct{ Type, Score string }
	Affected   []osvAffected
}

type osvAffected struct {
	Package  struct{ Name, Ecosystem string }
	Ranges   []vulndb.Range
	Versions []string
	// Specific is filled by SUSE: every binary package of the erratum that the
	// product ships, with its fixed version.
	// Debian states its own urgency for each release.
	Specific struct {
		Binaries []map[string]string
		Urgency  string
	} `json:"ecosystem_specific"`
}

// severity rates a record. A CVSS v3 vector wins; otherwise a CVSS v4
// vector is rated conservatively (see cvss4Severity); otherwise an Ubuntu
// priority word; otherwise a bare numeric score. Only CVSS v3 sets a score
// and vector, because the snapshot's score fields are CVSS v3.
func severity(r osvRecord) (sev string, score float64, vector string) {
	v4, word := "", ""
	for _, v := range r.Severity {
		switch {
		case strings.HasPrefix(v.Score, "CVSS:3"):
			if n, e := check.BaseScore(v.Score); e == nil {
				return bucket(n), n, v.Score
			}
		case strings.HasPrefix(v.Score, "CVSS:4"):
			v4 = v.Score
		case strings.EqualFold(v.Type, "Ubuntu"):
			word = strings.ToLower(strings.TrimSpace(v.Score))
		default:
			if n, e := strconv.ParseFloat(v.Score, 64); e == nil && n > score {
				score = n
			}
		}
	}
	if v4 != "" {
		return cvss4Severity(v4), 0, ""
	}
	switch word {
	case "critical", "high", "medium", "low":
		return word, 0, ""
	case "negligible":
		return "low", 0, ""
	}
	if score == 0 {
		return "", 0, ""
	}
	return bucket(score), score, ""
}

// redHatClass is the link by which a Red Hat erratum states its own rating.
const redHatClass = "https://access.redhat.com/security/updates/classification/#"

// rate is severity plus the vendor rating that opens AlmaLinux and Rocky
// erratum summaries, or that a Red Hat erratum links to; AlmaLinux records
// have no severity field at all.
func rate(r osvRecord) (string, float64, string) {
	sev, score, vector := severity(r)
	if sev == "" && (strings.HasPrefix(r.ID, "ALSA-") || strings.HasPrefix(r.ID, "RLSA-")) {
		lead, _, _ := strings.Cut(r.Summary, ":")
		sev = vendorWord(strings.ToLower(lead))
	}
	if sev == "" && strings.HasPrefix(r.ID, "RH") {
		for _, x := range r.References {
			if word, ok := strings.CutPrefix(x.URL, redHatClass); ok {
				sev = vendorWord(word)
			}
		}
	}
	return sev, score, vector
}

func vendorWord(w string) string {
	switch w {
	case "critical", "low":
		return w
	case "important":
		return "high"
	case "moderate":
		return "medium"
	}
	return ""
}

// noteRating remembers the highest rating any record in the downloaded
// exports gives a CVE. Only a record for one single CVE counts, because an
// erratum's rating says nothing about each of several.
func noteRating(r osvRecord, ratings map[string]string) {
	if r.Withdrawn != "" {
		return
	}
	cve := ""
	for _, id := range cves(r) {
		if cve != "" && cve != id {
			return
		}
		cve = id
	}
	if cve == "" {
		return
	}
	if sev, _, _ := rate(r); severityRank[sev] > severityRank[ratings[cve]] {
		ratings[cve] = sev
	}
}

var severityRank = map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}

// rateByCVE rates an advisory its publisher left without a rating: the highest
// rating noted for its CVEs, or vulndb.Unrated when there is none.
func rateByCVE(a *vulndb.Advisory, ratings map[string]string) {
	best := ""
	for _, cve := range vulndb.CVEs(*a) {
		if r := ratings[cve]; severityRank[r] > severityRank[best] {
			best = r
		}
	}
	if best == "" {
		best = vulndb.Unrated
	}
	a.Severity = best
}

func bucket(n float64) string {
	switch {
	case n >= 9:
		return "critical"
	case n >= 7:
		return "high"
	case n >= 4:
		return "medium"
	}
	return "low"
}

// cvss4Severity rates a CVSS v4.0 base vector without the official
// macrovector lookup table, rounding up so nothing is under-rated: critical
// when the flaw is reachable over the network with no attack requirements,
// privileges or user interaction and has a High impact on the vulnerable
// system; high when any vulnerable or subsequent system impact is High;
// otherwise medium. An unparsable vector is rated high so it is kept
// for review rather than silently dropped.
func cvss4Severity(vector string) string {
	m := map[string]string{}
	parts := strings.Split(vector, "/")
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "CVSS:4") {
		return "high"
	}
	for _, p := range parts[1:] {
		k, v, ok := strings.Cut(p, ":")
		if !ok {
			return "high"
		}
		m[k] = v
	}
	for _, k := range []string{"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"} {
		if m[k] == "" {
			return "high"
		}
	}
	vulnHigh := m["VC"] == "H" || m["VI"] == "H" || m["VA"] == "H"
	subHigh := m["SC"] == "H" || m["SI"] == "H" || m["SA"] == "H"
	if vulnHigh && m["AV"] == "N" && m["AC"] == "L" && m["AT"] == "N" && m["PR"] == "N" && m["UI"] == "N" {
		return "critical"
	}
	if vulnHigh || subHigh {
		return "high"
	}
	return "medium"
}

// cves lists the CVE names a record stands for. Some records name theirs only
// inside their own identifier (UBUNTU-CVE-2023-4911).
func cves(r osvRecord) []string {
	return vulndb.CVEs(vulndb.Advisory{ID: r.ID, Aliases: slices.Concat(r.Aliases, r.Upstream)})
}

// exploited returns the CISA catalogue entries for the CVEs a record names.
func exploited(r osvRecord, kev map[string]vulndb.Exploited) []vulndb.Exploited {
	var out []vulndb.Exploited
	for _, id := range cves(r) {
		if x, ok := kev[id]; ok && !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// parseKEV reads the catalogue. A date not in the documented form is left out.
func parseKEV(data []byte) (map[string]vulndb.Exploited, error) {
	var feed struct {
		Vulnerabilities []struct{ CveID, DateAdded, DueDate, KnownRansomwareCampaignUse string }
	}
	if e := json.Unmarshal(data, &feed); e != nil {
		return nil, e
	}
	date := func(s string) string {
		if _, e := time.Parse("2006-01-02", s); e != nil {
			return ""
		}
		return s
	}
	kev := map[string]vulndb.Exploited{}
	for _, v := range feed.Vulnerabilities {
		kev[v.CveID] = vulndb.Exploited{CVE: v.CveID, Added: date(v.DateAdded), Due: date(v.DueDate), Ransomware: v.KnownRansomwareCampaignUse == "Known"}
	}
	return kev, nil
}

func build(ecos []string, allow map[string]bool, get func(string) (string, error)) (vulndb.Snapshot, error) {
	s := vulndb.Snapshot{Header: vulndb.Header{Schema: 1, Generated: time.Now().UTC().Format("2006-01-02"), Sources: []vulndb.Source{{Name: "OSV ecosystem exports", URL: "https://osv-vulnerabilities.storage.googleapis.com/", Licence: "Not under the OpenVAPT licence. Ubuntu and Alpine: CC BY-SA 4.0 (https://creativecommons.org/licenses/by-sa/4.0/); Debian (as converted by OSV), GitHub, PyPA, Go, Erlang Ecosystem Foundation: CC BY 4.0; RustSec: CC0 1.0, parts CC BY 4.0; AlmaLinux, Drupal: MIT; Rocky Linux: BSD 3-Clause. Reduced and combined by OpenVAPT; snapshot offered under CC BY-SA 4.0. Notices: https://github.com/OpenVAPT/openvapt/blob/main/THIRD_PARTY_NOTICES.md"}, {Name: "CISA KEV", URL: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", Licence: "CC0 1.0 (https://www.cisa.gov/sites/default/files/licenses/kev/license.txt)"}}}}
	for _, src := range []struct {
		prefix string
		vulndb.Source
	}{
		{"Red Hat:", vulndb.Source{Name: "Red Hat security data, through OSV", URL: "https://security.access.redhat.com/data/osv/", Licence: "CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/), by Red Hat, Inc.; changed: reduced to identifiers, ratings, package names and fixed versions"}},
		{"SUSE:", vulndb.Source{Name: "SUSE security data, through OSV", URL: "https://ftp.suse.com/pub/projects/security/osv/", Licence: "CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/), by SUSE LLC; changed: reduced to identifiers, package names and fixed versions, with ratings added from other publishers in this snapshot"}},
	} {
		if slices.ContainsFunc(ecos, func(x string) bool { return strings.HasPrefix(strings.ReplaceAll(x, "openSUSE:", "SUSE:"), src.prefix) }) {
			s.Header.Sources = append(s.Header.Sources, src.Source)
		}
	}
	kevPath, e := get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
	if e != nil {
		return s, e
	}
	kevData, e := os.ReadFile(kevPath) // #nosec G304 -- temporary file created by fetch
	_ = os.Remove(kevPath)
	if e != nil {
		return s, e
	}
	kev, e := parseKEV(kevData)
	if e != nil {
		return s, e
	}
	ratings := map[string]string{}
	seen := map[string]*vulndb.Advisory{}
	releases := map[string]vulndb.Release{}
	// One export at a time: each is streamed to a temporary file, read once for
	// every configured release in it, and removed before the next.
	byExport := map[string][]string{}
	var sorted []string
	for _, eco := range ecos {
		if eco = strings.TrimSpace(eco); eco != "" && !slices.Contains(sorted, eco) {
			sorted = append(sorted, eco)
			byExport[parentOf(eco)] = append(byExport[parentOf(eco)], eco)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(byExport)) {
		if e := buildExport(name, byExport[name], allow, kev, ratings, seen, releases, get); e != nil {
			return s, e
		}
	}
	// A configured ecosystem with no advisories means the feed or a rule here
	// changed; shipping it would look like clean coverage.
	found := map[string]bool{}
	for _, a := range seen {
		for _, x := range a.Affected {
			found[x.Ecosystem] = true
		}
	}
	for _, eco := range sorted {
		if !found[eco] {
			return s, fmt.Errorf("%s: no advisories kept, refusing an empty ecosystem", eco)
		}
	}
	for _, a := range seen {
		if a.Severity == "" {
			rateByCVE(a, ratings) // every export has been read by now
		}
		s.Advisories = append(s.Advisories, *a)
		for _, x := range a.Affected {
			s.Header.Counts.Affected += 1 + len(x.Also)
		}
	}
	sort.Slice(s.Advisories, func(i, j int) bool { return s.Advisories[i].ID < s.Advisories[j].ID })
	s.Header.Counts.Advisories = len(s.Advisories)
	s.Header.Releases = releases
	return s, nil
}

func parentOf(eco string) string {
	p, _, _ := strings.Cut(eco, ":")
	return p
}

// buildExport reads the export that holds the configured releases ecos. OSV
// also serves exports for single releases (Debian:12, Ubuntu:24.04:LTS), but
// stopped updating those in October 2024, so only the export named after the
// ecosystem without its release is used. Records are filtered by their own
// ecosystem, so releases never mix.
func buildExport(eco string, ecos []string, allow map[string]bool, kev map[string]vulndb.Exploited, ratings map[string]string, seen map[string]*vulndb.Advisory, releases map[string]vulndb.Release, get func(string) (string, error)) error {
	path, e := get("https://osv-vulnerabilities.storage.googleapis.com/" + url.PathEscape(eco) + "/all.zip")
	if e != nil {
		return e
	}
	defer func() { _ = os.Remove(path) }()
	zr, e := zip.OpenReader(path)
	if e != nil {
		return fmt.Errorf("%s: %w", eco, e)
	}
	defer zr.Close()
	var newest time.Time
	var records, failed int
	var total int64
	for _, file := range zr.File {
		if !strings.HasSuffix(file.Name, ".json") {
			continue
		}
		records++
		if records > maxEntries {
			return fmt.Errorf("%s: more than %d records", eco, maxEntries)
		}
		if file.UncompressedSize64 > maxEntry {
			return fmt.Errorf("%s: %s is %d bytes, over the %d byte record limit", eco, file.Name, file.UncompressedSize64, maxEntry)
		}
		r, e := file.Open()
		if e != nil {
			return e
		}
		data, e := io.ReadAll(io.LimitReader(r, maxEntry+1))
		if ce := r.Close(); e == nil {
			e = ce
		}
		if e != nil {
			return fmt.Errorf("%s: %s: %w", eco, file.Name, e)
		}
		if len(data) > maxEntry {
			return fmt.Errorf("%s: %s is over the %d byte record limit", eco, file.Name, maxEntry)
		}
		if total += int64(len(data)); total > maxUncompressed {
			return fmt.Errorf("%s: more than %d uncompressed bytes", eco, int64(maxUncompressed))
		}
		var raw osvRecord
		if json.Unmarshal(data, &raw) != nil || raw.ID == "" {
			failed++
			continue
		}
		noteRating(raw, ratings)
		if t, e := time.Parse(time.RFC3339, raw.Modified); e == nil && t.After(newest) && t.Before(time.Now().Add(24*time.Hour)) { // a wrong future date must not hide a stopped feed
			newest = t
		}
		for _, x := range ecos {
			if add(raw, x, allow, kev, seen) {
				noteRelease(releases, x, raw)
			}
		}
	}
	if failed > 0 {
		fmt.Fprintf(os.Stderr, "vulndbgen: %s: %d of %d records failed to parse\n", eco, failed, records)
	}
	if records > 0 && float64(failed)/float64(records) > maxParseFailures {
		return fmt.Errorf("%s: %d of %d records failed to parse, over the %.0f%% limit", eco, failed, records, maxParseFailures*100)
	}
	if time.Since(newest) > maxFeedAge {
		return fmt.Errorf("%s: the newest record changed on %s, refusing a feed that has stopped", eco, newest.Format("2006-01-02"))
	}
	return nil
}

var moduleStream = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*:[A-Za-z0-9][A-Za-z0-9.+_-]*$`)

// streams reads the module streams from an erratum summary such as
// "Important: nodejs:14 and php:7.4 security update" or "Red Hat Security
// Advisory: nodejs:14 security update". A word with a colon that
// is not plainly a stream gives no streams, so the erratum applies to every
// stream: a wider match is better than hiding a finding.
func streams(r osvRecord) []string {
	if !strings.HasPrefix(r.ID, "ALSA-") && !strings.HasPrefix(r.ID, "RLSA-") && !strings.HasPrefix(r.ID, "RH") {
		return nil
	}
	_, rest, ok := strings.Cut(r.Summary, ": ")
	if !ok {
		return nil
	}
	var out []string
	for _, w := range strings.FieldsFunc(rest, func(c rune) bool { return c == ' ' || c == ',' || c == ';' }) {
		if !strings.Contains(w, ":") {
			continue
		}
		if !moduleStream.MatchString(w) {
			return nil
		}
		out = append(out, w)
	}
	return out
}

func osEcosystem(eco string) bool {
	switch parentOf(eco) {
	case "Debian", "Ubuntu", "AlmaLinux", "Rocky Linux", "Alpine", "Red Hat", "SUSE", "openSUSE":
		return true
	}
	return false
}

// byBinary names the feeds that list binary packages with their own fix.
func byBinary(eco string) bool {
	switch parentOf(eco) {
	case "Red Hat", "SUSE", "openSUSE":
		return true
	}
	return false
}

// keepsUnrated reports whether a distribution's advisory stays in without a
// rating: SUSE publishes none at all, Debian none for its DSA and DLA notices,
// and dropping them would look like a clean result. An erratum that names no
// CVE is kept only where every record is a security notice, because AlmaLinux
// also publishes plain bug fixes.
func keepsUnrated(r osvRecord, eco string) bool {
	return byBinary(eco) || osEcosystem(eco) && (len(cves(r)) > 0 || strings.HasPrefix(r.ID, "DSA-") || strings.HasPrefix(r.ID, "DLA-"))
}

// unimportant reports whether Debian calls the flaw unimportant in every
// release it lists, which it uses for flaws with no real effect on its
// packages, whatever score the CVE has.
func unimportant(r osvRecord) bool {
	listed := false
	for _, a := range r.Affected {
		if strings.HasPrefix(a.Package.Ecosystem, "Debian:") {
			if a.Specific.Urgency != "unimportant" {
				return false
			}
			listed = true
		}
	}
	return listed
}

const (
	redHatMain = "Red Hat:enterprise_linux:"
	suseMain   = "SUSE:Linux Enterprise "
	suseMicro  = "SUSE:Linux Micro "
)

// suseOther lists SUSE Linux Enterprise products that carry a service pack
// number but are not that service pack's normal packages.
var suseOther = []string{"Installer Updates", "High Performance Computing", "Micro", "Point of Sale",
	"Module for Confidential Computing Technical Preview", "Server for NVIDIA", "Server for Raspberry Pi"}

// ubuntuPro opens the names under which Ubuntu files the flaws of a release
// whose fix comes through Ubuntu Pro. Most packages of a release are filed only
// there, so without them a vulnerable package would look clean. The FIPS and
// Realtime archives of Ubuntu Pro have version lines of their own and stay out.
const ubuntuPro = "Ubuntu:Pro:"

func isPro(name string) bool { return strings.HasPrefix(name, ubuntuPro) }

// inRelease reports whether records of the OSV ecosystem name belong to the
// configured release. Red Hat and SUSE name one ecosystem per repository or
// product module; a host does not record which it uses, and the repositories
// of one release share one version line, so they are folded into one release.
// A repository not known here is folded in, never silently dropped. Extended
// support products (rhel_eus, rhel_aus and similar, SUSE ESPOS and BCL) and
// other products have their own version lines or packages and stay out.
func inRelease(name, release string) bool {
	if name == release {
		return true
	}
	switch {
	case strings.HasPrefix(release, redHatMain): // 9::baseos; Red Hat Enterprise Linux 10 has 10.1
		rest, ok := strings.CutPrefix(name, release)
		return ok && (rest[0] == '.' || strings.HasPrefix(rest, "::")) && !strings.HasSuffix(rest, "::fastdatapath")
	case strings.HasPrefix(release, "Ubuntu:"):
		return isPro(name) && strings.TrimPrefix(name, ubuntuPro) == strings.TrimPrefix(release, "Ubuntu:")
	case strings.HasPrefix(release, "openSUSE:Leap "):
		return name == release+" NonFree"
	case strings.HasPrefix(release, suseMicro):
		return name == "SUSE:Linux Micro Extras "+strings.TrimPrefix(release, suseMicro)
	case strings.HasPrefix(release, suseMain) && strings.HasPrefix(name, "SUSE:"):
		version := strings.TrimPrefix(release, suseMain) // 15 SP6
		product, ok := strings.CutSuffix(strings.TrimSuffix(strings.TrimPrefix(name, "SUSE:"), "-LTSS"), " "+version)
		if major, _, sp := strings.Cut(version, " "); !ok && sp && major == "12" {
			// The modules of release 12 serve every service pack.
			product, ok = strings.CutSuffix(strings.TrimPrefix(name, "SUSE:"), " 12")
			ok = ok && (product == "Package Hub" || strings.HasPrefix(product, "Linux Enterprise Module for "))
		}
		if !ok {
			return false
		}
		if product == "Package Hub" || product == "Real Time Module" {
			return true
		}
		product, ok = strings.CutPrefix(product, "Linux Enterprise ")
		return ok && !slices.Contains(suseOther, product)
	}
	return false
}

// binaryRows turns the affected entries of a Red Hat or SUSE record into rows
// by binary package, one per fixed version. Red Hat lists binary packages
// directly; SUSE lists the source package and gives the binaries beside it.
// Debug symbol packages hold no code that runs and are left out.
func binaryRows(raw osvRecord, eco string, allow map[string]bool) []vulndb.Affected {
	var rows []vulndb.Affected
	at := map[string]int{}       // fixed version to its row
	have := map[[2]string]bool{} // fixed version and package
	put := func(name, fixed string, ranges []vulndb.Range) {
		if allow != nil && !allow[name] || strings.HasSuffix(name, "-debuginfo") || strings.HasSuffix(name, "-debugsource") {
			return
		}
		if have[[2]string{fixed, name}] {
			return
		}
		have[[2]string{fixed, name}] = true
		if i, ok := at[fixed]; ok {
			rows[i].Also = append(rows[i].Also, name)
			return
		}
		at[fixed] = len(rows)
		rows = append(rows, vulndb.Affected{Ecosystem: eco, Package: name, Ranges: ranges})
	}
	for _, a := range raw.Affected {
		if !inRelease(a.Package.Ecosystem, eco) {
			continue
		}
		binaries := map[string]string{}
		for _, m := range a.Specific.Binaries {
			for n, v := range m {
				binaries[n] = v
			}
		}
		// The usual shape is "every version below the fix". Anything else keeps
		// the ranges as published, for each package named.
		fixed := ""
		if len(a.Ranges) == 1 && a.Ranges[0].Type == "ECOSYSTEM" && len(a.Ranges[0].Events) == 2 && a.Ranges[0].Events[0].Introduced == "0" {
			fixed = a.Ranges[0].Events[1].Fixed
		}
		if fixed == "" {
			b, _ := json.Marshal(a.Ranges)
			put(a.Package.Name, string(b), a.Ranges)
			for _, n := range slices.Sorted(maps.Keys(binaries)) {
				put(n, string(b), a.Ranges)
			}
			continue
		}
		if len(binaries) == 0 {
			put(a.Package.Name, fixed, a.Ranges)
		}
		for _, n := range slices.Sorted(maps.Keys(binaries)) {
			v := binaries[n]
			put(n, v, []vulndb.Range{{Type: "ECOSYSTEM", Events: []vulndb.Event{{Introduced: "0"}, {Fixed: v}}}})
		}
	}
	return rows
}

// noteRelease records how current a distribution release is: the publication
// date of its newest advisory, and whether Debian still gives it records for
// single CVEs besides its notices.
func noteRelease(releases map[string]vulndb.Release, eco string, raw osvRecord) {
	if !osEcosystem(eco) {
		return
	}
	r, ok := releases[eco]
	if !ok {
		r.NoticesOnly = strings.HasPrefix(eco, "Debian:")
	}
	if strings.HasPrefix(raw.ID, "DEBIAN-CVE-") {
		r.NoticesOnly = false
	}
	if t, e := time.Parse(time.RFC3339, raw.Published); e == nil && t.Before(time.Now().Add(24*time.Hour)) {
		r.Newest = max(r.Newest, t.UTC().Format("2006-01-02"))
	}
	releases[eco] = r
}

// add keeps the parts of a record that affect ecosystem eco, and reports
// whether there were any.
func add(raw osvRecord, eco string, allow map[string]bool, kev map[string]vulndb.Exploited, seen map[string]*vulndb.Advisory) bool {
	if raw.Withdrawn != "" || strings.HasPrefix(raw.ID, "LSN-") {
		return false // a live patch notice of Ubuntu: it gives no package version, and each flaw has its own record
	}
	entries := exploited(raw, kev)
	sev, score, vector := rate(raw)
	if sev == "" && len(entries) == 0 && !keepsUnrated(raw, eco) {
		return false
	}
	if len(entries) == 0 && unimportant(raw) {
		sev = "low"
	}
	var affected []vulndb.Affected
	at := map[string]int{} // ranges to their row
	if byBinary(eco) {
		affected = binaryRows(raw, eco, allow)
		raw.Affected = nil
	}
	for _, a := range raw.Affected {
		name := a.Package.Name
		if eco == "PyPI" {
			name = vulndb.PyPIName(name) // lockfiles and advisories spell names differently
		}
		if (allow == nil || allow[a.Package.Name] || allow[name]) && inRelease(a.Package.Ecosystem, eco) {
			pro := isPro(a.Package.Ecosystem)
			versions := a.Versions
			if osEcosystem(eco) && slices.ContainsFunc(a.Ranges, func(r vulndb.Range) bool { return r.Type == "ECOSYSTEM" || r.Type == "SEMVER" }) {
				versions = nil // distribution feeds repeat every version the ranges already cover
			}
			// Packages with the same ranges share a row: Ubuntu lists dozens of
			// kernel packages for each kernel flaw.
			if len(versions) == 0 {
				key, _ := json.Marshal(a.Ranges)
				if pro {
					key = append(key, " pro"...)
				}
				if i, ok := at[string(key)]; ok {
					if x := &affected[i]; x.Package != name && !slices.Contains(x.Also, name) {
						x.Also = append(x.Also, name)
					}
					continue
				}
				at[string(key)] = len(affected)
			}
			affected = append(affected, vulndb.Affected{Ecosystem: eco, Package: name, Ranges: a.Ranges, Versions: versions, Pro: pro})
		}
	}
	if len(affected) == 0 {
		return false
	}
	if old := seen[raw.ID]; old != nil {
		old.Affected = append(old.Affected, affected...)
		return true
	}
	var aliases []string
	names := slices.Concat(raw.Aliases, raw.Upstream) // AlmaLinux and Rocky name their CVEs only in Upstream
	for _, u := range names {
		// DSA and DLA name each flaw twice: CVE-2025-1 and DEBIAN-CVE-2025-1.
		if i := strings.Index(u, "-CVE-"); i > 0 && slices.Contains(names, u[i+1:]) || slices.Contains(aliases, u) {
			continue
		}
		aliases = append(aliases, u)
	}
	// Text fields stay out: scans print only ids and severity, and a smaller
	// snapshot keeps the binary and its memory use within reach of small servers.
	seen[raw.ID] = &vulndb.Advisory{ID: raw.ID, Aliases: aliases, Severity: sev, CVSSScore: score, CVSSVector: vector, KEV: len(entries) > 0, Exploited: entries, Affected: affected, Streams: streams(raw)}
	return true
}

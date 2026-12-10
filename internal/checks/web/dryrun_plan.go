package web

import "github.com/openvapt/openvapt/internal/sys"

// conditionalOps lists the operations in this package that run only when
// something read earlier allows them. A dry run reads nothing and never
// reaches them, so it prints this list instead. A test compares the list
// with the paths in the source and with what the checks do on the labs.
var conditionalOps = []sys.Planned{
	{Kind: "glob", When: "an nginx server block serves only a packaged default folder and has no rule denying dot paths; names only, no file is opened", What: []string{
		"/var/www/html/.*", "/usr/share/nginx/html/.*",
	}},
	{Kind: "read", When: "an nginx or Apache configuration file includes exactly this path (the TLS options file certbot writes, the module files of the RHEL nginx package); no other include under /etc/letsencrypt is followed", What: []string{
		"/etc/letsencrypt/options-ssl-nginx.conf", "/etc/letsencrypt/options-ssl-apache.conf", "/usr/share/nginx/modules/*.conf",
	}},
	{Kind: "read", When: "a PHP-FPM pool file is found", What: []string{
		"/etc/php/*/fpm/php.ini", "/usr/local/etc/php/php.ini", "/etc/php.ini", "/etc/php*/php.ini",
	}},
}

// sitePaths is every path a scan requests from a local site with GET,
// besides baselinePath. Which of them one site receives depends on what the
// site is: many are asked only of a site that looks like the software the
// path belongs to. A test fails when a check requests a path on the labs
// that is not here.
var sitePaths = []string{
	"/", "/.DS_Store", "/.bzr/README", "/.env", "/.env.production", "/.git/HEAD", "/.git/config", "/.hg/requires",
	"/.hg/store/", "/.hg/store/00changelog.i", "/.htpasswd", "/.svn/entries", "/.svn/wc.db",
	"/.well-known/security.txt", "/?author=1", "/CHANGELOG.txt", "/Gemfile.lock", "/_profiler/", "/actuator/env",
	"/adminer.php", "/administrator/manifests/files/joomla.xml", "/backup.tar.gz", "/backup.zip", "/backup/",
	"/composer.json", "/composer.lock", "/config.php.bak", "/core/CHANGELOG.txt", "/database.sql", "/db.sql",
	"/debug.log", "/debug/pprof/", "/dump.sql", "/error_log", "/files/", "/images/", "/info.php",
	"/logs/error.log", "/metrics", "/nginx_status", "/package-lock.json", "/package.json", "/phpMyAdmin/",
	"/php_info.php", "/phpinfo.php", "/phpmyadmin/", "/pma/", "/readme.html", "/server-info", "/server-status",
	"/site.zip", "/storage/logs/laravel.log", "/test.php", "/uploads/", "/wp-config.php.bak",
	"/wp-content/debug.log", "/wp-content/uploads/", "/wp-cron.php", "/wp-json/wp/v2/users", "/xmlrpc.php",
	"/yarn.lock",
}

// PlanConditional tells a dry run about conditionalOps and about the
// requests each local site can receive. <site> stands for each site name
// found in the local web server configuration.
func PlanConditional(s sys.System) {
	sys.PlanAll(s, conditionalOps)
	const when = "a site is found in the local web server configuration"
	for _, p := range append([]string{baselinePath}, sitePaths...) {
		sys.Plan(s, "http", "GET 127.0.0.1"+p+" (Host: <site>)", when)
	}
	for p := range headOnlyPaths {
		sys.Plan(s, "http", "HEAD 127.0.0.1"+p+" (Host: <site>, headers only, no body)", when)
	}
	sys.Plan(s, "http", "GET 127.0.0.1/ (Host: <site>, Origin: "+sys.ProbeOrigin+")", when)
}

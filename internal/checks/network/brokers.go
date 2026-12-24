package network

import (
	"context"
	"regexp"
	"strings"

	"github.com/openvapt/openvapt/internal/check"
	"github.com/openvapt/openvapt/internal/sys"
)

// NET-MQ-001: message brokers (Mosquitto, Kafka, NATS, RabbitMQ) that accept
// clients from the network without authentication, read from their
// configuration files. Detection only: no broker connection is made.

// mosquittoEvaluate fails when anonymous clients are allowed and a listener
// is bound beyond loopback. Mosquitto 2 with no listener line listens on
// loopback only.
func mosquittoEvaluate(files []confText) (bad, notes []string) {
	anon := ""
	var open []string
	legacyPort, legacyBind := false, ""
	for _, f := range files {
		for _, line := range stripHash(f.Text) {
			fl := strings.Fields(line)
			switch strings.ToLower(fl[0]) {
			case "allow_anonymous":
				if len(fl) > 1 && strings.EqualFold(fl[1], "true") {
					anon = f.Path + ": " + line
				}
			case "listener":
				// listener port [bind address, host or unix socket path].
				// Port 0 with a path is a Unix socket, not a network port.
				unixSocket := len(fl) >= 3 && fl[1] == "0" && strings.HasPrefix(fl[2], "/")
				if !unixSocket && (len(fl) < 3 || !loopbackHost(fl[2])) {
					open = append(open, f.Path+": "+line)
				}
			case "port":
				legacyPort = true
			case "bind_address":
				if len(fl) > 1 {
					legacyBind = fl[1]
				}
			}
		}
	}
	if legacyPort && !loopbackHost(legacyBind) {
		open = append(open, "port is set with no loopback bind_address")
	}
	switch {
	case anon != "" && len(open) > 0:
		bad = append(append(bad, anon), open...)
	case anon != "":
		notes = append(notes, "allow_anonymous is true, but every listener is loopback only")
	default:
		notes = append(notes, "anonymous clients are not allowed")
	}
	return bad, notes
}

// kafkaEvaluate fails on a listener whose security protocol is PLAINTEXT
// (no authentication, no encryption) on a non-loopback address. With no
// listeners line Kafka opens PLAINTEXT on every interface.
func kafkaEvaluate(files []confText) (bad, notes []string) {
	for _, f := range files {
		props := map[string]string{}
		for _, line := range stripHash(f.Text) {
			if k, v, ok := strings.Cut(line, "="); ok {
				props[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
		proto := map[string]string{}
		for _, m := range listTokens(props["listener.security.protocol.map"]) {
			if name, p, ok := strings.Cut(m, ":"); ok {
				proto[strings.ToUpper(name)] = strings.ToUpper(p)
			}
		}
		listeners, set := props["listeners"]
		if !set {
			bad = append(bad, f.Path+": listeners is not set, so Kafka opens a PLAINTEXT listener on every interface (port 9092)")
			continue
		}
		for _, l := range listTokens(listeners) {
			name, _, _ := strings.Cut(l, "://")
			name = strings.ToUpper(name)
			p := proto[name]
			if p == "" {
				p = name
			}
			if p == "PLAINTEXT" && !loopbackHost(hostOf(l)) {
				bad = append(bad, f.Path+": listener "+l+" uses PLAINTEXT on a non-loopback address")
			}
		}
	}
	return bad, notes
}

var natsSlashComment = regexp.MustCompile(`(?m)(^|\s)//`)
var natsTopKey = regexp.MustCompile(`^"?([A-Za-z_]+)"?\s*[:=]?\s*(.*)$`)

// natsEvaluate fails when the server has no authorization, accounts or
// operator configuration and listens beyond loopback (the default host is
// 0.0.0.0). Only top-level keys are read: clusters, leaf nodes and the
// monitoring port have their own listeners.
func natsEvaluate(files []confText) (bad, notes []string) {
	for _, f := range files {
		depth := 0
		auth, host := false, ""
		for _, line := range stripHash(natsSlashComment.ReplaceAllString(f.Text, "$1#")) {
			if depth == 0 {
				if m := natsTopKey.FindStringSubmatch(line); m != nil {
					val := strings.Trim(strings.TrimSpace(strings.TrimRight(m[2], ",")), `"'`)
					switch strings.ToLower(m[1]) {
					case "authorization", "accounts", "operator", "resolver":
						auth = true
					case "listen":
						host = hostOf(val)
						if strings.Trim(val, "0123456789") == "" {
							host = "" // only a port
						}
					case "host", "net":
						host = val
					}
				}
			}
			depth += strings.Count(line, "{") - strings.Count(line, "}")
		}
		switch {
		case auth:
			notes = append(notes, f.Path+": authorization, accounts or an operator is configured")
		case loopbackHost(host):
			notes = append(notes, f.Path+": no authorization, but the client listener is loopback only")
		default:
			shown := host
			if shown == "" {
				shown = "0.0.0.0 (the default)"
			}
			bad = append(bad, f.Path+": no authorization, accounts or operator block, and clients are accepted on "+shown)
		}
	}
	return bad, notes
}

var rabbitLoopbackNone = regexp.MustCompile(`(?m)^\s*loopback_users\s*=\s*none\s*$`)
var rabbitGuestRemote = regexp.MustCompile(`(?m)^\s*loopback_users\.guest\s*=\s*false\s*$`)
var rabbitClassicEmpty = regexp.MustCompile(`\{\s*loopback_users\s*,\s*\[\s*\]\s*\}`)

// rabbitEvaluate fails when the built-in guest account, whose password is
// publicly known, is allowed to log in from other machines.
func rabbitEvaluate(files []confText) (bad, notes []string) {
	for _, f := range files {
		text := strings.Join(stripHash(strings.ReplaceAll(f.Text, "%", "#")), "\n")
		switch {
		case rabbitLoopbackNone.MatchString(text):
			bad = append(bad, f.Path+": loopback_users = none lets the guest account log in from the network")
		case rabbitGuestRemote.MatchString(text):
			bad = append(bad, f.Path+": loopback_users.guest = false lets the guest account log in from the network")
		case rabbitClassicEmpty.MatchString(text):
			bad = append(bad, f.Path+": {loopback_users, []} lets the guest account log in from the network")
		}
	}
	if len(bad) == 0 {
		notes = append(notes, "the guest account stays limited to loopback")
	}
	return bad, notes
}

func init() {
	brokers := []struct {
		name     string
		patterns []string
		eval     func([]confText) (bad, notes []string)
	}{
		{"Mosquitto", []string{"/etc/mosquitto/mosquitto.conf", "/etc/mosquitto/conf.d/*.conf"}, mosquittoEvaluate},
		{"Kafka", []string{"/etc/kafka/server.properties", "/opt/kafka/config/server.properties", "/opt/kafka/config/kraft/server.properties"}, kafkaEvaluate},
		{"NATS", []string{"/etc/nats/nats-server.conf", "/etc/nats-server.conf"}, natsEvaluate},
		{"RabbitMQ", []string{"/etc/rabbitmq/rabbitmq.conf", "/etc/rabbitmq/rabbitmq.config"}, rabbitEvaluate},
	}
	check.Register(&check.Check{
		ID:        "NET-MQ-001",
		Title:     "Message Broker Accepts Unauthenticated Network Clients",
		Domain:    check.DomainNetwork,
		Severity:  check.High,
		Category:  check.CatData,
		Effort:    check.EffortMedium,
		CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
		Summary:   "Mosquitto, Kafka, NATS or RabbitMQ is configured to accept clients from the network without authentication.",
		Rationale: "A message broker carries the data and commands that applications send each other. Anyone who can connect without a login can read every message, publish forged ones and fill the queues. RabbitMQ's guest account has a publicly known password, which is why it is limited to loopback unless that limit is removed.",
		Detection: "Reads the broker configuration files. Mosquitto fails when allow_anonymous is true and a listener is not bound to loopback. Kafka fails on a PLAINTEXT listener on a non-loopback address, including the default when listeners is not set. NATS fails when there is no authorization, accounts or operator block and the client listener is not loopback. RabbitMQ fails on loopback_users = none or loopback_users.guest = false. One result is given per broker found. No connection is made.",
		Fix:       "Mosquitto: allow_anonymous false with a password_file or a plugin, and TLS on network listeners. Kafka: use SASL_SSL or SSL listeners with ACLs, or bind PLAINTEXT to 127.0.0.1. NATS: add an authorization block or accounts. RabbitMQ: remove the loopback_users change and create named users with strong passwords.",
		Verify:    "From another machine, an anonymous client (mosquitto_sub, kafka-topics, nats sub, or a guest login to RabbitMQ) is refused.",
		Refs: []check.Ref{
			{Title: "mosquitto.conf(5), allow_anonymous and listener", URL: "https://mosquitto.org/man/mosquitto-conf-5.html"},
			{Title: "Apache Kafka Documentation, Security", URL: "https://kafka.apache.org/44/security/"},
			{Title: "NATS Documentation, Authentication", URL: "https://docs.nats.io/running-a-nats-service/configuration/securing_nats/auth_intro"},
			{Title: "RabbitMQ Documentation, Authentication, Authorisation, Access Control", URL: "https://www.rabbitmq.com/docs/access-control"},
		},
		Standards: check.Standards{CWE: []string{"CWE-306", "CWE-1392"}, OWASP: []string{"A07:2025", "A02:2025"}, NIST: []string{"IA-2", "AC-3", "SC-7"}, CISTopic: "Require authentication for message brokers"},
		Run: check.Careful(func(ctx context.Context, s sys.System) []check.Result {
			var res []check.Result
			for _, b := range brokers {
				files, complete := readTexts(ctx, s, b.patterns...)
				if len(files) == 0 {
					continue
				}
				target := textPaths(files)
				bad, notes := b.eval(files)
				switch {
				case len(bad) > 0:
					res = append(res, check.FailR(target, b.name+" accepts unauthenticated network clients", bad...))
				case !complete:
					res = append(res, check.IncompleteR(target, "Configuration input was truncated"))
				default:
					res = append(res, check.PassR(target, b.name+" does not accept unauthenticated network clients", notes...))
				}
			}
			if len(res) == 0 {
				return []check.Result{check.SkipR("message brokers", "No Mosquitto, Kafka, NATS or RabbitMQ configuration was found")}
			}
			return res
		}),
	})
}

package sys

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"strings"
	"time"

	"github.com/openvapt/openvapt/internal/scope"
)

// STARTTLS on the local mail ports. What is sent is fixed here: EHLO (SMTP
// only), STARTTLS or STLS, and a TLS handshake. There is no way to log in, to
// name a mailbox or to send mail, and the connection is closed after the
// handshake.

// MailTLS is what one STARTTLS attempt showed.
type MailTLS struct {
	TLSInfo // the handshake; Version is 0 when there was none
	// Login says what the service told about logging in before TLS starts.
	Login MailLogin
}

// MailLogin is the login state of a mail session that has no TLS yet.
type MailLogin int

// Login states. An IMAP greeting may leave its capabilities out.
const (
	LoginUnknown MailLogin = iota
	LoginOffered
	LoginRefused
)

var (
	// ErrNoHandshake is wrapped by every StartTLS error from before the
	// handshake: such an error says nothing about TLS versions or suites.
	ErrNoHandshake = errors.New("no TLS handshake was reached")
	// ErrNoStartTLS means that the service answered by the rules of its
	// protocol and does not offer TLS. The Login state is filled in then.
	ErrNoStartTLS = fmt.Errorf("%w: the service does not offer STARTTLS", ErrNoHandshake)
)

// Limits on what a mail service may answer before TLS starts. RFC 5321 allows
// SMTP reply lines of 512 bytes; the others are far above ordinary answers.
const (
	mailMaxLine  = 2 << 10
	mailMaxLines = 100
	mailTimeout  = 15 * time.Second
)

// MailProtocol names the protocol spoken on a mail port that may start TLS,
// or "" for any other port. Ports 465, 993 and 995 use TLS from the start.
func MailProtocol(port string) string {
	return map[string]string{"25": "smtp", "587": "smtp", "143": "imap", "110": "pop3"}[port]
}

func (l *Live) StartTLS(ctx context.Context, port, serverName string, minV, maxV uint16, cipherSuites []uint16) (MailTLS, error) {
	proto := MailProtocol(port)
	if proto == "" {
		return MailTLS{}, ErrBadRequest
	}
	return startTLS(ctx, port, proto, serverName, minV, maxV, cipherSuites)
}

func startTLS(ctx context.Context, port, proto, serverName string, minV, maxV uint16, cipherSuites []uint16) (MailTLS, error) {
	d := scope.Dialer{Timeout: 5 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", "127.0.0.1:"+port)
	if err != nil {
		return MailTLS{}, fmt.Errorf("%w: %w", ErrNoHandshake, err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(mailTimeout))
	defer context.AfterFunc(ctx, func() { _ = raw.Close() })()
	out := MailTLS{}
	if out.Login, err = askTLS(raw, proto); err != nil {
		if !errors.Is(err, ErrNoHandshake) {
			err = fmt.Errorf("%w: %w", ErrNoHandshake, err)
		}
		return out, err
	}
	// The handshake reads from the connection itself. Anything the service, or
	// someone on the way, sent in clear text after its last answer stayed in
	// the reader of askTLS and is thrown away with it.
	if len(cipherSuites) == 0 && maxV < tls.VersionTLS12 {
		cipherSuites = LegacyProbeSuites() // as in TLS
	}
	out.TLSInfo, err = clientHandshake(ctx, raw, serverName, minV, maxV, cipherSuites, nil)
	var notTLS tls.RecordHeaderError
	if errors.As(err, &notTLS) {
		err = fmt.Errorf("%w: %w", ErrNoHandshake, err)
	}
	return out, err
}

// mailReader reads the answers of a mail service, line by line.
type mailReader struct {
	r     *bufio.Reader
	lines int
}

var errMailReply = errors.New("the service gave an answer that does not follow its protocol")

// line returns the next line without its line end.
func (m *mailReader) line() (string, error) {
	if m.lines++; m.lines > mailMaxLines {
		return "", errMailReply
	}
	b, err := m.r.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return "", errMailReply
	}
	if err != nil {
		return "", err
	}
	l, ok := strings.CutSuffix(string(b), "\r\n")
	if !ok || strings.ContainsAny(l, "\r\x00") {
		return "", errMailReply
	}
	return l, nil
}

// smtpReply reads one reply: lines of the form 250-text, and 250 text last.
func (m *mailReader) smtpReply() (code string, text []string, err error) {
	for {
		l, err := m.line()
		if err != nil {
			return "", nil, err
		}
		if len(l) == 3 {
			l += " "
		}
		if len(l) < 4 || l[0] < '2' || l[0] > '5' || !isDigit(l[1]) || !isDigit(l[2]) || l[3] != ' ' && l[3] != '-' || code != "" && l[:3] != code {
			return "", nil, errMailReply
		}
		code, text = l[:3], append(text, strings.ToUpper(strings.TrimSpace(l[4:])))
		if l[3] == ' ' {
			return code, text, nil
		}
	}
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

// askTLS reads the greeting and asks for TLS. A nil error means that the
// service is ready for the handshake.
func askTLS(conn net.Conn, proto string) (MailLogin, error) {
	m := &mailReader{r: bufio.NewReaderSize(conn, mailMaxLine)}
	send := func(cmd string) error {
		if m.r.Buffered() > 0 {
			return errMailReply // an answer to a question that was not asked
		}
		_, err := conn.Write([]byte(cmd + "\r\n"))
		return err
	}
	switch proto {
	case "smtp":
		return smtpAskTLS(m, send)
	case "imap":
		return imapAskTLS(m, send)
	case "pop3":
		return pop3AskTLS(m, send)
	}
	return LoginUnknown, ErrBadRequest
}

// smtpAskTLS follows RFC 3207.
func smtpAskTLS(m *mailReader, send func(string) error) (MailLogin, error) {
	code, _, err := m.smtpReply()
	if err != nil {
		return LoginUnknown, err
	}
	if code != "220" {
		return LoginUnknown, fmt.Errorf("the SMTP greeting was %s", code)
	}
	if err := send("EHLO [127.0.0.1]"); err != nil {
		return LoginUnknown, err
	}
	code, text, err := m.smtpReply()
	switch {
	case err != nil:
		return LoginUnknown, err
	case code == "500" || code == "502": // no extensions: no TLS and no login
		return LoginRefused, ErrNoStartTLS
	case code != "250":
		return LoginUnknown, fmt.Errorf("the answer to EHLO was %s", code)
	}
	login, offered := LoginRefused, false
	for _, t := range text[1:] { // the first line names the server
		word, _, _ := strings.Cut(t, " ")
		offered = offered || word == "STARTTLS"
		if word == "AUTH" || strings.HasPrefix(word, "AUTH=") { // the second is an old form
			login = LoginOffered
		}
	}
	if !offered {
		return login, ErrNoStartTLS
	}
	if err := send("STARTTLS"); err != nil {
		return login, err
	}
	if code, _, err = m.smtpReply(); err == nil && code != "220" {
		err = fmt.Errorf("STARTTLS is announced, but the answer to it was %s", code)
	}
	return login, err
}

// imapAskTLS follows RFC 9051, section 6.2.1. The capabilities are not asked
// for: many services put them into the greeting.
func imapAskTLS(m *mailReader, send func(string) error) (MailLogin, error) {
	l, err := m.line()
	if err != nil {
		return LoginUnknown, err
	}
	l = strings.ToUpper(l)
	login, announced := LoginUnknown, false
	switch {
	case strings.HasPrefix(l, "* PREAUTH "): // the session starts logged in
		login = LoginOffered
	case !strings.HasPrefix(l, "* OK "):
		return login, errors.New("the IMAP greeting was not OK")
	}
	if _, list, ok := strings.Cut(l, "[CAPABILITY "); ok && login == LoginUnknown {
		list, _, _ = strings.Cut(list, "]")
		login = LoginOffered
		for _, c := range strings.Fields(list) {
			announced = announced || c == "STARTTLS"
			if c == "LOGINDISABLED" {
				login = LoginRefused
			}
		}
	}
	if err := send("a1 STARTTLS"); err != nil {
		return login, err
	}
	for {
		l, err := m.line()
		if err != nil {
			return login, err
		}
		l = strings.ToUpper(l) + " "
		switch {
		case strings.HasPrefix(l, "* BYE "):
			return login, errors.New("the IMAP service ended the session")
		case strings.HasPrefix(l, "* "):
		case strings.HasPrefix(l, "A1 OK "):
			return login, nil
		case strings.HasPrefix(l, "A1 NO "), strings.HasPrefix(l, "A1 BAD "):
			if announced {
				return login, errors.New("STARTTLS is announced, but the service refused it")
			}
			return login, ErrNoStartTLS
		default:
			return login, errMailReply
		}
	}
}

// pop3AskTLS follows RFC 2595, section 4. A POP3 session has no use without a
// login, so a service that refuses STLS can only be used in clear text.
func pop3AskTLS(m *mailReader, send func(string) error) (MailLogin, error) {
	l, err := m.line()
	if err != nil {
		return LoginUnknown, err
	}
	if l != "+OK" && !strings.HasPrefix(l, "+OK ") {
		return LoginUnknown, errors.New("the POP3 greeting was not +OK")
	}
	if err := send("STLS"); err != nil {
		return LoginUnknown, err
	}
	l, err = m.line()
	switch {
	case err != nil:
		return LoginUnknown, err
	case l == "+OK" || strings.HasPrefix(l, "+OK "):
		return LoginUnknown, nil
	case strings.HasPrefix(l, "-ERR [SYS/"): // RFC 3206: a fault, not an answer
		return LoginUnknown, errors.New("the POP3 service reported a fault")
	case l == "-ERR" || strings.HasPrefix(l, "-ERR "):
		return LoginOffered, ErrNoStartTLS
	}
	return LoginUnknown, errMailReply
}

// StartTLS answers from StartTLSResp. A response without a TLS version stands
// for a service that does not offer STARTTLS, and an unknown version or suite
// of a service that is there for a refused handshake.
func (f *Fake) StartTLS(_ context.Context, port, sni string, minV, maxV uint16, suites []uint16) (MailTLS, error) {
	if MailProtocol(port) == "" {
		return MailTLS{}, ErrBadRequest
	}
	base, there := f.StartTLSResp[port+"/"+sni+"/1.3"]
	if !there {
		return MailTLS{}, fmt.Errorf("%w: %w", ErrNoHandshake, fs.ErrNotExist)
	}
	if base.Version == 0 {
		return base, ErrNoStartTLS
	}
	keys := []string{versionKey(maxV)}
	if len(suites) > 0 {
		keys = nil
		for _, id := range suites {
			keys = append(keys, fmt.Sprint(id))
		}
	}
	for _, k := range keys {
		if r, ok := f.StartTLSResp[port+"/"+sni+"/"+k]; ok {
			return r, nil
		}
	}
	return MailTLS{Login: base.Login}, errors.New("remote error: tls: handshake failure")
}

func (r *Recorder) StartTLS(_ context.Context, port, sni string, minV, maxV uint16, suites []uint16) (MailTLS, error) {
	if MailProtocol(port) == "" {
		r.log("DENY", fmt.Sprintf("starttls 127.0.0.1:%s (SNI %s)", port, sni))
		return MailTLS{}, ErrBadRequest
	}
	r.log("tls", fmt.Sprintf("STARTTLS 127.0.0.1:%s (SNI %s, versions %#x-%#x, cipher suites %v)", port, sni, minV, maxV, suites))
	return MailTLS{}, fmt.Errorf("%w: %w", ErrNoHandshake, fs.ErrNotExist)
}

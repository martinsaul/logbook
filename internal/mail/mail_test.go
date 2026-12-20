package mail

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
)

// fakeRelay is a minimal SMTP server: enough of RFC 5321 for net/smtp.
func fakeRelay(t *testing.T) (addr string, got chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got = make(chan string, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				say := func(s string) { c.Write([]byte(s + "\r\n")) }
				say("220 relay ESMTP")
				var tx strings.Builder
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					cmd := strings.ToUpper(strings.TrimSpace(line))
					switch {
					case strings.HasPrefix(cmd, "EHLO"):
						say("250-relay")
						say("250 8BITMIME")
					case strings.HasPrefix(cmd, "MAIL"), strings.HasPrefix(cmd, "RCPT"):
						tx.WriteString(strings.TrimSpace(line) + "\n")
						say("250 ok")
					case cmd == "DATA":
						say("354 go")
						for {
							l, err := r.ReadString('\n')
							if err != nil {
								return
							}
							if l == ".\r\n" {
								break
							}
							tx.WriteString(l)
						}
						got <- tx.String()
						say("250 queued")
					case cmd == "QUIT":
						say("221 bye")
						return
					default:
						say("250 ok")
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String(), got
}

func TestSMTPSend(t *testing.T) {
	addr, got := fakeRelay(t)
	s, err := NewSMTP(addr, "Logbook <logbook@example.com>")
	if err != nil {
		t.Fatal(err)
	}
	if !s.Probe(context.Background()) || !s.Available() {
		t.Fatal("probe failed")
	}
	err = s.Send(context.Background(), Message{To: "nora@example.com", Subject: "Hi\r\nBcc: evil@x.y",
		Text: "Line one\nLine two \u00e9", Headers: map[string]string{"List-Unsubscribe-Post": "List-Unsubscribe=One-Click"}})
	if err != nil {
		t.Fatal(err)
	}
	tx := <-got
	for _, want := range []string{"MAIL FROM:<logbook@example.com>", "RCPT TO:<nora@example.com>", "To: nora@example.com",
		"Subject: Hi Bcc: evil@x.y", "List-Unsubscribe-Post: List-Unsubscribe=One-Click", "Line one\r\nLine two =C3=A9"} {
		if !strings.Contains(tx, want) {
			t.Errorf("missing %q in\n%s", want, tx)
		}
	}
	if strings.Contains(tx, "\r\nBcc:") {
		t.Fatal("header injection through subject")
	}
}

func TestProbeDown(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	s, _ := NewSMTP(addr, "Logbook <logbook@example.com>")
	if s.Probe(context.Background()) || s.Available() {
		t.Fatal("closed port reported up")
	}
}

func TestBuildRejectsInjection(t *testing.T) {
	if _, err := Build("Logbook <l@example.com>", Message{To: "a@b.co\r\nBcc: c@d.e", Text: "x"}); err == nil {
		t.Fatal("CRLF in To accepted")
	}
	if _, err := Build("Logbook <l@example.com>", Message{To: "a@b.co", Headers: map[string]string{"X": "a\r\nB: c"}}); err == nil {
		t.Fatal("CRLF in header accepted")
	}
}

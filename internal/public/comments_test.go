package public

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/martinsaul/logbook/internal/ident"
	"github.com/martinsaul/logbook/internal/mail"
	"github.com/martinsaul/logbook/internal/store"
)

type env struct {
	t    *testing.T
	st   *store.Store
	srv  *Server
	h    http.Handler
	mail *mail.Fake
	now  time.Time
	dir  string
	post *store.Post
}

func newEnv(t *testing.T, opts ...func(*Config)) *env {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ck, _ := ident.NewCommenterKey(bytes.Repeat([]byte{1}, 32))
	sk, _ := ident.NewSubscriberKeys(bytes.Repeat([]byte{2}, 32))
	e := &env{t: t, st: st, mail: &mail.Fake{}, now: time.Now(), dir: dir}
	cfg := Config{Title: "Logbook", BaseURL: "https://blog.example", ImgDir: dir, TrustedProxies: testProxies,
		Secret: []byte("0123456789abcdef0123456789abcdef"), CommenterKey: ck, SubscriberKeys: sk, Mail: e.mail}
	for _, o := range opts {
		o(&cfg)
	}
	e.srv = New(cfg, st)
	e.srv.now = func() time.Time { return e.now }
	e.h = e.srv.Handler()
	ctx := context.Background()
	e.post = &store.Post{Title: "Hello", Body: "x", AuthorID: "gb", AuthorName: "Calm Otter"}
	st.Create(ctx, e.post)
	st.SetStatus(ctx, e.post.ID, store.StatusPublished, "", nil)
	return e
}

func (e *env) do(method, path string, form url.Values, ip string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	var req *http.Request
	if form != nil {
		req = httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	req.Header.Set("CF-Connecting-IP", ip)
	for _, c := range cookies {
		if c != nil {
			req.AddCookie(c)
		}
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

func (e *env) tok() string { return e.srv.formToken(e.post.ID, e.now.Add(-time.Minute)) }

func (e *env) commentPath() string { return "/p/" + e.post.Slug + "/comments" }

var verifyRe = regexp.MustCompile(`/comments/verify/([A-Za-z0-9_-]+)`)
var codeRe = regexp.MustCompile(`code: (\d{6})`)
var linkRe = regexp.MustCompile(`https://blog\.example(/comments/verify/[A-Za-z0-9_-]+\?k=[A-Za-z0-9_-]+)`)

// start runs Send -> email step and returns the verification id plus the
// code and magic link from the email.
func (e *env) start(body, email, ip string) (id, code, link string) {
	e.t.Helper()
	before := len(e.mail.Messages())
	rec := e.do("POST", e.commentPath(), url.Values{"t": {e.tok()}, "comment": {body}}, ip)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `name="email"`) || !strings.Contains(rec.Body.String(), "never made public") {
		e.t.Fatalf("step 1: %d\n%s", rec.Code, rec.Body)
	}
	rec = e.do("POST", e.commentPath(), url.Values{"t": {e.tok()}, "comment": {body}, "step": {"email"}, "email": {email}}, ip)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Check your email") {
		e.t.Fatalf("step 2: %d\n%s", rec.Code, rec.Body)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		e.t.Fatal("verify page must not be cached")
	}
	m := verifyRe.FindStringSubmatch(rec.Body.String())
	if m == nil {
		e.t.Fatalf("no verify form:\n%s", rec.Body)
	}
	id = m[1]
	if msgs := e.mail.Messages(); len(msgs) > before {
		last := msgs[len(msgs)-1]
		if c := codeRe.FindStringSubmatch(last.Subject); c != nil {
			code = c[1]
		}
		if l := linkRe.FindStringSubmatch(last.Text); l != nil {
			link = l[1]
		}
	}
	return id, code, link
}

func cookieFrom(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == commenterCookie {
			return c
		}
	}
	t.Fatalf("no commenter cookie; headers %v", rec.Header())
	return nil
}

func location(rec *httptest.ResponseRecorder) string { return rec.Header().Get("Location") }

// rawDB returns the database file bytes, WAL included.
func (e *env) rawDB() []byte {
	var all []byte
	for _, f := range []string{"t.db", "t.db-wal"} {
		b, _ := os.ReadFile(filepath.Join(e.dir, f))
		all = append(all, b...)
	}
	return all
}

func TestCommentFlowWithCode(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	id, code, _ := e.start("<script>alert(1)</script> nice post", "Nora@Example.com", "203.0.113.9")
	if code == "" {
		t.Fatal("no code emailed")
	}
	if to := e.mail.Last().To; to != "nora@example.com" {
		t.Fatalf("mailed %q", to)
	}
	if !bytes.Contains(e.rawDB(), []byte("nora@example.com")) {
		t.Fatal("expected the pending verification to hold the address (sanity check of rawDB)")
	}
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	rec := e.do("POST", "/comments/verify/"+id, url.Values{"code": {wrong}}, "203.0.113.9")
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "4 tries left") {
		t.Fatalf("wrong code: %d\n%s", rec.Code, rec.Body)
	}
	rec = e.do("POST", "/comments/verify/"+id, url.Values{"code": {code[:3] + " " + code[3:]}}, "203.0.113.9")
	if rec.Code != 303 || !strings.Contains(location(rec), "comment=pending") {
		t.Fatalf("right code: %d %s\n%s", rec.Code, location(rec), rec.Body)
	}
	c := cookieFrom(t, rec)
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.MaxAge < 364*24*3600 || c.Path != "/" {
		t.Fatalf("cookie attributes: %+v", c)
	}
	// Single use.
	if rec := e.do("POST", "/comments/verify/"+id, url.Values{"code": {code}}, "203.0.113.9"); rec.Code != 410 {
		t.Fatalf("code reuse: %d", rec.Code)
	}
	// The plain address is gone: nowhere in the database file.
	e.st.Purge(ctx, e.now) // the minutely janitor: checkpoints the WAL
	if bytes.Contains(e.rawDB(), []byte("nora@example.com")) {
		t.Fatal("plain address still in the database after verification")
	}

	pending, _ := e.st.Comments(ctx, 0, true)
	if len(pending) != 1 || pending[0].CommenterID == 0 || pending[0].NameTag == "" || pending[0].Approved {
		t.Fatalf("pending: %+v", pending)
	}
	if strings.Contains(e.do("GET", "/p/hello", nil, "1.1.1.1").Body.String(), "nice post") {
		t.Fatal("unapproved comment visible")
	}
	e.st.ApproveComment(ctx, pending[0].ID)
	body := e.do("GET", "/p/hello", nil, "1.1.1.1").Body.String()
	if !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt; nice post") || strings.Contains(body, "<script>alert") {
		t.Fatalf("approved comment not escaped/shown:\n%s", body)
	}
	if !strings.Contains(body, `<strong class="gen">`+pending[0].Name+`</strong><span class="disc">`+pending[0].NameTag+`</span>`) {
		t.Fatalf("generated name not styled apart:\n%s", body)
	}

	// Cookie reuse: the next comment needs no email.
	sent := len(e.mail.Messages())
	page := e.do("GET", "/p/hello", nil, "203.0.113.9", c)
	if !strings.Contains(page.Body.String(), "Commenting as") || page.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("identified page: %s\n%s", page.Header().Get("Cache-Control"), page.Body)
	}
	rec = e.do("POST", e.commentPath(), url.Values{"t": {e.tok()}, "comment": {"second"}}, "203.0.113.9", c)
	if rec.Code != 303 || !strings.Contains(location(rec), "comment=pending") || len(e.mail.Messages()) != sent {
		t.Fatalf("cookie reuse: %d %s", rec.Code, location(rec))
	}
	if pending, _ := e.st.Comments(ctx, 0, true); len(pending) != 1 || pending[0].Body != "second" {
		t.Fatalf("second comment: %+v", pending)
	}
}

func TestMagicLinkAndReverification(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	_, _, link := e.start("first", "nora@example.com", "203.0.113.9")
	if link == "" {
		t.Fatal("no magic link")
	}
	// GET (and a mail scanner's prefetch) only shows a button.
	for i := 0; i < 2; i++ {
		rec := e.do("GET", link, nil, "203.0.113.9")
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Post my comment") || !strings.Contains(rec.Body.String(), "first") {
			t.Fatalf("landing %d: %d\n%s", i, rec.Code, rec.Body)
		}
		if rec.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Fatal("magic-link page leaks its URL via Referer")
		}
	}
	u, _ := url.Parse(link)
	rec := e.do("POST", u.Path, url.Values{"k": {u.Query().Get("k")}}, "203.0.113.9")
	if rec.Code != 303 || !strings.Contains(location(rec), "comment=pending") {
		t.Fatalf("magic link: %d %s\n%s", rec.Code, location(rec), rec.Body)
	}
	cookieFrom(t, rec)
	if rec := e.do("POST", u.Path, url.Values{"k": {u.Query().Get("k")}}, "203.0.113.9"); rec.Code != 410 {
		t.Fatalf("link reuse: %d", rec.Code)
	}
	if rec := e.do("GET", link, nil, "203.0.113.9"); rec.Code != 410 {
		t.Fatalf("used link landing: %d", rec.Code)
	}

	// No cookie (new device): verify again with the same address, differently
	// cased: same identity.
	id, code, _ := e.start("second", "  NORA@example.COM ", "198.51.100.7")
	rec = e.do("POST", "/comments/verify/"+id, url.Values{"code": {code}}, "198.51.100.7")
	if rec.Code != 303 {
		t.Fatalf("reverify: %d", rec.Code)
	}
	cs, _ := e.st.Commenters(ctx)
	if len(cs) != 1 || cs[0].Comments != 2 {
		t.Fatalf("want one commenter with 2 comments, got %+v", cs)
	}
	// A different address is a different person.
	id, code, _ = e.start("third", "o.livia@example.com", "198.51.100.8")
	e.do("POST", "/comments/verify/"+id, url.Values{"code": {code}}, "198.51.100.8")
	if cs, _ := e.st.Commenters(ctx); len(cs) != 2 {
		t.Fatalf("want 2 commenters, got %d", len(cs))
	}
}

func TestCodeAttemptsAndExpiry(t *testing.T) {
	e := newEnv(t)
	id, code, _ := e.start("hi", "nora@example.com", "203.0.113.9")
	wrong := "999999"
	if code == wrong {
		wrong = "888888"
	}
	for i := 0; i < maxCodeTries; i++ {
		e.do("POST", "/comments/verify/"+id, url.Values{"code": {wrong}}, "203.0.113.9")
	}
	rec := e.do("POST", "/comments/verify/"+id, url.Values{"code": {code}}, "203.0.113.9")
	if rec.Code == 303 {
		t.Fatal("right code accepted after 5 wrong ones")
	}
	// Expiry: 10 minutes.
	id, code, _ = e.start("hi", "bob@example.com", "198.51.100.1")
	e.now = e.now.Add(codeTTL + time.Second)
	if rec := e.do("POST", "/comments/verify/"+id, url.Values{"code": {code}}, "198.51.100.1"); rec.Code != 410 {
		t.Fatalf("expired code: %d", rec.Code)
	}
}

// verified returns a cookie for a fresh commenter.
func (e *env) verified(email, ip string) *http.Cookie {
	e.t.Helper()
	id, code, _ := e.start("hello from "+email, email, ip)
	rec := e.do("POST", "/comments/verify/"+id, url.Values{"code": {code}}, ip)
	if rec.Code != 303 {
		e.t.Fatalf("verify %s: %d\n%s", email, rec.Code, rec.Body)
	}
	return cookieFrom(e.t, rec)
}

var meTokRe = regexp.MustCompile(`name="t" value="([^"]+)"`)

func (e *env) setName(c *http.Cookie, name string) *httptest.ResponseRecorder {
	e.t.Helper()
	page := e.do("GET", "/me", nil, "1.1.1.1", c)
	m := meTokRe.FindStringSubmatch(page.Body.String())
	if m == nil {
		e.t.Fatalf("no /me form:\n%s", page.Body)
	}
	return e.do("POST", "/me/username", url.Values{"t": {m[1]}, "username": {name}}, "1.1.1.1", c)
}

func TestCustomUsernames(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	nora := e.verified("nora@example.com", "203.0.113.1")
	bob := e.verified("bob@example.com", "203.0.113.2")
	pending, _ := e.st.Comments(ctx, 0, true)
	for _, c := range pending {
		e.st.ApproveComment(ctx, c.ID)
	}

	if rec := e.setName(nora, "Nora"); rec.Code != 303 || !strings.Contains(location(rec), "done=saved") {
		t.Fatalf("set name: %d %s\n%s", rec.Code, location(rec), rec.Body)
	}
	// Old comments show the current name, plainly (no discriminator).
	body := e.do("GET", "/p/hello", nil, "1.1.1.1").Body.String()
	if !strings.Contains(body, "<strong>Nora</strong>") {
		t.Fatalf("custom name not shown on old comment:\n%s", body)
	}
	bad := map[string]string{
		"nora":             "taken",
		"N0RA":             "taken",
		"n.ora":            "taken",
		"bob smith":        "no spaces",
		"bob\u00a0smith":   "no spaces",
		"bob\u3164":        "no spaces",
		"bob#1234":         "no spaces",
		"0wner":            "reserved",
		"admin":            "reserved",
		"CalmOtter":        "reserved", // a post author
		"cool_monkey3232":  "generated",
		"ab":               "3 to 30",
		"-bob":             "Start and end",
		"bob\u202egnp.exe": "no spaces",
	}
	for name, want := range bad {
		rec := e.setName(bob, name)
		if rec.Code != 400 || !strings.Contains(rec.Body.String(), want) {
			t.Errorf("%q: %d, want %q in\n%s", name, rec.Code, want, rec.Body)
		}
	}
	if rec := e.setName(bob, "Bob_the-2nd"); rec.Code != 303 {
		t.Fatalf("valid name refused: %d\n%s", rec.Code, rec.Body)
	}
	// Changeable any time, and freeing a name lets someone else take it.
	if rec := e.setName(nora, ""); !strings.Contains(location(rec), "done=cleared") {
		t.Fatalf("clear: %s", location(rec))
	}
	if rec := e.setName(bob, "nora"); rec.Code != 303 {
		t.Fatalf("freed name not available: %d\n%s", rec.Code, rec.Body)
	}
	// Forged form token: no change.
	rec := e.do("POST", "/me/username", url.Values{"t": {"forged"}, "username": {"Mallory"}}, "1.1.1.1", bob)
	if rec.Code != 303 {
		t.Fatalf("forged: %d", rec.Code)
	}
	cs, _ := e.st.Commenters(ctx)
	for _, c := range cs {
		if c.Username == "Mallory" {
			t.Fatal("forged token changed the name")
		}
	}
	// Forget this device: the cookie stops working.
	page := e.do("GET", "/me", nil, "1.1.1.1", bob)
	m := meTokRe.FindStringSubmatch(page.Body.String())
	e.do("POST", "/me/forget", url.Values{"t": {m[1]}}, "1.1.1.1", bob)
	if strings.Contains(e.do("GET", "/me", nil, "1.1.1.1", bob).Body.String(), "commenting as") {
		t.Fatal("forgotten session still works")
	}
}

func TestTrustedAndBlocked(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c := e.verified("nora@example.com", "203.0.113.1")
	cs, _ := e.st.Commenters(ctx)
	e.st.SetCommenterTrusted(ctx, cs[0].ID, true)
	rec := e.do("POST", e.commentPath(), url.Values{"t": {e.tok()}, "comment": {"straight in"}}, "203.0.113.1", c)
	if !strings.Contains(location(rec), "comment=posted") {
		t.Fatalf("trusted: %s", location(rec))
	}
	if !strings.Contains(e.do("GET", "/p/hello", nil, "1.1.1.1").Body.String(), "straight in") {
		t.Fatal("trusted comment not live")
	}
	// Trusted via fresh verification also goes live.
	id, code, _ := e.start("via email", "nora@example.com", "198.51.100.2")
	if rec := e.do("POST", "/comments/verify/"+id, url.Values{"code": {code}}, "198.51.100.2"); !strings.Contains(location(rec), "comment=posted") {
		t.Fatalf("trusted reverify: %s", location(rec))
	}

	e.st.SetCommenterBlocked(ctx, cs[0].ID, true)
	rec = e.do("POST", e.commentPath(), url.Values{"t": {e.tok()}, "comment": {"let me in"}}, "203.0.113.1", c)
	if !strings.Contains(location(rec), "comment=blocked") {
		t.Fatalf("blocked with cookie: %s", location(rec))
	}
	if body := e.do("GET", "/p/hello?comment=blocked", nil, "1.1.1.1").Body.String(); !strings.Contains(body, "couldn&#39;t be posted") {
		t.Fatalf("blocked notice:\n%s", body)
	}
	// Blocked, no cookie: the code is still sent (we can't know who it is
	// until it's verified), but verifying files nothing and sets no cookie.
	id, code, _ = e.start("sneaky", "nora@example.com", "198.51.100.3")
	rec = e.do("POST", "/comments/verify/"+id, url.Values{"code": {code}}, "198.51.100.3")
	if !strings.Contains(location(rec), "comment=blocked") || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("blocked reverify: %s %v", location(rec), rec.Result().Cookies())
	}
	all, _ := e.st.Comments(ctx, e.post.ID, false)
	pend, _ := e.st.Comments(ctx, 0, true)
	for _, cm := range append(all, pend...) {
		if cm.Body == "let me in" || cm.Body == "sneaky" {
			t.Fatal("blocked commenter's comment was filed")
		}
	}
}

func TestSendRateLimits(t *testing.T) {
	e := newEnv(t)
	// Per address: 3 codes per 15 minutes, then the same page but no email.
	for i := 0; i < perEmailSends; i++ {
		e.start("hi", "nora@example.com", "203.0.113."+string(rune('1'+i)))
	}
	if n := len(e.mail.Messages()); n != perEmailSends {
		t.Fatalf("sent %d", n)
	}
	_, code, _ := e.start("hi", "nora@example.com", "203.0.113.9")
	if code != "" || len(e.mail.Messages()) != perEmailSends {
		t.Fatal("4th code within 15 minutes was sent")
	}
	e.now = e.now.Add(perEmailWindow + time.Second)
	if _, code, _ := e.start("hi", "nora@example.com", "203.0.113.8"); code == "" {
		t.Fatal("limit didn't reset after 15 minutes")
	}

	// Per IP: 10 per hour (the in-memory comment bucket is reset each time so
	// the persistent limit is what's tested).
	e2 := newEnv(t)
	for i := 0; i < perIPSends; i++ {
		e2.srv.limit = &limiter{buckets: map[string]*bucket{}}
		e2.start("hi", "user"+string(rune('a'+i))+"@example.com", "192.0.2.1")
	}
	e2.srv.limit = &limiter{buckets: map[string]*bucket{}}
	rec := e2.do("POST", e2.commentPath(), url.Values{"t": {e2.tok()}, "comment": {"hi"}, "step": {"email"}, "email": {"late@example.com"}}, "192.0.2.1")
	if !strings.Contains(location(rec), "comment=slow") || len(e2.mail.Messages()) != perIPSends {
		t.Fatalf("11th send from one IP: %d %s", rec.Code, location(rec))
	}
}

func TestSpamChecksBeforeEmail(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	draft := &store.Post{Title: "Draft", Body: "x", AuthorID: "a", AuthorName: "A"}
	e.st.Create(ctx, draft)
	path := e.commentPath()
	cases := []struct {
		name string
		form url.Values
		want string
	}{
		{"too fast", url.Values{"t": {e.srv.formToken(e.post.ID, e.now)}, "comment": {"hi"}, "step": {"email"}, "email": {"a@b.co"}}, "retry"},
		{"forged", url.Values{"t": {"AAAAAAAAAAA.BBBB"}, "comment": {"hi"}, "step": {"email"}, "email": {"a@b.co"}}, "retry"},
		{"other post token", url.Values{"t": {e.srv.formToken(draft.ID, e.now.Add(-time.Minute))}, "comment": {"hi"}, "step": {"email"}, "email": {"a@b.co"}}, "retry"},
		{"expired", url.Values{"t": {e.srv.formToken(e.post.ID, e.now.Add(-25*time.Hour))}, "comment": {"hi"}, "step": {"email"}, "email": {"a@b.co"}}, "retry"},
		{"honeypot", url.Values{"t": {e.tok()}, "comment": {"buy pills"}, "website": {"http://spam"}, "step": {"email"}, "email": {"a@b.co"}}, "pending"},
		{"empty", url.Values{"t": {e.tok()}, "comment": {"   "}, "step": {"email"}, "email": {"a@b.co"}}, "empty"},
	}
	for _, c := range cases {
		rec := e.do("POST", path, c.form, "203.0.113.9")
		if rec.Code != 303 || !strings.Contains(location(rec), "comment="+c.want) {
			t.Errorf("%s: %d %s", c.name, rec.Code, location(rec))
		}
	}
	if n := len(e.mail.Messages()); n != 0 {
		t.Fatalf("spam got %d emails out", n)
	}
	if c := e.do("POST", "/p/draft/comments", url.Values{"t": {e.tok()}, "comment": {"x"}}, "198.51.100.8").Code; c != 404 {
		t.Fatalf("comment on draft: %d", c)
	}
	big := url.Values{"t": {e.tok()}, "comment": {strings.Repeat("a", 9000)}}
	if c := e.do("POST", path, big, "198.51.100.9").Code; c != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize: %d", c)
	}
	// Bad address: back to the form with the draft kept.
	rec := e.do("POST", path, url.Values{"t": {e.tok()}, "comment": {"keep me"}, "step": {"email"}, "email": {"not-an-email"}}, "198.51.100.10")
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "keep me") {
		t.Fatalf("bad email: %d\n%s", rec.Code, rec.Body)
	}
	// Bidi controls are stripped from comment text.
	if got := clean("abc\u202edef\u2066x\u2069\u200fy", 100, false); got != "abcdefxy" {
		t.Fatalf("bidi not stripped: %q", got)
	}
}

func TestCrossOriginPostRefused(t *testing.T) {
	e := newEnv(t)
	for _, path := range []string{e.commentPath(), "/subscribe", "/me/username", "/unsubscribe?s=1&t=x"} {
		req := httptest.NewRequest("POST", path, strings.NewReader("comment=hi"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s cross-site: %d", path, rec.Code)
		}
	}
}

func TestUnavailableWithoutKeyOrRelay(t *testing.T) {
	noKey := newEnv(t, func(c *Config) { c.CommenterKey, c.SubscriberKeys = nil, nil })
	body := noKey.do("GET", "/p/hello", nil, "1.1.1.1").Body.String()
	if !strings.Contains(body, "Comments are temporarily unavailable") || strings.Contains(body, `name="comment"`) {
		t.Fatalf("no key:\n%s", body)
	}
	if strings.Contains(body, "Get new posts by email") {
		t.Fatal("subscribe box shown without key")
	}
	if rec := noKey.do("POST", noKey.commentPath(), url.Values{"t": {noKey.tok()}, "comment": {"hi"}}, "1.1.1.1"); !strings.Contains(location(rec), "unavailable") {
		t.Fatalf("post without key: %s", location(rec))
	}
	if c := noKey.do("GET", "/healthz", nil, "1.1.1.1").Code; c != 200 {
		t.Fatal("healthz")
	}

	e := newEnv(t)
	c := e.verified("nora@example.com", "203.0.113.1")
	e.mail.Down = true
	if !strings.Contains(e.do("GET", "/p/hello", nil, "1.1.1.1").Body.String(), "temporarily unavailable") {
		t.Fatal("relay down: new visitors should see unavailable")
	}
	// Already-verified commenters can still post: no email needed.
	if rec := e.do("POST", e.commentPath(), url.Values{"t": {e.tok()}, "comment": {"still here"}}, "203.0.113.1", c); !strings.Contains(location(rec), "pending") {
		t.Fatalf("identified while relay down: %s", location(rec))
	}
}

func TestSubscriptionDoubleOptIn(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	idx := e.do("GET", "/", nil, "1.1.1.1")
	body := idx.Body.String()
	if !strings.Contains(body, "Get new posts by email") || !strings.Contains(body, "stored encrypted, never used for comments") {
		t.Fatalf("subscribe box:\n%s", body)
	}
	if !strings.Contains(idx.Header().Get("Content-Security-Policy"), "form-action 'self'") {
		t.Fatal("index CSP blocks the subscribe form")
	}
	tok := e.srv.formToken(subscribeFormID, e.now.Add(-time.Minute))
	sub := func(email, ip string) *httptest.ResponseRecorder {
		return e.do("POST", "/subscribe", url.Values{"t": {tok}, "email": {email}}, ip)
	}
	rec := sub("Nora@Example.com", "203.0.113.1")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Check your inbox") {
		t.Fatalf("subscribe: %d\n%s", rec.Code, rec.Body)
	}
	m := e.mail.Last()
	if m.To != "nora@example.com" || m.Headers["List-Unsubscribe-Post"] != "List-Unsubscribe=One-Click" ||
		!strings.HasPrefix(m.Headers["List-Unsubscribe"], "<https://blog.example/unsubscribe?s=") {
		t.Fatalf("confirmation mail: %+v", m)
	}
	confirm := regexp.MustCompile(`https://blog\.example(/subscribe/confirm\?t=[A-Za-z0-9_-]+)`).FindStringSubmatch(m.Text)
	if confirm == nil {
		t.Fatalf("no confirm link:\n%s", m.Text)
	}
	if active, pending, _ := e.st.SubscriberCounts(ctx); active != 0 || pending != 1 {
		t.Fatalf("counts %d/%d", active, pending)
	}
	// Encrypted at rest: the address appears nowhere in the raw database.
	e.st.Purge(ctx, e.now)
	if raw := e.rawDB(); bytes.Contains(raw, []byte("nora@example.com")) || bytes.Contains(raw, []byte("Nora@Example.com")) {
		t.Fatal("subscriber address stored in plaintext")
	}
	// GET shows a button only.
	if rec := e.do("GET", confirm[1], nil, "1.1.1.1"); rec.Code != 200 || !strings.Contains(rec.Body.String(), "Confirm subscription") {
		t.Fatalf("confirm page: %d", rec.Code)
	}
	if active, _, _ := e.st.SubscriberCounts(ctx); active != 0 {
		t.Fatal("GET confirmed the subscription")
	}
	u, _ := url.Parse(confirm[1])
	if rec := e.do("POST", "/subscribe/confirm", url.Values{"t": {u.Query().Get("t")}}, "1.1.1.1"); !strings.Contains(rec.Body.String(), "subscribed") {
		t.Fatalf("confirm: %d\n%s", rec.Code, rec.Body)
	}
	if active, pending, _ := e.st.SubscriberCounts(ctx); active != 1 || pending != 0 {
		t.Fatalf("after confirm %d/%d", active, pending)
	}
	// Re-subscribing an active address: same response, no email, no duplicate.
	sent := len(e.mail.Messages())
	rec = sub("NORA@example.com", "203.0.113.2")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Check your inbox") || len(e.mail.Messages()) != sent {
		t.Fatalf("resubscribe: %d, %d mails", rec.Code, len(e.mail.Messages())-sent)
	}
	if active, pending, _ := e.st.SubscriberCounts(ctx); active != 1 || pending != 0 {
		t.Fatalf("dedupe failed %d/%d", active, pending)
	}
	// Unsubscribe: RFC 8058 one-click POST to the List-Unsubscribe URL.
	unsub := strings.TrimSuffix(strings.TrimPrefix(m.Headers["List-Unsubscribe"], "<https://blog.example"), ">")
	if rec := e.do("GET", unsub, nil, "1.1.1.1"); rec.Code != 200 || !strings.Contains(rec.Body.String(), ">Unsubscribe</button>") {
		t.Fatalf("unsubscribe page: %d\n%s", rec.Code, rec.Body)
	}
	bad := strings.Replace(unsub, "&t=", "&t=x", 1)
	if rec := e.do("POST", bad, url.Values{"List-Unsubscribe": {"One-Click"}}, "1.1.1.1"); rec.Code != 400 {
		t.Fatalf("forged unsubscribe: %d", rec.Code)
	}
	if rec := e.do("POST", unsub, url.Values{"List-Unsubscribe": {"One-Click"}}, "1.1.1.1"); rec.Code != 200 || !strings.Contains(rec.Body.String(), "unsubscribed") {
		t.Fatalf("one-click: %d\n%s", rec.Code, rec.Body)
	}
	if active, pending, _ := e.st.SubscriberCounts(ctx); active+pending != 0 {
		t.Fatal("subscriber not deleted")
	}
	// Honeypot: same page, no mail.
	sent = len(e.mail.Messages())
	e.do("POST", "/subscribe", url.Values{"t": {tok}, "email": {"bot@example.com"}, "website": {"x"}}, "203.0.113.3")
	if len(e.mail.Messages()) != sent {
		t.Fatal("honeypot subscription mailed")
	}
}

// The anonymous post page is shared-cacheable with an ETag; once the commenter
// cookie is present it's personalised, so it's private, no-store and has no
// ETag (and never answers 304 from an anonymous ETag).
func TestPostCachingWithCommenterCookie(t *testing.T) {
	e := newEnv(t)
	path := "/p/" + e.post.Slug
	anon := e.do("GET", path, nil, "1.1.1.1")
	etag := anon.Header().Get("ETag")
	if anon.Code != 200 || etag == "" || anon.Header().Get("Cache-Control") != "public, max-age=60, must-revalidate" {
		t.Fatalf("anonymous post: %d %v", anon.Code, anon.Header())
	}
	if anon.Header().Get("Vary") != "Cookie" {
		t.Errorf("anonymous post Vary = %q", anon.Header().Get("Vary"))
	}
	req := httptest.NewRequest("GET", path, nil)
	req.Header.Set("If-None-Match", etag)
	if rec := newRecorder(e.h, req); rec.Code != http.StatusNotModified {
		t.Errorf("anonymous revalidation = %d", rec.Code)
	}

	c := e.verified("a@example.com", "2.2.2.2")
	for _, inm := range []string{"", etag} {
		req := httptest.NewRequest("GET", path, nil)
		req.AddCookie(c)
		if inm != "" {
			req.Header.Set("If-None-Match", inm)
		}
		rec := newRecorder(e.h, req)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Commenting as") {
			t.Fatalf("signed-in post (If-None-Match %q): %d", inm, rec.Code)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "private, no-store" {
			t.Errorf("signed-in post Cache-Control = %q", cc)
		}
		if et := rec.Header().Get("ETag"); et != "" {
			t.Errorf("signed-in post has ETag %q", et)
		}
	}

	// Per-visitor pages are never cached or indexed.
	me := e.do("GET", "/me", nil, "1.1.1.1", c)
	if me.Header().Get("Cache-Control") != "no-store" || me.Header().Get("ETag") != "" ||
		!strings.Contains(me.Body.String(), `<meta name="robots" content="noindex`) ||
		!strings.Contains(me.Body.String(), "<title>Your commenter name - Logbook</title>") {
		t.Errorf("/me: %v\n%s", me.Header(), me.Body)
	}
	// The index carries the subscribe box, so it may submit forms.
	if csp := e.do("GET", "/", nil, "1.1.1.1").Header().Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self'") {
		t.Errorf("index CSP = %q", csp)
	}
}

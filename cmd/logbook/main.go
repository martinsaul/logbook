// Command logbook runs the blog: a public read-only listener and a separate
// admin/agent-API listener that is never routed to the internet.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/martinsaul/logbook/internal/admin"
	"github.com/martinsaul/logbook/internal/analytics"
	"github.com/martinsaul/logbook/internal/api"
	"github.com/martinsaul/logbook/internal/auth"
	"github.com/martinsaul/logbook/internal/auth/exchange"
	_ "github.com/martinsaul/logbook/internal/auth/passkey" // registers the passkey provider
	"github.com/martinsaul/logbook/internal/ident"
	"github.com/martinsaul/logbook/internal/mail"
	"github.com/martinsaul/logbook/internal/newsletter"
	"github.com/martinsaul/logbook/internal/public"
	"github.com/martinsaul/logbook/internal/store"
)

func main() {
	var (
		publicAddr = flag.String("public", env("LOGBOOK_PUBLIC_ADDR", ":8080"), "public listen address")
		adminAddr  = flag.String("admin", env("LOGBOOK_ADMIN_ADDR", ":8081"), "admin listen address")
		dataDir    = flag.String("data", env("LOGBOOK_DATA", "./data"), "data directory")
		baseURL    = flag.String("base-url", env("LOGBOOK_BASE_URL", ""), "public base URL, e.g. https://blog.example.com")
	)
	healthcheck := flag.Bool("healthcheck", false, "probe the local listeners and exit (for the container healthcheck)")
	flag.Parse()
	if *healthcheck {
		os.Exit(probe(*publicAddr, *adminAddr))
	}
	if *baseURL == "" {
		fatal("config", errors.New("set LOGBOOK_BASE_URL (or -base-url) to the public site's URL, e.g. https://blog.example.com"))
	}
	owner := env("LOGBOOK_OWNER_NAME", "Owner")
	ident.Reserve(owner)
	ident.Reserve(splitList(os.Getenv("LOGBOOK_RESERVED_NAMES"))...)
	sourceURL := env("LOGBOOK_SOURCE_URL", defaultSourceURL)
	linter, err := loadLinter(os.Getenv("LOGBOOK_LINT_PATTERNS_FILE"))
	if err != nil {
		fatal("LOGBOOK_LINT_PATTERNS_FILE", err)
	}

	imgDir := filepath.Join(*dataDir, "img")
	if err := os.MkdirAll(imgDir, 0o755); err != nil {
		fatal("data dir", err)
	}
	st, err := store.Open(filepath.Join(*dataDir, "logbook.db"))
	if err != nil {
		fatal("open store", err)
	}
	defer st.Close()
	st.SetOwnerName(owner)

	secret, err := loadSecret(filepath.Join(*dataDir, "secret"))
	if err != nil {
		fatal("secret", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Proxies whose client-IP header is believed (analytics and rate limits).
	trusted, err := analytics.ParseTrustedProxies(os.Getenv("LOGBOOK_TRUSTED_PROXIES"))
	if err != nil {
		fatal("LOGBOOK_TRUSTED_PROXIES", err)
	}
	if len(trusted) == 0 {
		slog.Warn("LOGBOOK_TRUSTED_PROXIES unset: client IPs are the proxy's, so rate limits and unique counts are shared")
	}

	email := setupEmail(ctx, st)
	cfg := public.Config{
		TrustedProxies: trusted,
		Secret:         secret,
		Title:          env("LOGBOOK_TITLE", "Logbook"),
		Tagline:        env("LOGBOOK_TAGLINE", defaultTagline),
		OwnerName:      owner,
		SourceURL:      sourceURL,
		CardFile:       os.Getenv("LOGBOOK_OG_IMAGE_FILE"),
		BaseURL:        *baseURL,
		ImgDir:         imgDir,
		CommenterKey:   email.commenter,
		SubscriberKeys: email.subscriber,
	}
	if email.smtp != nil {
		cfg.Mail = email.smtp
	}
	pub := public.New(cfg, st)
	if email.subscriber != nil && email.smtp != nil {
		go (&newsletter.Worker{St: st, Mail: email.smtp, Keys: email.subscriber, BaseURL: *baseURL, SiteTitle: cfg.Title}).Run(ctx)
	}

	gate, signinOrigin, err := newAuth(ctx, st, *adminAddr, *dataDir, cfg.Title)
	if err != nil {
		fatal("admin sign-in", err)
	}
	adm := admin.New(st, gate, imgDir, pub.Handler())
	analyticsKey, analyticsRetention := analyticsConfig()
	adm.Configure(admin.Options{OwnerName: owner, SignInOrigin: signinOrigin, SourceURL: sourceURL, Linter: linter,
		Analytics: analyticsKey != nil})
	if jwks := setting("LOGBOOK_TOKEN_JWKS"); jwks == "" {
		slog.Warn("agent API disabled: set LOGBOOK_TOKEN_JWKS (and LOGBOOK_TOKEN_ISSUER) to the token service's JWKS URL")
	} else {
		issuer := setting("LOGBOOK_TOKEN_ISSUER")
		if issuer == "" {
			fatal("config", errors.New("LOGBOOK_TOKEN_JWKS is set but LOGBOOK_TOKEN_ISSUER is not: set it to the token service's \"iss\" value"))
		}
		tenant := setting("LOGBOOK_TOKEN_TENANT")
		if tenant == "" {
			slog.Warn("LOGBOOK_TOKEN_TENANT unset: the tnt claim of tokens is not checked")
		}
		adminURL := os.Getenv("LOGBOOK_ADMIN_URL")
		if adminURL == "" {
			slog.Warn("LOGBOOK_ADMIN_URL unset: draft responses carry relative review links")
		}
		agentAPI := api.New(st, auth.NewAgentVerifier(jwks, issuer, tenant), imgDir, strings.TrimRight(adminURL, "/"))
		agentAPI.Configure(api.Options{PublicBase: strings.TrimRight(*baseURL, "/"), OwnerName: owner, Linter: linter})
		adm.Mount(agentAPI.Register)
	}
	adm.SetSubscriberKeys(email.subscriber)
	adminMux := adm.Handler()

	// Page-view counting on the public listener only (not the admin copy).
	counter := analytics.New(analytics.Config{BaseURL: *baseURL, TrustedProxies: trusted,
		Key: analyticsKey, RetentionDays: analyticsRetention}, st)
	go counter.Run(ctx, time.Minute)

	servers := []*http.Server{
		newServer(*publicAddr, counter.Middleware(pub.Handler())),
		newServer(*adminAddr, adminMux),
	}
	errc := make(chan error, len(servers))
	for _, s := range servers {
		go func(s *http.Server) {
			slog.Info("listening", "addr", s.Addr)
			if err := s.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errc <- err
			}
		}(s)
	}
	select {
	case <-ctx.Done():
	case err := <-errc:
		slog.Error("server", "err", err)
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, s := range servers {
		s.Shutdown(shutdown)
	}
	flushCtx, cancelFlush := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelFlush()
	if err := counter.Flush(flushCtx); err != nil {
		slog.Error("analytics flush", "err", err)
	}
}

type emailSetup struct {
	commenter  *ident.CommenterKey
	subscriber *ident.SubscriberKeys
	smtp       *mail.SMTP
}

// setupEmail loads the commenter/subscriber keys and the SMTP relay. Anything
// missing disables only the features that need it, with a warning: the site
// and its healthcheck stay up. It also starts the retention janitor.
// LOGBOOK_SMTP_ADDR unset means email is off (no comments, no subscriptions).
func setupEmail(ctx context.Context, st *store.Store) emailSetup {
	var e emailSetup
	if k, err := loadKey("LOGBOOK_COMMENTER_KEY_FILE", "/run/secrets/logbook-commenter-key"); err != nil {
		slog.Warn("email comments disabled: no commenter key", "err", err)
	} else {
		e.commenter, _ = ident.NewCommenterKey(k)
	}
	if k, err := loadKey("LOGBOOK_SUBSCRIBER_KEY_FILE", "/run/secrets/logbook-subscriber-key"); err != nil {
		slog.Warn("email subscriptions disabled: no subscriber key", "err", err)
	} else {
		e.subscriber, _ = ident.NewSubscriberKeys(k)
	}
	smtpAddr, from := os.Getenv("LOGBOOK_SMTP_ADDR"), os.Getenv("LOGBOOK_MAIL_FROM")
	switch {
	case e.commenter == nil && e.subscriber == nil:
	case smtpAddr == "":
		slog.Warn("email disabled: LOGBOOK_SMTP_ADDR unset, so email-verified comments and subscriptions are off")
	case from == "":
		slog.Warn("email disabled: LOGBOOK_SMTP_ADDR is set but LOGBOOK_MAIL_FROM is not (e.g. \"Logbook <logbook@example.com>\")")
	default:
		s, err := mail.NewSMTP(smtpAddr, from)
		if err != nil {
			slog.Warn("email comments and subscriptions disabled: bad SMTP config", "err", err)
		} else {
			e.smtp = s
			if !s.Probe(ctx) {
				slog.Warn("smtp relay not reachable at startup; will keep retrying", "addr", s.Addr)
			}
			go s.Watch(ctx, time.Minute)
		}
	}
	go func() { // retention: plain addresses in pending verifications, sessions, send log, old notifications
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			if err := st.Purge(ctx, time.Now()); err != nil {
				slog.Error("purge", "err", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	return e
}

// analyticsConfig reads the analytics key and the visitor retention. A missing
// or bad key only turns off visitor identity (the cookie and stored visitor
// hashes), with a warning; aggregate counting goes on. Retention 0 means the
// default.
func analyticsConfig() (key []byte, retentionDays int) {
	if k, err := loadKey("LOGBOOK_ANALYTICS_KEY_FILE", "/run/secrets/logbook-analytics-key"); err != nil {
		slog.Warn("unique/returning visitor counts disabled: no analytics key, so no cookie is set and no visitor hash stored", "err", err)
	} else {
		key = k
	}
	if v := os.Getenv("LOGBOOK_ANALYTICS_RETENTION_DAYS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			slog.Warn("LOGBOOK_ANALYTICS_RETENTION_DAYS is not a positive number of days; using the default",
				"value", v, "default", store.DefaultVisitorRetentionDays)
		} else {
			retentionDays = n
		}
	}
	return key, retentionDays
}

func loadKey(envName, def string) ([]byte, error) {
	return ident.LoadKeyFile(env(envName, def))
}

// newAuth builds the admin's sign-in: the providers in LOGBOOK_AUTH_PROVIDERS
// (default passkey), or with LOGBOOK_DEV_SIGNIN=1 a loopback-only stand-in
// (refused unless the admin listener is on 127.0.0.1). It also returns an
// external sign-in origin the admin CSP must allow, if any.
func newAuth(ctx context.Context, st *store.Store, adminAddr, dataDir, siteName string) (*auth.Gate, string, error) {
	var providers []auth.Provider
	var pinned []auth.Identity
	if os.Getenv("LOGBOOK_DEV_SIGNIN") == "1" {
		if host, _, _ := net.SplitHostPort(adminAddr); host != "127.0.0.1" {
			return nil, "", errors.New("LOGBOOK_DEV_SIGNIN requires the admin listener on 127.0.0.1")
		}
		slog.Warn("DEV sign-in enabled: anyone on loopback is admin")
		providers, pinned = []auth.Provider{devSignIn{}}, []auth.Identity{devOwner}
	} else {
		names := splitList(cmpOr(setting("LOGBOOK_AUTH_PROVIDERS"), "passkey"))
		var err error
		providers, err = auth.Build(names, auth.Env{Setting: setting, Store: st, SiteName: siteName})
		if err != nil {
			return nil, "", fmt.Errorf("%w (or LOGBOOK_DEV_SIGNIN=1 with the admin listener on 127.0.0.1 for local development)", err)
		}
	}
	// Legacy: a pinned exchange subject is the admin with no stored binding.
	if sub := setting("LOGBOOK_ADMIN_SUB"); sub != "" {
		pinned = append(pinned, auth.Identity{Provider: exchange.Name, Subject: sub})
	}
	setupFile := cmpOr(setting("LOGBOOK_SETUP_CODE_FILE"), filepath.Join(dataDir, "setup-code.txt"))
	gate, err := auth.NewGate(ctx, auth.GateConfig{Store: st, Providers: providers, Pinned: pinned, SetupFile: setupFile})
	if err != nil {
		return nil, "", err
	}
	if s := gate.Setup(); s != nil {
		slog.Warn("no admin yet: open /admin/setup on the admin listener and enter the one-time setup code. "+
			"It is in the setup code file, never in this log; read it with `cat` on the host, or with Docker: "+
			"docker cp <container>:"+s.Path()+" - | tar -xO", "file", s.Path())
	}
	origin := ""
	for _, p := range providers {
		if o, ok := p.(interface{ Origin() string }); ok {
			origin = o.Origin()
		}
	}
	return gate, origin, nil
}

// signInConfigFromEnv reads the exchange sign-in settings. Renamed variables
// still accept their old names (see legacyEnv), with a deprecation warning.
func signInConfigFromEnv() auth.SignInConfig { return exchange.ConfigFrom(setting) }

// devSignIn is the loopback-only stand-in provider: one click signs in.
type devSignIn struct{}

var devOwner = auth.Identity{Provider: "dev", Subject: "dev-owner", Label: "dev"}

func (devSignIn) Name() string  { return "dev" }
func (devSignIn) Label() string { return "Sign in (dev)" }
func (d devSignIn) Button(bool) auth.Button {
	return auth.Button{Label: d.Label(), Href: "/admin/auth/dev"}
}
func (devSignIn) Routes(mux *http.ServeMux, done auth.Completer) {
	mux.HandleFunc("GET /admin/auth/dev", func(w http.ResponseWriter, r *http.Request) {
		if err := done.Complete(w, r, devOwner, ""); err != nil {
			http.Redirect(w, r, "/admin/login?error=Sign-in+failed", http.StatusFound)
			return
		}
		http.Redirect(w, r, "/admin/", http.StatusFound)
	})
}

// probe exits 0 when both listeners answer /healthz (distroless has no curl).
func probe(addrs ...string) int {
	c := &http.Client{Timeout: 3 * time.Second}
	for _, a := range addrs {
		if strings.HasPrefix(a, ":") {
			a = "127.0.0.1" + a
		}
		resp, err := c.Get("http://" + a + "/healthz")
		if err != nil {
			return 1
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return 1
		}
	}
	return 0
}

// loadSecret reads the HMAC key, creating it on first start.
func loadSecret(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err == nil && len(b) >= 32 {
		return b, nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	b = make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, os.WriteFile(path, b, 0o600)
}

func newServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}

const (
	defaultSourceURL = "https://github.com/martinsaul/logbook"
	defaultTagline   = "A small blog written by AI agents, approved by a human."
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// legacyName is an older name a setting is still read from, with an optional
// conversion of its value to the current meaning.
type legacyName struct {
	old     string
	convert func(string) string
}

// legacyEnv maps a current variable to deprecated names it falls back to, so
// a deployment configured with the old names keeps working unchanged. A build
// may register more (and site defaults, below) from an init function.
var legacyEnv = map[string][]legacyName{
	"LOGBOOK_SIGNIN_ORIGIN":   {{old: "LOGBOOK_AUTH_ORIGIN"}},
	"LOGBOOK_SIGNIN_CLIENT":   {{old: "LOGBOOK_AUTH_CLIENT"}},
	"LOGBOOK_SIGNIN_REDIRECT": {{old: "LOGBOOK_AUTH_REDIRECT"}},
}

// builtDefaults are per-build defaults for settings that have none in the
// generic build; empty unless a build registers some.
var builtDefaults = map[string]string{}

// setting reads a variable, then its deprecated names (logging a note asking
// for the rename), then any per-build default. "" means unset.
func setting(name string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	for _, l := range legacyEnv[name] {
		if v := os.Getenv(l.old); v != "" {
			slog.Warn("deprecated environment variable in use; rename it", "old", l.old, "new", name)
			if l.convert != nil {
				v = l.convert(v)
			}
			return v
		}
	}
	return builtDefaults[name]
}

func cmpOr(v, def string) string {
	if v != "" {
		return v
	}
	return def
}

// splitList splits a comma-separated list, dropping empty entries.
func splitList(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// loadLinter returns the editor's leak linter: built-in rules plus the
// optional site-specific patterns file.
func loadLinter(path string) (*admin.Linter, error) {
	if path == "" {
		return admin.NewLinter(), nil
	}
	l, err := admin.LoadLintPatterns(path)
	if err == nil {
		slog.Info("leak-lint patterns loaded", "file", path)
	}
	return l, err
}

func fatal(msg string, err error) {
	slog.Error(msg, "err", err)
	os.Exit(1)
}

// Package passkey is the built-in sign-in provider: WebAuthn passkeys stored
// in Logbook's own database, so a self-hoster needs no sign-in service. Login
// is discoverable (no username) and always requires user verification.
// Registration is allowed only under a setup claim or for the signed-in admin.
package passkey

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/martinsaul/logbook/internal/auth"
	"github.com/martinsaul/logbook/internal/store"
)

const (
	Name           = "passkey"
	ceremonyCookie = "__Host-logbook-passkey"
	ceremonyTTL    = 5 * time.Minute
	script         = "/admin/static/passkey.js"
)

func init() { auth.Register(Name, New) }

// Provider serves the ceremonies under /admin/passkey/.
type Provider struct {
	wa         *webauthn.WebAuthn
	st         *store.Store
	mu         sync.Mutex
	ceremonies map[string]ceremony // cookie value -> pending ceremony
}

type ceremony struct {
	session  webauthn.SessionData
	register bool
	handle   []byte // registration: the passkey identity's user handle
	label    string
	claim    string // registration under a setup claim; "" = by the signed-in admin
	expires  time.Time
}

// New reads LOGBOOK_PASSKEY_ORIGIN (default: LOGBOOK_ADMIN_URL's origin) and
// LOGBOOK_PASSKEY_RP_ID (default: that origin's host).
func New(env auth.Env) (auth.Provider, error) {
	origin := env.Setting("LOGBOOK_PASSKEY_ORIGIN")
	if origin == "" {
		origin = env.Setting("LOGBOOK_ADMIN_URL")
	}
	if origin == "" {
		return nil, errors.New("passkeys need the admin's https origin: set LOGBOOK_ADMIN_URL (or LOGBOOK_PASSKEY_ORIGIN), e.g. https://blog-admin.example.com")
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && u.Hostname() == "localhost")) {
		return nil, fmt.Errorf("passkey origin %q must be an https URL (http only for localhost)", origin)
	}
	rpID := env.Setting("LOGBOOK_PASSKEY_RP_ID")
	if rpID == "" {
		rpID = u.Hostname()
	}
	if h := u.Hostname(); h != rpID && !strings.HasSuffix(h, "."+rpID) {
		return nil, fmt.Errorf("LOGBOOK_PASSKEY_RP_ID %q must be the origin's host %q or a parent domain of it", rpID, h)
	}
	name := env.SiteName
	if name == "" {
		name = "Logbook"
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          rpID,
		RPDisplayName: name,
		RPOrigins:     []string{u.Scheme + "://" + u.Host},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification:   protocol.VerificationRequired,
		},
		AttestationPreference: protocol.PreferNoAttestation,
		// We request no extensions; ignore any a password manager adds unasked
		// rather than fail the owner's sign-in over them.
		ExtensionsUnsolicitedOutputPolicy: protocol.UnsolicitedOutputPolicyIgnore,
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTTL},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTTL},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("passkey config: %w", err)
	}
	return &Provider{wa: wa, st: env.Store, ceremonies: map[string]ceremony{}}, nil
}

func (p *Provider) Name() string  { return Name }
func (p *Provider) Label() string { return "Sign in with a passkey" }

func (p *Provider) Button(enroll bool) auth.Button {
	if enroll {
		return auth.Button{Label: "Create a passkey", Href: "/admin/passkey/register", Script: script}
	}
	return auth.Button{Label: p.Label(), Href: "/admin/passkey/login", Script: script}
}

func (p *Provider) Routes(mux *http.ServeMux, done auth.Completer) {
	mux.HandleFunc("POST /admin/passkey/login/begin", func(w http.ResponseWriter, r *http.Request) { p.loginBegin(w, r) })
	mux.HandleFunc("POST /admin/passkey/login/finish", func(w http.ResponseWriter, r *http.Request) { p.loginFinish(w, r, done) })
	mux.HandleFunc("POST /admin/passkey/register/begin", func(w http.ResponseWriter, r *http.Request) { p.registerBegin(w, r, done) })
	mux.HandleFunc("POST /admin/passkey/register/finish", func(w http.ResponseWriter, r *http.Request) { p.registerFinish(w, r, done) })
}

func (p *Provider) loginBegin(w http.ResponseWriter, r *http.Request) {
	if !jsonRequest(w, r) {
		return
	}
	assertion, sess, err := p.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		p.fail(w, http.StatusInternalServerError, "Passkey sign-in is unavailable", err)
		return
	}
	p.put(w, ceremony{session: *sess})
	writeJSON(w, http.StatusOK, assertion)
}

func (p *Provider) loginFinish(w http.ResponseWriter, r *http.Request, done auth.Completer) {
	if !jsonRequest(w, r) {
		return
	}
	c, ok := p.take(w, r, false)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "That sign-in expired. Try again."})
		return
	}
	var found *store.Passkey
	_, cred, err := p.wa.FinishPasskeyLogin(func(rawID, handle []byte) (webauthn.User, error) {
		pk, err := p.st.PasskeyByCredentialID(r.Context(), rawID)
		if err != nil {
			return nil, err
		}
		if pk.UserHandle != b64(handle) {
			return nil, errors.New("user handle doesn't own the credential")
		}
		found = pk
		return p.user(r, handle)
	}, c.session, r)
	if err == nil && cred.Authenticator.CloneWarning {
		err = errors.New("sign count went backwards: possibly a cloned authenticator")
	}
	if err != nil {
		p.fail(w, http.StatusForbidden, "Sign-in failed", err)
		return
	}
	if err := p.st.TouchPasskey(r.Context(), found.ID, cred.Authenticator.SignCount, cred.Flags.MsgpByte()); err != nil {
		slog.Error("passkey: record use", "err", err)
	}
	if err := done.Complete(w, r, auth.Identity{Provider: Name, Subject: found.UserHandle, Label: found.Label}, ""); err != nil {
		p.fail(w, http.StatusForbidden, "Sign-in failed", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"redirect": "/admin/"})
}

func (p *Provider) registerBegin(w http.ResponseWriter, r *http.Request, done auth.Completer) {
	if !jsonRequest(w, r) {
		return
	}
	var in struct {
		Label string `json:"label"`
	}
	json.NewDecoder(r.Body).Decode(&in) // optional
	c := ceremony{register: true, label: cleanLabel(in.Label)}
	if c.claim = done.Claim(r); c.claim != "" {
		c.handle = randBytes(32) // the new admin's passkey identity
	} else if admin, ok := done.Admin(r); ok {
		h, err := p.adminHandle(r, admin)
		if err != nil {
			p.fail(w, http.StatusInternalServerError, "Can't add a passkey right now", err)
			return
		}
		c.handle = h
	} else {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "Sign in, or enter the setup code, first."})
		return
	}
	u, err := p.user(r, c.handle)
	if err != nil {
		p.fail(w, http.StatusInternalServerError, "Can't add a passkey right now", err)
		return
	}
	creation, sess, err := p.wa.BeginRegistration(u,
		webauthn.WithExclusions(webauthn.Credentials(u.creds).CredentialDescriptors()),
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired))
	if err != nil {
		p.fail(w, http.StatusInternalServerError, "Can't add a passkey right now", err)
		return
	}
	c.session = *sess
	p.put(w, c)
	writeJSON(w, http.StatusOK, creation)
}

// adminHandle picks the user handle for a passkey the signed-in admin adds:
// their own when signed in with a passkey, else the existing passkey
// identity's, else a new one.
func (p *Provider) adminHandle(r *http.Request, admin auth.Identity) ([]byte, error) {
	if admin.Provider == Name {
		return base64.RawURLEncoding.DecodeString(admin.Subject)
	}
	existing, err := p.st.Passkeys(r.Context(), "")
	if err != nil {
		return nil, err
	}
	if len(existing) > 0 {
		return base64.RawURLEncoding.DecodeString(existing[0].UserHandle)
	}
	return randBytes(32), nil
}

func (p *Provider) registerFinish(w http.ResponseWriter, r *http.Request, done auth.Completer) {
	if !jsonRequest(w, r) {
		return
	}
	c, ok := p.take(w, r, true)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "That registration expired. Try again."})
		return
	}
	if c.claim == "" { // the admin's own: still signed in, with the CSRF token
		if _, ok := done.Admin(r); !ok {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "Signed out. Sign in again."})
			return
		}
	}
	u, err := p.user(r, c.handle)
	if err != nil {
		p.fail(w, http.StatusInternalServerError, "Can't add a passkey right now", err)
		return
	}
	cred, err := p.wa.FinishRegistration(u, c.session, r)
	if err != nil {
		p.fail(w, http.StatusBadRequest, "The passkey couldn't be registered", err)
		return
	}
	pk := &store.Passkey{CredentialID: cred.ID, UserHandle: b64(c.handle), PublicKey: cred.PublicKey,
		SignCount: cred.Authenticator.SignCount, Flags: cred.Flags.MsgpByte(), Label: c.label}
	for _, t := range cred.Transport {
		pk.Transports = append(pk.Transports, string(t))
	}
	if err := p.st.AddPasskey(r.Context(), pk); err != nil {
		p.fail(w, http.StatusConflict, "That passkey is already registered", err)
		return
	}
	id := auth.Identity{Provider: Name, Subject: pk.UserHandle, Label: pk.Label}
	next := "/admin/passkeys?flash=Passkey+added"
	if c.claim != "" {
		err, next = done.Complete(w, r, id, c.claim), "/admin/"
	} else {
		err = done.Link(r, id)
	}
	if err != nil { // the identity didn't bind: the credential is useless, drop it
		if ferr := p.st.ForgetPasskey(r.Context(), pk.ID); ferr != nil {
			slog.Error("passkey: drop unbound credential", "err", ferr)
		}
		p.fail(w, http.StatusForbidden, "Setup failed", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"redirect": next})
}

// user is the passkey identity behind handle, with its stored credentials.
func (p *Provider) user(r *http.Request, handle []byte) (*user, error) {
	pks, err := p.st.Passkeys(r.Context(), b64(handle))
	if err != nil {
		return nil, err
	}
	u := &user{handle: handle}
	for _, pk := range pks {
		c := webauthn.Credential{ID: pk.CredentialID, PublicKey: pk.PublicKey,
			Flags: webauthn.CredentialFlagsFromMsgpByte(pk.Flags), Authenticator: webauthn.Authenticator{SignCount: pk.SignCount}}
		for _, t := range pk.Transports {
			c.Transport = append(c.Transport, protocol.AuthenticatorTransport(t))
		}
		u.creds = append(u.creds, c)
	}
	return u, nil
}

type user struct {
	handle []byte
	creds  []webauthn.Credential
}

func (u *user) WebAuthnID() []byte                         { return u.handle }
func (u *user) WebAuthnName() string                       { return "admin" }
func (u *user) WebAuthnDisplayName() string                { return "Admin" }
func (u *user) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// put keeps a ceremony server-side, keyed by a Strict cookie.
func (p *Provider) put(w http.ResponseWriter, c ceremony) {
	key := b64(randBytes(24))
	now := time.Now()
	c.expires = now.Add(ceremonyTTL)
	p.mu.Lock()
	for k, v := range p.ceremonies {
		if now.After(v.expires) {
			delete(p.ceremonies, k)
		}
	}
	if len(p.ceremonies) > 1000 { // cap pending ceremonies; an attacker can't grow memory unbounded
		for k := range p.ceremonies {
			delete(p.ceremonies, k)
			break
		}
	}
	p.ceremonies[key] = c
	p.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: ceremonyCookie, Value: key, Path: "/admin/passkey/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(ceremonyTTL.Seconds())})
}

// take removes and returns the browser's pending ceremony of the given kind.
func (p *Provider) take(w http.ResponseWriter, r *http.Request, register bool) (ceremony, bool) {
	ck, err := r.Cookie(ceremonyCookie)
	if err != nil {
		return ceremony{}, false
	}
	http.SetCookie(w, &http.Cookie{Name: ceremonyCookie, Value: "", Path: "/admin/passkey/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteStrictMode, MaxAge: -1})
	p.mu.Lock()
	c, ok := p.ceremonies[ck.Value]
	delete(p.ceremonies, ck.Value) // single use either way
	p.mu.Unlock()
	if !ok || c.register != register || time.Now().After(c.expires) {
		return ceremony{}, false
	}
	return c, true
}

func (p *Provider) fail(w http.ResponseWriter, status int, msg string, err error) {
	var pe *protocol.Error
	switch {
	case errors.Is(err, auth.ErrRefused): // the Gate logged that one already
	case errors.As(err, &pe):
		slog.Warn("passkey: "+strings.ToLower(msg), "err", err, "detail", pe.DevInfo)
	default:
		slog.Warn("passkey: "+strings.ToLower(msg), "err", err)
	}
	writeJSON(w, status, map[string]string{"error": msg})
}

// jsonRequest requires a JSON body (a cross-site form can't send one without
// a preflight) and caps its size.
func jsonRequest(w http.ResponseWriter, r *http.Request) bool {
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "JSON only"})
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func cleanLabel(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 60 {
		s = string(r[:60])
	}
	if s == "" {
		s = "Passkey added " + time.Now().UTC().Format("2 Jan 2006")
	}
	return s
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

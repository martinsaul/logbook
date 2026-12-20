package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// migrateAdmins adds the admin's bound sign-in identities and the built-in
// passkey provider's credentials.
func migrateAdmins(ctx context.Context, tx *sql.Tx) error {
	for _, q := range []string{
		`CREATE TABLE admin_identities (
		  id         INTEGER PRIMARY KEY,
		  provider   TEXT NOT NULL,           -- auth provider name, e.g. passkey
		  subject    TEXT NOT NULL,           -- the provider's stable id for the person
		  label      TEXT NOT NULL DEFAULT '',
		  created_at INTEGER NOT NULL,
		  UNIQUE (provider, subject)
		)`,
		`CREATE TABLE passkey_credentials (
		  id            INTEGER PRIMARY KEY,
		  credential_id BLOB NOT NULL UNIQUE,
		  user_handle   TEXT NOT NULL,        -- the passkey identity's subject (base64url user handle)
		  public_key    BLOB NOT NULL,        -- COSE key
		  sign_count    INTEGER NOT NULL DEFAULT 0,
		  flags         INTEGER NOT NULL DEFAULT 0, -- backup eligible/state etc., checked on every login
		  transports    TEXT NOT NULL DEFAULT '',   -- comma-separated
		  label         TEXT NOT NULL DEFAULT '',
		  created_at    INTEGER NOT NULL,
		  last_used_at  INTEGER
		)`,
		`CREATE INDEX passkey_credentials_handle ON passkey_credentials(user_handle)`,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

var (
	ErrClaimed     = errors.New("an admin is already bound")
	ErrLastPasskey = errors.New("can't remove the last passkey")
)

// AdminIdentityCount is the number of bound admin identities.
func (s *Store) AdminIdentityCount(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_identities`).Scan(&n)
	return n, err
}

// IsAdminIdentity reports whether provider/subject is bound as the admin.
func (s *Store) IsAdminIdentity(ctx context.Context, provider, subject string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_identities WHERE provider = ? AND subject = ?`,
		provider, subject).Scan(&n)
	return n > 0, err
}

// ClaimAdmin binds the first admin identity. It inserts only into an empty
// table, in one statement, so two racing claims can't both win: the loser
// gets ErrClaimed.
func (s *Store) ClaimAdmin(ctx context.Context, provider, subject, label string) error {
	res, err := s.db.ExecContext(ctx, `INSERT INTO admin_identities (provider, subject, label, created_at)
		SELECT ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM admin_identities)`,
		provider, subject, label, time.Now().Unix())
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrClaimed
	}
	return nil
}

// AddAdminIdentity binds another identity to the (already signed-in) admin.
// Binding one that is already bound is a no-op.
func (s *Store) AddAdminIdentity(ctx context.Context, provider, subject, label string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO admin_identities (provider, subject, label, created_at)
		VALUES (?, ?, ?, ?) ON CONFLICT (provider, subject) DO NOTHING`, provider, subject, label, time.Now().Unix())
	return err
}

// Passkey is a stored WebAuthn credential of the passkey provider.
type Passkey struct {
	ID           int64
	CredentialID []byte
	UserHandle   string
	PublicKey    []byte
	SignCount    uint32
	Flags        byte
	Transports   []string
	Label        string
	CreatedAt    time.Time
	LastUsedAt   *time.Time
}

const passkeyCols = `id, credential_id, user_handle, public_key, sign_count, flags, transports, label, created_at, last_used_at`

func scanPasskey(row interface{ Scan(...any) error }) (*Passkey, error) {
	var p Passkey
	var transports string
	var created int64
	var used sql.NullInt64
	err := row.Scan(&p.ID, &p.CredentialID, &p.UserHandle, &p.PublicKey, &p.SignCount, &p.Flags, &transports,
		&p.Label, &created, &used)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if transports != "" {
		p.Transports = strings.Split(transports, ",")
	}
	p.CreatedAt = time.Unix(created, 0).UTC()
	if used.Valid {
		t := time.Unix(used.Int64, 0).UTC()
		p.LastUsedAt = &t
	}
	return &p, nil
}

// AddPasskey stores a newly registered credential.
func (s *Store) AddPasskey(ctx context.Context, p *Passkey) error {
	p.CreatedAt = time.Now().UTC().Truncate(time.Second)
	res, err := s.db.ExecContext(ctx, `INSERT INTO passkey_credentials
		(credential_id, user_handle, public_key, sign_count, flags, transports, label, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, p.CredentialID, p.UserHandle, p.PublicKey, p.SignCount, p.Flags,
		strings.Join(p.Transports, ","), p.Label, p.CreatedAt.Unix())
	if err != nil {
		return err
	}
	p.ID, err = res.LastInsertId()
	return err
}

// PasskeyByCredentialID looks a credential up by its WebAuthn id.
func (s *Store) PasskeyByCredentialID(ctx context.Context, credID []byte) (*Passkey, error) {
	return scanPasskey(s.db.QueryRowContext(ctx, `SELECT `+passkeyCols+` FROM passkey_credentials WHERE credential_id = ?`, credID))
}

// Passkeys lists every stored credential, oldest first; handle != "" narrows
// it to one passkey identity.
func (s *Store) Passkeys(ctx context.Context, handle string) ([]Passkey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+passkeyCols+` FROM passkey_credentials
		WHERE ? = '' OR user_handle = ? ORDER BY id`, handle, handle)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Passkey
	for rows.Next() {
		p, err := scanPasskey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

// TouchPasskey records a successful login with the credential.
func (s *Store) TouchPasskey(ctx context.Context, id int64, signCount uint32, flags byte) error {
	_, err := s.db.ExecContext(ctx, `UPDATE passkey_credentials SET sign_count = ?, flags = ?, last_used_at = ? WHERE id = ?`,
		signCount, flags, time.Now().Unix(), id)
	return err
}

// DeletePasskey removes a credential, refusing (ErrLastPasskey) to remove the
// last one so the admin can't lock themselves out.
func (s *Store) DeletePasskey(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM passkey_credentials
		WHERE id = ? AND (SELECT COUNT(*) FROM passkey_credentials) > 1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return nil
	}
	var exists int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM passkey_credentials WHERE id = ?`, id).Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		return ErrNotFound
	}
	return ErrLastPasskey
}

// ForgetPasskey removes a credential unconditionally: a registration whose
// identity then failed to bind.
func (s *Store) ForgetPasskey(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM passkey_credentials WHERE id = ?`, id)
	return err
}

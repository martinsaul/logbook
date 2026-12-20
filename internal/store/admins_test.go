package store

import (
	"context"
	"errors"
	"testing"
)

// Only the first claim binds; later identities need a signed-in admin.
func TestClaimAdminOnce(t *testing.T) {
	st := open(t)
	ctx := context.Background()
	if err := st.ClaimAdmin(ctx, "passkey", "h1", "Laptop"); err != nil {
		t.Fatal(err)
	}
	if err := st.ClaimAdmin(ctx, "exchange", "s2", ""); !errors.Is(err, ErrClaimed) {
		t.Fatalf("second claim: %v", err)
	}
	if err := st.AddAdminIdentity(ctx, "exchange", "s2", ""); err != nil {
		t.Fatal(err)
	}
	if err := st.AddAdminIdentity(ctx, "exchange", "s2", ""); err != nil { // idempotent
		t.Fatal(err)
	}
	if n, _ := st.AdminIdentityCount(ctx); n != 2 {
		t.Fatalf("count %d", n)
	}
	if ok, _ := st.IsAdminIdentity(ctx, "passkey", "s2"); ok {
		t.Fatal("subject matched across providers")
	}
}

func TestPasskeysNeverRemoveLast(t *testing.T) {
	st := open(t)
	ctx := context.Background()
	a := &Passkey{CredentialID: []byte{1}, UserHandle: "h", PublicKey: []byte{9}, Transports: []string{"internal", "hybrid"}, Label: "A"}
	b := &Passkey{CredentialID: []byte{2}, UserHandle: "h", PublicKey: []byte{9}, Label: "B"}
	st.AddPasskey(ctx, a)
	st.AddPasskey(ctx, b)
	if err := st.AddPasskey(ctx, &Passkey{CredentialID: []byte{1}, UserHandle: "h", PublicKey: []byte{9}}); err == nil {
		t.Fatal("duplicate credential id stored")
	}
	got, err := st.PasskeyByCredentialID(ctx, []byte{1})
	if err != nil || got.Label != "A" || len(got.Transports) != 2 {
		t.Fatalf("%+v %v", got, err)
	}
	if err := st.TouchPasskey(ctx, a.ID, 7, 0x1d); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.PasskeyByCredentialID(ctx, []byte{1}); got.SignCount != 7 || got.Flags != 0x1d || got.LastUsedAt == nil {
		t.Fatalf("touch: %+v", got)
	}
	if err := st.DeletePasskey(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.DeletePasskey(ctx, b.ID); !errors.Is(err, ErrLastPasskey) {
		t.Fatalf("last: %v", err)
	}
	if err := st.DeletePasskey(ctx, a.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("gone: %v", err)
	}
}

package crypto

import (
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/nieyuanhong/mb/internal/protocol"
)

func TestSealOpenAndSecurityProperties(t *testing.T) {
	master, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	workKey, err := DeriveQueueKey(master, "work")
	if err != nil {
		t.Fatal(err)
	}
	iiKey, err := DeriveQueueKey(master, "ii")
	if err != nil {
		t.Fatal(err)
	}

	now := time.Unix(1800000000, 0)
	msg := &protocol.Message{
		ID:   "msg-001",
		TS:   now.Unix(),
		Exp:  now.Add(120 * time.Second).Unix(),
		From: "cli-test",
		Kind: "exec",
		Body: json.RawMessage(`{"cmd":"echo hi"}`),
	}

	env, err := Seal(workKey, "work", 120, msg)
	if err != nil {
		t.Fatalf("Seal failed: %v", err)
	}

	guard := NewReplayGuard(100)

	// 1. Valid decrypt succeeds
	got, err := Open(workKey, "work", env, guard, now.Add(5*time.Second))
	if err != nil {
		t.Fatalf("Open valid envelope failed: %v", err)
	}
	if got.ID != msg.ID || got.From != msg.From || string(got.Body) != string(msg.Body) {
		t.Fatalf("decrypted mismatch: got %+v", got)
	}

	// 2. Replay of exact same envelope MUST fail
	if _, err := Open(workKey, "work", env, guard, now.Add(6*time.Second)); err == nil {
		t.Fatal("expected replay error, got nil")
	}

	// 3. Wrong node key MUST fail
	if _, err := Open(iiKey, "work", env, nil, now); err == nil {
		t.Fatal("expected wrong-key decryption error, got nil")
	}

	// 4. Malicious relay redirecting envelope to another queue MUST fail AAD check
	redirected := *env
	redirected.To = "ii"
	if _, err := Open(workKey, "ii", &redirected, nil, now); err == nil {
		t.Fatal("expected AAD mismatch when relay redirects queue, got nil")
	}

	// 5. Bit flip tamper in ciphertext MUST fail
	raw, _ := base64.StdEncoding.DecodeString(env.Box)
	raw[len(raw)-1] ^= 0x01
	tampered := *env
	tampered.Box = base64.StdEncoding.EncodeToString(raw)
	if _, err := Open(workKey, "work", &tampered, nil, now); err == nil {
		t.Fatal("expected tamper authentication error, got nil")
	}

	// 6. Expired envelope MUST fail
	if _, err := Open(workKey, "work", env, nil, now.Add(121*time.Second)); err == nil {
		t.Fatal("expected expiration error, got nil")
	}

	// 7. Far-future timestamp MUST fail
	if _, err := Open(workKey, "work", env, nil, now.Add(-120*time.Second)); err == nil {
		t.Fatal("expected future-timestamp error, got nil")
	}
}

func TestBeaconRawSealOpen(t *testing.T) {
	key, err := DeriveBeaconKey("test-ingress-token-123456")
	if err != nil {
		t.Fatal(err)
	}
	box, err := SealRaw(key, "mb-beacon:primary", []byte(`{"url":"https://abc.trycloudflare.com"}`))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := OpenRaw(key, "mb-beacon:primary", box)
	if err != nil {
		t.Fatalf("OpenRaw valid failed: %v", err)
	}
	if string(plain) != `{"url":"https://abc.trycloudflare.com"}` {
		t.Fatalf("unexpected plaintext: %s", string(plain))
	}
	if _, err := OpenRaw(key, "mb-beacon:secondary", box); err == nil {
		t.Fatal("expected AAD mismatch for wrong beacon slot")
	}
}

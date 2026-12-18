package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/nieyuanhong/mb/internal/protocol"
)

const (
	BoxVersion  byte = 0x01
	KeySize          = 32
	NonceSize        = 12
	MaxFutureSkew    = 60   // seconds a message timestamp may be ahead of local clock
	MaxMessageTTL    = 3600 // max allowed exp - ts window (seconds)
)

// GenerateKey returns a cryptographically random 32-byte key.
func GenerateKey() ([]byte, error) {
	key := make([]byte, KeySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	return key, nil
}

// RandomHex returns n random bytes hex-encoded (length 2*n).
func RandomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// ParseKeyHex decodes a 64-char hex string into a 32-byte key.
func ParseKeyHex(s string) ([]byte, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("invalid hex key: %w", err)
	}
	if len(b) != KeySize {
		return nil, fmt.Errorf("key must be %d bytes (%d hex chars), got %d bytes", KeySize, KeySize*2, len(b))
	}
	return b, nil
}

// DeriveQueueKey derives an isolated 32-byte key for a specific queue/node from a master key via HKDF-SHA256.
// Nodes only receive their own derived queue key(s), never the master key.
func DeriveQueueKey(masterKey []byte, queue string) ([]byte, error) {
	if len(masterKey) != KeySize {
		return nil, fmt.Errorf("master key must be %d bytes", KeySize)
	}
	if queue == "" {
		return nil, errors.New("queue name required for key derivation")
	}
	return hkdf.Key(sha256.New, masterKey, nil, "mb-v1:queue:"+queue, KeySize)
}

// DeriveBeaconKey derives a 32-byte AES-256-GCM key from a shared relay ingress token
// for encrypting dynamic tunnel endpoint beacons without ever placing MB_MASTER_KEY on relays.
func DeriveBeaconKey(secret string) ([]byte, error) {
	if secret == "" {
		return nil, errors.New("beacon secret is required")
	}
	return hkdf.Key(sha256.New, []byte(secret), nil, "mb-v1:beacon", KeySize)
}

// SealRaw encrypts arbitrary plaintext bytes with AES-256-GCM and AAD, returning base64(version || nonce || ct).
func SealRaw(key []byte, aad string, plaintext []byte) (string, error) {
	if len(key) != KeySize {
		return "", fmt.Errorf("key must be %d bytes", KeySize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nil, nonce, plaintext, []byte(aad))
	raw := make([]byte, 1+NonceSize+len(ct))
	raw[0] = BoxVersion
	copy(raw[1:1+NonceSize], nonce)
	copy(raw[1+NonceSize:], ct)
	return base64.StdEncoding.EncodeToString(raw), nil
}

// OpenRaw decrypts and authenticates a base64 box produced by SealRaw using key and AAD.
func OpenRaw(key []byte, aad string, boxB64 string) ([]byte, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("key must be %d bytes", KeySize)
	}
	raw, err := base64.StdEncoding.DecodeString(boxB64)
	if err != nil {
		return nil, fmt.Errorf("invalid base64 box: %w", err)
	}
	if len(raw) < 1+NonceSize+16 {
		return nil, errors.New("box too short")
	}
	if raw[0] != BoxVersion {
		return nil, fmt.Errorf("unsupported box version: 0x%02x", raw[0])
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := raw[1 : 1+NonceSize]
	ct := raw[1+NonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ct, []byte(aad))
	if err != nil {
		return nil, fmt.Errorf("authentication/decryption failed: %w", err)
	}
	return plaintext, nil
}

// Seal encrypts msg with AES-256-GCM binding `to` as AAD, returning a wire Envelope.
func Seal(key []byte, to string, ttl int, msg *protocol.Message) (*protocol.Envelope, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("key must be %d bytes", KeySize)
	}
	if to == "" {
		return nil, errors.New("target queue 'to' is required")
	}
	plaintext, err := json.Marshal(msg)
	if err != nil {
		return nil, fmt.Errorf("marshal message: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	ct := gcm.Seal(nil, nonce, plaintext, []byte(to))
	raw := make([]byte, 1+NonceSize+len(ct))
	raw[0] = BoxVersion
	copy(raw[1:1+NonceSize], nonce)
	copy(raw[1+NonceSize:], ct)

	return &protocol.Envelope{
		To:  to,
		TTL: ttl,
		Box: base64.StdEncoding.EncodeToString(raw),
	}, nil
}

// Open decrypts and authenticates an Envelope using key and AAD=expectedTo.
// It also validates timestamp freshness, expiration, and replay protection (if guard != nil).
func Open(key []byte, expectedTo string, env *protocol.Envelope, guard *ReplayGuard, now time.Time) (*protocol.Message, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("key must be %d bytes", KeySize)
	}
	if env == nil || env.Box == "" {
		return nil, errors.New("empty envelope")
	}
	if env.To != expectedTo {
		return nil, fmt.Errorf("envelope queue mismatch: got %q, expected %q", env.To, expectedTo)
	}

	raw, err := base64.StdEncoding.DecodeString(env.Box)
	if err != nil {
		return nil, fmt.Errorf("invalid base64 box: %w", err)
	}
	if len(raw) < 1+NonceSize+16 {
		return nil, errors.New("box too short")
	}
	if raw[0] != BoxVersion {
		return nil, fmt.Errorf("unsupported box version: 0x%02x", raw[0])
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := raw[1 : 1+NonceSize]
	ct := raw[1+NonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ct, []byte(expectedTo))
	if err != nil {
		return nil, fmt.Errorf("authentication/decryption failed: %w", err)
	}

	var msg protocol.Message
	if err := json.Unmarshal(plaintext, &msg); err != nil {
		return nil, fmt.Errorf("invalid message JSON: %w", err)
	}
	if msg.ID == "" {
		return nil, errors.New("message missing id")
	}

	nowSec := now.Unix()
	if msg.TS <= 0 || msg.Exp <= 0 {
		return nil, errors.New("message missing ts or exp")
	}
	if msg.TS > nowSec+MaxFutureSkew {
		return nil, fmt.Errorf("message timestamp too far in future (%d > %d)", msg.TS, nowSec+MaxFutureSkew)
	}
	if nowSec > msg.Exp {
		return nil, fmt.Errorf("message expired (%d > %d)", nowSec, msg.Exp)
	}
	if msg.Exp-msg.TS > MaxMessageTTL {
		return nil, fmt.Errorf("message ttl window %ds exceeds max %ds", msg.Exp-msg.TS, MaxMessageTTL)
	}

	if guard != nil {
		if !guard.CheckAndRemember(msg.ID, msg.Exp+MaxFutureSkew, nowSec) {
			return nil, fmt.Errorf("replayed message id: %s", msg.ID)
		}
	}
	return &msg, nil
}

// ReplayGuard tracks seen message IDs until their expiration to block replay attacks.
type ReplayGuard struct {
	mu      sync.Mutex
	seen    map[string]int64 // id -> expireUnix
	maxSize int
}

func NewReplayGuard(maxSize int) *ReplayGuard {
	if maxSize <= 0 {
		maxSize = 10000
	}
	return &ReplayGuard{
		seen:    make(map[string]int64),
		maxSize: maxSize,
	}
}

// CheckAndRemember returns true if id has NOT been seen before, and records it.
func (g *ReplayGuard) CheckAndRemember(id string, expireUnix int64, nowUnix int64) bool {
	g.mu.Lock()
	defer g.mu.Unlock()

	// Lazy prune if growing large
	if len(g.seen) >= g.maxSize {
		for k, exp := range g.seen {
			if exp < nowUnix {
				delete(g.seen, k)
			}
		}
	}
	if exp, ok := g.seen[id]; ok && exp >= nowUnix {
		return false
	}
	g.seen[id] = expireUnix
	return true
}

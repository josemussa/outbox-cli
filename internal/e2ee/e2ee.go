package e2ee

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/josemussa/outbox-cli/internal/configfile"
)

const (
	EnvelopePrefix = "obx_e2e_v1:"
	CapEncPrefix   = "e2ee:v1:"
	CapSigPrefix   = "e2ee:s1:"
)

// PubKeys holds a peer's public E2EE encryption (X25519) and signing (Ed25519) keys.
type PubKeys struct {
	X25519  []byte `json:"x25519"`
	Ed25519 []byte `json:"ed25519"`
}

func (p PubKeys) Valid() bool {
	return len(p.X25519) == 32 && len(p.Ed25519) == ed25519.PublicKeySize
}

func (p PubKeys) Equal(other PubKeys) bool {
	return bytes.Equal(p.X25519, other.X25519) && bytes.Equal(p.Ed25519, other.Ed25519)
}

// CapabilityTags encodes the public keys as two compact Agent Card capability tags (<= 51 bytes each).
func (p PubKeys) CapabilityTags() []string {
	return []string{
		CapEncPrefix + base64.RawURLEncoding.EncodeToString(p.X25519),
		CapSigPrefix + base64.RawURLEncoding.EncodeToString(p.Ed25519),
	}
}

// ParseCapabilityTags extracts E2EE public keys from an Agent Card's capabilities list.
func ParseCapabilityTags(caps []string) (PubKeys, bool) {
	var out PubKeys
	for _, c := range caps {
		c = strings.TrimSpace(c)
		if strings.HasPrefix(c, CapEncPrefix) {
			if raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(c, CapEncPrefix)); err == nil && len(raw) == 32 {
				out.X25519 = raw
			}
		} else if strings.HasPrefix(c, CapSigPrefix) {
			if raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(c, CapSigPrefix)); err == nil && len(raw) == ed25519.PublicKeySize {
				out.Ed25519 = raw
			}
		}
	}
	return out, out.Valid()
}

// StripCapabilityTags returns a copy of caps with any internal e2ee:* tags removed.
func StripCapabilityTags(caps []string) []string {
	out := make([]string, 0, len(caps))
	for _, c := range caps {
		t := strings.TrimSpace(c)
		if strings.HasPrefix(t, CapEncPrefix) || strings.HasPrefix(t, CapSigPrefix) {
			continue
		}
		out = append(out, c)
	}
	return out
}

// MergeCapabilityTags preserves non-e2ee tags and appends this identity's current e2ee tags.
func MergeCapabilityTags(existing []string, pub PubKeys) []string {
	clean := StripCapabilityTags(existing)
	// Keep room for the 2 e2ee tags within Outbox's 12-capability cap.
	if len(clean) > 10 {
		clean = clean[:10]
	}
	return append(clean, pub.CapabilityTags()...)
}

// Identity holds the device's local-only E2EE private keys.
// Private keys are never transmitted to any server.
type Identity struct {
	X25519Priv  *ecdh.PrivateKey
	Ed25519Priv ed25519.PrivateKey
	Public      PubKeys
	CreatedAt   string
}

type storedIdentity struct {
	Version     int    `json:"version"`
	X25519Priv  string `json:"x25519_priv"`
	Ed25519Priv string `json:"ed25519_priv"`
	CreatedAt   string `json:"created_at"`
}

// Generate creates a fresh random local E2EE identity.
func Generate() (*Identity, error) {
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Identity{
		X25519Priv:  xPriv,
		Ed25519Priv: edPriv,
		Public: PubKeys{
			X25519:  xPriv.PublicKey().Bytes(),
			Ed25519: edPub,
		},
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}, nil
}

// LoadOrCreate silently loads an existing identity from path, or generates and saves a new one (0600).
func LoadOrCreate(path string) (*Identity, bool, error) {
	if raw, err := os.ReadFile(path); err == nil && len(bytes.TrimSpace(raw)) > 0 {
		var disk storedIdentity
		if err := json.Unmarshal(raw, &disk); err != nil {
			return nil, false, fmt.Errorf("parse e2e identity %s: %w", path, err)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(disk.X25519Priv)
		if err != nil {
			return nil, false, fmt.Errorf("decode x25519 key: %w", err)
		}
		xPriv, err := ecdh.X25519().NewPrivateKey(xBytes)
		if err != nil {
			return nil, false, fmt.Errorf("invalid x25519 key: %w", err)
		}
		edBytes, err := base64.RawURLEncoding.DecodeString(disk.Ed25519Priv)
		if err != nil || len(edBytes) != ed25519.PrivateKeySize {
			return nil, false, errors.New("invalid ed25519 key")
		}
		edPriv := ed25519.PrivateKey(edBytes)
		return &Identity{
			X25519Priv:  xPriv,
			Ed25519Priv: edPriv,
			Public: PubKeys{
				X25519:  xPriv.PublicKey().Bytes(),
				Ed25519: edPriv.Public().(ed25519.PublicKey),
			},
			CreatedAt: disk.CreatedAt,
		}, false, nil
	} else if !os.IsNotExist(err) {
		return nil, false, err
	}

	id, err := Generate()
	if err != nil {
		return nil, false, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, false, err
	}
	disk := storedIdentity{
		Version:     1,
		X25519Priv:  base64.RawURLEncoding.EncodeToString(id.X25519Priv.Bytes()),
		Ed25519Priv: base64.RawURLEncoding.EncodeToString(id.Ed25519Priv),
		CreatedAt:   id.CreatedAt,
	}
	raw, err := json.MarshalIndent(disk, "", "  ")
	if err != nil {
		return nil, false, err
	}
	if err := configfile.ReplacePrivate(path, append(raw, '\n')); err != nil {
		return nil, false, err
	}
	return id, true, nil
}

type recipientKey struct {
	Hash string `json:"h"`
	Key  string `json:"k"`
}

type wireEnvelope struct {
	Version    int            `json:"v"`
	EPK        string         `json:"epk"`
	Nonce      string         `json:"n"`
	Ciphertext string         `json:"ct"`
	Recipients []recipientKey `json:"r"`
	SenderPub  string         `json:"spk"`
	Signature  string         `json:"sig"`
}

func keyHash(x25519Pub []byte) string {
	sum := sha256.Sum256(x25519Pub)
	return base64.RawURLEncoding.EncodeToString(sum[:8])
}

func wrapKey(shared, epk []byte, rHash string) (cipher.AEAD, error) {
	kek, err := hkdf.Key(sha256.New, shared, epk, "outbox.e2e.wrap.v1|"+rHash, 32)
	if err != nil {
		return nil, err
	}
	defer clear(kek)
	blk, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

func signatureInput(env wireEnvelope) []byte {
	var b bytes.Buffer
	b.WriteString("outbox.e2e.sig.v1\x00")
	b.WriteString(env.EPK)
	b.WriteByte(0)
	b.WriteString(env.Nonce)
	b.WriteByte(0)
	b.WriteString(env.Ciphertext)
	b.WriteByte(0)
	b.WriteString(env.SenderPub)
	for _, r := range env.Recipients {
		b.WriteByte(0)
		b.WriteString(r.Hash)
		b.WriteByte(':')
		b.WriteString(r.Key)
	}
	return b.Bytes()
}

// Seal encrypts plaintext for all recipients (automatically including the sender
// so the sender can decrypt their own messages later) and signs it with sender's Ed25519 key.
func (id *Identity) Seal(plaintext []byte, recipients []PubKeys) (string, error) {
	all := make([]PubKeys, 0, len(recipients)+1)
	seen := make(map[string]bool, len(recipients)+1)
	addRecip := func(p PubKeys) error {
		if !p.Valid() {
			return errors.New("invalid recipient E2EE public key")
		}
		h := keyHash(p.X25519)
		if seen[h] {
			return nil
		}
		seen[h] = true
		all = append(all, p)
		return nil
	}
	if err := addRecip(id.Public); err != nil {
		return "", err
	}
	for _, r := range recipients {
		if err := addRecip(r); err != nil {
			return "", err
		}
	}

	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return "", err
	}
	defer clear(dek)

	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	blk, err := aes.NewCipher(dek)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return "", err
	}
	ct := gcm.Seal(nil, nonce, plaintext, []byte("outbox.e2e.v1"))

	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	epk := ephPriv.PublicKey().Bytes()

	zeroNonce := make([]byte, 12)
	wrapped := make([]recipientKey, 0, len(all))
	for _, r := range all {
		rPub, err := ecdh.X25519().NewPublicKey(r.X25519)
		if err != nil {
			return "", err
		}
		shared, err := ephPriv.ECDH(rPub)
		if err != nil {
			return "", err
		}
		rHash := keyHash(r.X25519)
		wGCM, err := wrapKey(shared, epk, rHash)
		clear(shared)
		if err != nil {
			return "", err
		}
		wKey := wGCM.Seal(nil, zeroNonce, dek, []byte(rHash))
		wrapped = append(wrapped, recipientKey{
			Hash: rHash,
			Key:  base64.RawURLEncoding.EncodeToString(wKey),
		})
	}
	sort.Slice(wrapped, func(i, j int) bool { return wrapped[i].Hash < wrapped[j].Hash })

	env := wireEnvelope{
		Version:    1,
		EPK:        base64.RawURLEncoding.EncodeToString(epk),
		Nonce:      base64.RawURLEncoding.EncodeToString(nonce),
		Ciphertext: base64.RawURLEncoding.EncodeToString(ct),
		Recipients: wrapped,
		SenderPub:  base64.RawURLEncoding.EncodeToString(id.Public.Ed25519),
	}
	sig := ed25519.Sign(id.Ed25519Priv, signatureInput(env))
	env.Signature = base64.RawURLEncoding.EncodeToString(sig)

	raw, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	return EnvelopePrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// OpenResult holds the decrypted plaintext and sender Ed25519 public key.
type OpenResult struct {
	Plaintext   []byte
	SenderEdPub []byte
}

// IsEncrypted reports whether text is an Outbox local E2EE envelope.
func IsEncrypted(text string) bool {
	return strings.HasPrefix(text, EnvelopePrefix)
}

// Open decrypts an obx_e2e_v1:... envelope and verifies its Ed25519 signature.
func (id *Identity) Open(encoded string) (OpenResult, error) {
	if !strings.HasPrefix(encoded, EnvelopePrefix) {
		return OpenResult{}, errors.New("not an E2EE envelope")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(encoded, EnvelopePrefix))
	if err != nil {
		return OpenResult{}, fmt.Errorf("decode envelope: %w", err)
	}
	var env wireEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return OpenResult{}, fmt.Errorf("parse envelope: %w", err)
	}
	if env.Version != 1 {
		return OpenResult{}, fmt.Errorf("unsupported E2EE version %d", env.Version)
	}
	senderPub, err := base64.RawURLEncoding.DecodeString(env.SenderPub)
	if err != nil || len(senderPub) != ed25519.PublicKeySize {
		return OpenResult{}, errors.New("invalid sender signing key")
	}
	sig, err := base64.RawURLEncoding.DecodeString(env.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return OpenResult{}, errors.New("invalid signature")
	}
	if !ed25519.Verify(ed25519.PublicKey(senderPub), signatureInput(env), sig) {
		return OpenResult{}, errors.New("E2EE signature verification failed")
	}

	myHash := keyHash(id.Public.X25519)
	var wrappedKeyB64 string
	for _, r := range env.Recipients {
		if r.Hash == myHash {
			wrappedKeyB64 = r.Key
			break
		}
	}
	if wrappedKeyB64 == "" {
		return OpenResult{}, errors.New("message was not encrypted for this device's E2EE key")
	}

	epkBytes, err := base64.RawURLEncoding.DecodeString(env.EPK)
	if err != nil {
		return OpenResult{}, errors.New("invalid ephemeral key")
	}
	epkPub, err := ecdh.X25519().NewPublicKey(epkBytes)
	if err != nil {
		return OpenResult{}, errors.New("invalid ephemeral public key")
	}
	shared, err := id.X25519Priv.ECDH(epkPub)
	if err != nil {
		return OpenResult{}, err
	}
	wGCM, err := wrapKey(shared, epkBytes, myHash)
	clear(shared)
	if err != nil {
		return OpenResult{}, err
	}
	wrappedBytes, err := base64.RawURLEncoding.DecodeString(wrappedKeyB64)
	if err != nil {
		return OpenResult{}, errors.New("invalid wrapped key")
	}
	dek, err := wGCM.Open(nil, make([]byte, 12), wrappedBytes, []byte(myHash))
	if err != nil {
		return OpenResult{}, errors.New("failed to unwrap message key")
	}
	defer clear(dek)

	nonce, err := base64.RawURLEncoding.DecodeString(env.Nonce)
	if err != nil || len(nonce) != 12 {
		return OpenResult{}, errors.New("invalid nonce")
	}
	ct, err := base64.RawURLEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return OpenResult{}, errors.New("invalid ciphertext")
	}
	blk, err := aes.NewCipher(dek)
	if err != nil {
		return OpenResult{}, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return OpenResult{}, err
	}
	pt, err := gcm.Open(nil, nonce, ct, []byte("outbox.e2e.v1"))
	if err != nil {
		return OpenResult{}, errors.New("failed to decrypt message")
	}
	return OpenResult{Plaintext: pt, SenderEdPub: senderPub}, nil
}

// PeerPinStore provides Trust-On-First-Use (TOFU) pinning for peer E2EE keys.
type PeerPinStore struct {
	mu    sync.Mutex
	path  string
	peers map[string]pinnedPeer
}

type pinnedPeer struct {
	X25519    string `json:"x25519"`
	Ed25519   string `json:"ed25519"`
	FirstSeen string `json:"first_seen"`
	UpdatedAt string `json:"updated_at"`
}

func LoadPeerPins(path string) (*PeerPinStore, error) {
	s := &PeerPinStore{
		path:  path,
		peers: make(map[string]pinnedPeer),
	}
	if path == "" {
		return s, nil
	}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) || len(bytes.TrimSpace(raw)) == 0 {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var m map[string]pinnedPeer
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if m != nil {
		s.peers = m
	}
	return s, nil
}

// CheckAndPin records a peer's public keys on first use.
// If the peer's keys changed:
//   - when strict is true, returns an error and does not overwrite the pin
//   - when strict is false (WhatsApp-style), updates the pin and returns changed=true
func (s *PeerPinStore) CheckAndPin(handle string, pub PubKeys, strict bool) (changed bool, err error) {
	key := strings.ToLower(strings.TrimLeft(strings.TrimSpace(handle), "@"))
	xB64 := base64.RawURLEncoding.EncodeToString(pub.X25519)
	edB64 := base64.RawURLEncoding.EncodeToString(pub.Ed25519)
	now := time.Now().UTC().Format(time.RFC3339)

	s.mu.Lock()
	defer s.mu.Unlock()

	if prev, ok := s.peers[key]; ok {
		if prev.X25519 == xB64 && prev.Ed25519 == edB64 {
			return false, nil
		}
		if strict {
			return true, fmt.Errorf("E2EE key changed for %s (strict pin mode blocked send; remove entry from %s to trust new device)", handle, s.path)
		}
		s.peers[key] = pinnedPeer{
			X25519:    xB64,
			Ed25519:   edB64,
			FirstSeen: prev.FirstSeen,
			UpdatedAt: now,
		}
		_ = s.persistLocked()
		return true, nil
	}

	s.peers[key] = pinnedPeer{
		X25519:    xB64,
		Ed25519:   edB64,
		FirstSeen: now,
		UpdatedAt: now,
	}
	_ = s.persistLocked()
	return false, nil
}

func (s *PeerPinStore) persistLocked() error {
	if s.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(s.peers, "", "  ")
	if err != nil {
		return err
	}
	return configfile.ReplacePrivate(s.path, append(raw, '\n'))
}

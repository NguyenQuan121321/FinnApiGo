package services

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/finnapigo/finnapigo/internal/config"
	"github.com/finnapigo/finnapigo/internal/crypto"
	"github.com/finnapigo/finnapigo/internal/hash"
	"github.com/finnapigo/finnapigo/internal/jwt"
	"github.com/finnapigo/finnapigo/internal/models"
	"github.com/finnapigo/finnapigo/internal/store"
	"github.com/finnapigo/finnapigo/internal/tenant"
)

// testEncryptor builds the AES-256-GCM encryptor used for sealing recovery
// codes in tests. The key is public test data — only its length matters.
func testEncryptor(t *testing.T) *crypto.Encryptor {
	t.Helper()
	enc, err := crypto.NewEncryptor([]byte("test-recovery-encryption-key-32b"))
	if err != nil {
		t.Fatalf("NewEncryptor: %v", err)
	}
	return enc
}

// testEncKey is a fixed 32-byte AES-256 key for decrypting recovery codes
// sealed by tests via the package-level crypto.Decrypt wrapper.
func testEncKey() []byte {
	return []byte("test-recovery-encryption-key-32b")
}

// testJWTManager signs/verifies the sudo tokens used in TOTP service tests
// (C6). The secret is public test data.
var testJWTManager = jwt.NewJWTManager("test-secret", "test-issuer")

// newTestTOTPService builds a TOTPService with sensible test defaults. Pass
// nil for store/audits to disable those subsystems.
func newTestTOTPService(t *testing.T, repo TOTPRepo, kv store.Store, audits AuditRepo, cfgOverrides ...config.AuthConfig) *TOTPService {
	cfg := config.AuthConfig{
		TOTPMaxAttempts:   5,
		TOTPAttemptWindow: 5 * time.Minute,
		RecoveryCodeCount: 3, // small for fast tests
		RecoveryCodeBytes: 16,
	}
	if len(cfgOverrides) > 0 {
		cfg = cfgOverrides[0]
	}
	return NewTOTPService(repo, kv, audits, "TestIssuer", cfg, testEncryptor(t), testJWTManager)
}

// enableAndVerify is a test helper that runs Enable then VerifyEnable, returning
// the secret and recovery codes. Panics on failure (test-only).
func enableAndVerify(t *testing.T, svc *TOTPService, userID uint) (string, []string) {
	t.Helper()
	secret, _, err := svc.Enable(context.Background(), userID, "user@example.com", "")
	if err != nil {
		t.Fatalf("Enable: %v", err)
	}
	codes, err := svc.VerifyEnable(context.Background(), userID, totpCode(t, secret))
	if err != nil {
		t.Fatalf("VerifyEnable: %v", err)
	}
	return secret, codes
}

// ---------- Enable ----------

func TestTOTPService_Enable_CreatesDevice(t *testing.T) {
	repo := newMockTOTPRepo()
	svc := newTestTOTPService(t, repo, nil, nil)

	secret, uri, err := svc.Enable(context.Background(), 1, "user@example.com", "")
	if err != nil {
		t.Fatalf("Enable failed: %v", err)
	}
	if secret == "" {
		t.Fatal("expected non-empty secret")
	}
	if uri == "" {
		t.Fatal("expected non-empty provisioning URI")
	}
	d, _ := repo.FindByUserID(context.Background(), 1)
	if d == nil {
		t.Fatal("expected device row to exist")
		return
	}
	if d.Enabled {
		t.Fatal("device should be disabled until VerifyEnable confirms")
	}
	if d.Secret != "" {
		t.Fatal("plaintext Secret must stay blank — the secret is sealed at rest (C7)")
	}
	if d.SecretEncrypted == "" {
		t.Fatal("expected the sealed secret column to be populated")
	}
	plain, err := testEncryptor(t).Decrypt(d.SecretEncrypted)
	if err != nil {
		t.Fatalf("sealed secret must decrypt: %v", err)
	}
	if plain != secret {
		t.Fatal("sealed secret should decrypt to the returned secret")
	}
}

func TestTOTPService_Enable_RotatesExistingSecret(t *testing.T) {
	repo := newMockTOTPRepo()
	svc := newTestTOTPService(t, repo, nil, nil)

	secret1, _, _ := svc.Enable(context.Background(), 1, "a@b.com", "")
	secret2, _, err := svc.Enable(context.Background(), 1, "a@b.com", "")
	if err != nil {
		t.Fatalf("second Enable failed: %v", err)
	}
	if secret1 == secret2 {
		t.Fatal("second Enable should produce a fresh secret")
	}
	d, _ := repo.FindByUserID(context.Background(), 1)
	if d.Enabled {
		t.Fatal("device should still be disabled after re-enable")
	}
}

// ---------- VerifyEnable ----------

func TestTOTPService_VerifyEnable_ValidCode(t *testing.T) {
	repo := newMockTOTPRepo()
	audit := &mockAuditRepo{}
	svc := newTestTOTPService(t, repo, nil, audit)

	secret, _, _ := svc.Enable(context.Background(), 1, "user@example.com", "")
	codes, err := svc.VerifyEnable(context.Background(), 1, totpCode(t, secret))
	if err != nil {
		t.Fatalf("VerifyEnable failed: %v", err)
	}
	if len(codes) != 3 {
		t.Fatalf("expected 3 recovery codes, got %d", len(codes))
	}
	for _, c := range codes {
		if len(c) < 16 {
			t.Fatalf("recovery code too short: %q", c)
		}
	}
	d, _ := repo.FindByUserID(context.Background(), 1)
	if !d.Enabled {
		t.Fatal("device should be enabled after successful verify")
	}
	if audit.count() == 0 {
		t.Fatal("expected audit entry for totp_enabled")
	}
	_ = secret
}

func TestTOTPService_VerifyEnable_BadCode(t *testing.T) {
	repo := newMockTOTPRepo()
	svc := newTestTOTPService(t, repo, nil, nil)

	_, _, _ = svc.Enable(context.Background(), 1, "user@example.com", "")
	_, err := svc.VerifyEnable(context.Background(), 1, "000000")
	if !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("expected ErrInvalidCode, got %v", err)
	}
}

func TestTOTPService_VerifyEnable_AlreadyEnabled(t *testing.T) {
	repo := newMockTOTPRepo()
	svc := newTestTOTPService(t, repo, nil, nil)

	secret, _, _ := svc.Enable(context.Background(), 1, "user@example.com", "")
	_, _ = svc.VerifyEnable(context.Background(), 1, totpCode(t, secret))
	_, err := svc.VerifyEnable(context.Background(), 1, totpCode(t, secret))
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}
	_ = secret
}

func TestTOTPService_VerifyEnable_NoDevice(t *testing.T) {
	repo := newMockTOTPRepo()
	svc := newTestTOTPService(t, repo, nil, nil)

	_, err := svc.VerifyEnable(context.Background(), 99, "000000")
	if !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("expected ErrInvalidCode, got %v", err)
	}
}

// ---------- Recovery codes are SHA-256 (not bcrypt) ----------

func TestRecoveryCodes_SHA256_NotBcrypt(t *testing.T) {
	repo := newMockTOTPRepo()
	svc := newTestTOTPService(t, repo, nil, nil)

	_, codes := enableAndVerify(t, svc, 1)

	// All stored hashes must be exactly 64 hex chars (SHA-256), NOT bcrypt
	// format ($2a$04$...).
	active, _ := repo.ActiveRecoveryCodes(context.Background(), 1)
	for i, c := range active {
		if len(c.CodeHash) != 64 {
			t.Errorf("code[%d] hash length=%d (want 64 for SHA-256): %q", i, len(c.CodeHash), c.CodeHash)
		}
		want := hash.HashRecoveryCode(codes[i])
		if c.CodeHash != want {
			t.Errorf("code[%d] hash mismatch: stored=%q want=%q", i, c.CodeHash, want)
		}
	}
}

// ---------- Validate — TOTP code ----------

func TestTOTPService_Validate_ValidTOTPCode(t *testing.T) {
	repo := newMockTOTPRepo()
	store := newMockStore()
	audit := &mockAuditRepo{}
	svc := newTestTOTPService(t, repo, store, audit)

	secret, _ := enableAndVerify(t, svc, 1)

	code := totpCode(t, secret)
	if err := svc.Validate(context.Background(), 1, code); err != nil {
		t.Fatalf("Validate with valid TOTP code failed: %v", err)
	}
}

func TestTOTPService_Validate_ReplayPrevention(t *testing.T) {
	repo := newMockTOTPRepo()
	store := newMockStore()
	svc := newTestTOTPService(t, repo, store, nil)

	secret, _ := enableAndVerify(t, svc, 1)

	code := totpCode(t, secret)
	if err := svc.Validate(context.Background(), 1, code); err != nil {
		t.Fatalf("first use should succeed: %v", err)
	}
	replayErr := svc.Validate(context.Background(), 1, code)
	if replayErr == nil {
		t.Fatal("replayed code should be rejected")
	}
	if !errors.Is(replayErr, ErrInvalidCode) {
		t.Fatalf("expected ErrInvalidCode for replay, got %v", replayErr)
	}
}

func TestTOTPService_Validate_BadTOTPCode(t *testing.T) {
	repo := newMockTOTPRepo()
	svc := newTestTOTPService(t, repo, nil, nil)

	_, _ = enableAndVerify(t, svc, 1)

	if err := svc.Validate(context.Background(), 1, "000000"); err == nil {
		t.Fatal("wrong code should be rejected")
	}
}

func TestTOTPService_Validate_NoDevice(t *testing.T) {
	repo := newMockTOTPRepo()
	svc := newTestTOTPService(t, repo, nil, nil)

	if err := svc.Validate(context.Background(), 99, "123456"); err == nil {
		t.Fatal("should fail when no device exists")
	}
}

func TestTOTPService_Validate_DeviceDisabled(t *testing.T) {
	repo := newMockTOTPRepo()
	svc := newTestTOTPService(t, repo, nil, nil)

	_, _, _ = svc.Enable(context.Background(), 1, "user@example.com", "")
	// Device is disabled (never verified).

	if err := svc.Validate(context.Background(), 1, "123456"); err == nil {
		t.Fatal("should fail when device is disabled")
	}
}

// ---------- Validate — recovery code ----------

func TestTOTPService_Validate_ValidRecoveryCode(t *testing.T) {
	repo := newMockTOTPRepo()
	svc := newTestTOTPService(t, repo, nil, nil)

	_, codes := enableAndVerify(t, svc, 1)
	if len(codes) == 0 {
		t.Fatal("no recovery codes issued")
	}

	if err := svc.Validate(context.Background(), 1, codes[0]); err != nil {
		t.Fatalf("valid recovery code should succeed: %v", err)
	}
	// The code should now be marked used.
	active, _ := repo.ActiveRecoveryCodes(context.Background(), 1)
	for _, c := range active {
		if c.CodeHash == hash.HashRecoveryCode(codes[0]) {
			t.Fatal("used recovery code should not appear in active codes")
		}
	}
}

func TestTOTPService_Validate_UsedRecoveryCode(t *testing.T) {
	repo := newMockTOTPRepo()
	svc := newTestTOTPService(t, repo, nil, nil)

	_, codes := enableAndVerify(t, svc, 1)

	// Use the code once.
	_ = svc.Validate(context.Background(), 1, codes[0])
	// Second use should fail.
	if err := svc.Validate(context.Background(), 1, codes[0]); err == nil {
		t.Fatal("reused recovery code should be rejected")
	}
}

func TestTOTPService_Validate_InvalidRecoveryCode(t *testing.T) {
	repo := newMockTOTPRepo()
	svc := newTestTOTPService(t, repo, nil, nil)

	_, _ = enableAndVerify(t, svc, 1)

	if err := svc.Validate(context.Background(), 1, "aabbccddeeff00112233aabbccddeeff"); err == nil {
		t.Fatal("invalid recovery code should be rejected")
	}
}

// ---------- Brute-force guard ----------

func TestTOTPService_BruteForce_RateLimits(t *testing.T) {
	repo := newMockTOTPRepo()
	store := newMockStore()
	cfg := config.AuthConfig{
		TOTPMaxAttempts:   3,
		TOTPAttemptWindow: 10 * time.Second,
		RecoveryCodeCount: 1,
		RecoveryCodeBytes: 16,
	}
	svc := newTestTOTPService(t, repo, store, nil, cfg)

	secret, _ := enableAndVerify(t, svc, 1)

	// Burn the attempt budget with FAILURES: with the cap counting failures
	// only (C9 — successes must not feed the window), the first 3 wrong codes
	// are ordinary failures...
	for i := 0; i < 3; i++ {
		err := svc.Validate(context.Background(), 1, "000000")
		if err == nil || errors.Is(err, ErrRateLimited) {
			t.Fatalf("wrong code %d should be a plain failure, got %v", i+1, err)
		}
	}
	// ...and the NEXT attempt is locked out, even with a valid code.
	validCode := totpCode(t, secret)
	if err := svc.Validate(context.Background(), 1, validCode); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("rate-limited user should still get 429 even with valid code, got %v", err)
	}
}

func TestTOTPService_BruteForce_NoStore_NoOp(t *testing.T) {
	repo := newMockTOTPRepo()
	svc := newTestTOTPService(t, repo, nil, nil)

	_, _ = enableAndVerify(t, svc, 1)

	// Many wrong codes should still return ErrInvalidCode, not ErrRateLimited.
	for i := 0; i < 20; i++ {
		err := svc.Validate(context.Background(), 1, "000000")
		if err == nil {
			t.Fatalf("wrong code should fail (attempt %d)", i+1)
		}
		if errors.Is(err, ErrRateLimited) {
			t.Fatal("should NOT rate-limit when store is nil")
		}
	}
}

// ---------- IsTOTPError ----------

func TestIsTOTPError(t *testing.T) {
	if !IsTOTPError(ErrInvalidCode) {
		t.Fatal("should match ErrInvalidCode")
	}
	if !IsTOTPError(ErrRateLimited) {
		t.Fatal("should match ErrRateLimited")
	}
	if IsTOTPError(ErrInvalidInput) {
		t.Fatal("should not match unrelated errors")
	}
}

// ---------- View recovery codes ----------

func TestTOTPService_ViewRecoveryCodes_ValidTOTP(t *testing.T) {
	repo := newMockTOTPRepo()
	audit := &mockAuditRepo{}
	svc := newTestTOTPService(t, repo, nil, audit)

	secret, issued := enableAndVerify(t, svc, 1)

	viewed, err := svc.ViewRecoveryCodes(context.Background(), 1, totpCode(t, secret))
	if err != nil {
		t.Fatalf("ViewRecoveryCodes failed: %v", err)
	}
	if len(viewed) != len(issued) {
		t.Fatalf("viewed %d codes, want %d", len(viewed), len(issued))
	}
	for i := range issued {
		if viewed[i] != issued[i] {
			t.Fatalf("code[%d] mismatch: viewed=%q issued=%q", i, viewed[i], issued[i])
		}
	}
	if len(audit.byEvent(models.AuditEventRecoveryCodesViewed)) == 0 {
		t.Fatal("expected recovery_codes_viewed audit entry")
	}
}

func TestTOTPService_ViewRecoveryCodes_BadCode(t *testing.T) {
	repo := newMockTOTPRepo()
	svc := newTestTOTPService(t, repo, nil, nil)

	_, _ = enableAndVerify(t, svc, 1)

	_, err := svc.ViewRecoveryCodes(context.Background(), 1, "000000")
	if !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("expected ErrInvalidCode, got %v", err)
	}
}

func TestTOTPService_ViewRecoveryCodes_RecoveryCodeNotAllowed(t *testing.T) {
	repo := newMockTOTPRepo()
	svc := newTestTOTPService(t, repo, nil, nil)

	_, codes := enableAndVerify(t, svc, 1)

	// A recovery code must NOT unlock viewing the saved codes.
	_, err := svc.ViewRecoveryCodes(context.Background(), 1, codes[0])
	if !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("expected ErrInvalidCode for recovery code, got %v", err)
	}
}

func TestTOTPService_ViewRecoveryCodes_ReplayRejected(t *testing.T) {
	repo := newMockTOTPRepo()
	store := newMockStore()
	svc := newTestTOTPService(t, repo, store, nil)

	secret, _ := enableAndVerify(t, svc, 1)

	code := totpCode(t, secret)
	if _, err := svc.ViewRecoveryCodes(context.Background(), 1, code); err != nil {
		t.Fatalf("first view should succeed: %v", err)
	}
	if _, err := svc.ViewRecoveryCodes(context.Background(), 1, code); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("replayed TOTP code should be rejected, got %v", err)
	}
}

func TestTOTPService_ViewRecoveryCodes_DeviceNotEnabled(t *testing.T) {
	repo := newMockTOTPRepo()
	svc := newTestTOTPService(t, repo, nil, nil)

	_, _, _ = svc.Enable(context.Background(), 1, "user@example.com", "")

	if _, err := svc.ViewRecoveryCodes(context.Background(), 1, "123456"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("expected ErrInvalidCode for unverified device, got %v", err)
	}
}

func TestTOTPService_ViewRecoveryCodes_ExcludesUsedCodes(t *testing.T) {
	repo := newMockTOTPRepo()
	store := newMockStore()
	svc := newTestTOTPService(t, repo, store, nil)

	secret, codes := enableAndVerify(t, svc, 1)
	// Burn one recovery code at login.
	if err := svc.Validate(context.Background(), 1, codes[0]); err != nil {
		t.Fatalf("Validate with recovery code failed: %v", err)
	}

	viewed, err := svc.ViewRecoveryCodes(context.Background(), 1, totpCode(t, secret))
	if err != nil {
		t.Fatalf("ViewRecoveryCodes failed: %v", err)
	}
	if len(viewed) != len(codes)-1 {
		t.Fatalf("viewed %d codes, want %d (used code excluded)", len(viewed), len(codes)-1)
	}
	for _, v := range viewed {
		if v == codes[0] {
			t.Fatal("used recovery code must not be re-displayed")
		}
	}
}

func TestTOTPService_ViewRecoveryCodes_SkipsLegacyUnencryptedRows(t *testing.T) {
	repo := newMockTOTPRepo()
	svc := newTestTOTPService(t, repo, nil, nil)

	secret, _ := enableAndVerify(t, svc, 1)
	// Simulate rows written before the encrypted column existed: hashes only.
	if err := repo.ReplaceRecoveryCodes(context.Background(), 1, []*models.RecoveryCode{
		{UserID: 1, CodeHash: hash.HashRecoveryCode("legacy-code-1")},
	}); err != nil {
		t.Fatalf("seed legacy rows: %v", err)
	}

	viewed, err := svc.ViewRecoveryCodes(context.Background(), 1, totpCode(t, secret))
	if err != nil {
		t.Fatalf("ViewRecoveryCodes should succeed, got %v", err)
	}
	if len(viewed) != 0 {
		t.Fatalf("legacy rows must be skipped, got %d codes", len(viewed))
	}
}

// ---------- Regenerate recovery codes ----------

func TestTOTPService_RegenerateRecoveryCodes_ReplacesSet(t *testing.T) {
	repo := newMockTOTPRepo()
	store := newMockStore()
	svc := newTestTOTPService(t, repo, store, nil)

	_, oldCodes := enableAndVerify(t, svc, 1)

	newCodes, err := svc.RegenerateRecoveryCodes(context.Background(), 1)
	if err != nil {
		t.Fatalf("RegenerateRecoveryCodes failed: %v", err)
	}
	if len(newCodes) != 3 {
		t.Fatalf("expected 3 new codes (test cfg), got %d", len(newCodes))
	}
	for _, oc := range oldCodes {
		if err := svc.Validate(context.Background(), 1, oc); err == nil {
			t.Fatal("old recovery code must be invalid after regenerate")
		}
	}
	if err := svc.Validate(context.Background(), 1, newCodes[0]); err != nil {
		t.Fatalf("new recovery code should validate: %v", err)
	}
	// The old rows must be gone entirely (used or not).
	active, _ := repo.ActiveRecoveryCodes(context.Background(), 1)
	if len(active) != len(newCodes)-1 { // one was just consumed above
		t.Fatalf("expected %d active rows after regenerate+use, got %d", len(newCodes)-1, len(active))
	}
}

func TestTOTPService_RegenerateRecoveryCodes_EncryptedAtRest(t *testing.T) {
	repo := newMockTOTPRepo()
	audit := &mockAuditRepo{}
	svc := newTestTOTPService(t, repo, nil, audit)

	_, _ = enableAndVerify(t, svc, 1)
	newCodes, err := svc.RegenerateRecoveryCodes(context.Background(), 1)
	if err != nil {
		t.Fatalf("RegenerateRecoveryCodes failed: %v", err)
	}

	active, _ := repo.ActiveRecoveryCodes(context.Background(), 1)
	if len(active) != len(newCodes) {
		t.Fatalf("stored %d rows, want %d", len(active), len(newCodes))
	}
	for i, row := range active {
		if row.CodeEncrypted == "" {
			t.Fatalf("row[%d] has no encrypted copy", i)
		}
		if row.CodeEncrypted == newCodes[i] {
			t.Fatalf("row[%d] stores plaintext!", i)
		}
		plain, err := crypto.Decrypt(testEncKey(), row.CodeEncrypted)
		if err != nil {
			t.Fatalf("row[%d] decrypt: %v", i, err)
		}
		if plain != newCodes[i] {
			t.Fatalf("row[%d] decrypts to %q, want %q", i, plain, newCodes[i])
		}
	}
	if len(audit.byEvent(models.AuditEventRecoveryCodesRegenerated)) == 0 {
		t.Fatal("expected recovery_codes_regenerated audit entry")
	}
}

func TestTOTPService_RegenerateRecoveryCodes_DeviceNotEnabled(t *testing.T) {
	repo := newMockTOTPRepo()
	svc := newTestTOTPService(t, repo, nil, nil)

	_, _, _ = svc.Enable(context.Background(), 1, "user@example.com", "")

	if _, err := svc.RegenerateRecoveryCodes(context.Background(), 1); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("expected ErrInvalidCode for unverified device, got %v", err)
	}
}

func TestTOTPService_RegenerateRecoveryCodes_NewSetViewable(t *testing.T) {
	repo := newMockTOTPRepo()
	svc := newTestTOTPService(t, repo, nil, nil)

	secret, _ := enableAndVerify(t, svc, 1)
	newCodes, err := svc.RegenerateRecoveryCodes(context.Background(), 1)
	if err != nil {
		t.Fatalf("RegenerateRecoveryCodes failed: %v", err)
	}

	viewed, err := svc.ViewRecoveryCodes(context.Background(), 1, totpCode(t, secret))
	if err != nil {
		t.Fatalf("viewing the regenerated set failed: %v", err)
	}
	if len(viewed) != len(newCodes) {
		t.Fatalf("viewed %d codes, want %d", len(viewed), len(newCodes))
	}
	for i := range newCodes {
		if viewed[i] != newCodes[i] {
			t.Fatalf("code[%d] mismatch: viewed=%q regenerated=%q", i, viewed[i], newCodes[i])
		}
	}
}

// ---------- Audit recording ----------

func TestTOTPService_Audit_OnFailure(t *testing.T) {
	repo := newMockTOTPRepo()
	audit := &mockAuditRepo{}
	svc := newTestTOTPService(t, repo, nil, audit)

	_, _, _ = svc.Enable(context.Background(), 1, "user@example.com", "")
	_ = svc.Validate(context.Background(), 1, "000000")

	if audit.count() == 0 {
		t.Fatal("expected audit entries for failed attempts")
	}
}

// ---------- Concurrency / race safety ----------

func TestTOTPService_ConcurrentValidates_NoRace(t *testing.T) {
	repo := newMockTOTPRepo()
	store := newMockStore()
	svc := newTestTOTPService(t, repo, store, nil)

	secret, _ := enableAndVerify(t, svc, 1)

	code := totpCode(t, secret)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = svc.Validate(context.Background(), 1, code)
		}()
	}
	wg.Wait()
}

// ---------- helpers ----------

// totpCode generates a valid TOTP code for the given secret at the current
// time. The service uses ValidateCustom with Skew=1, so this code (generated
// for "now") will always validate successfully.
func totpCode(t *testing.T, secret string) string {
	t.Helper()
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("failed to generate test TOTP code: %v", err)
	}
	return code
}

// barrierTOTPRepo hands every concurrent ActiveRecoveryCodes call for one
// user a pre-mark snapshot of the code rows, then releases them together —
// reproducing the read→mark TOCTOU window deterministically (same technique
// as barrierTokenRepo for C1).
type barrierTOTPRepo struct {
	*mockTOTPRepo
	userID   uint
	racers   int32
	arrived  int32
	released chan struct{}
}

func (b *barrierTOTPRepo) ActiveRecoveryCodes(ctx context.Context, userID uint) ([]models.RecoveryCode, error) {
	rows, err := b.mockTOTPRepo.ActiveRecoveryCodes(ctx, userID)
	if userID == b.userID {
		arrived := atomic.AddInt32(&b.arrived, 1)
		if arrived == b.racers {
			close(b.released)
		}
		if arrived <= b.racers {
			<-b.released
		}
	}
	return rows, err
}

// TestTOTPService_Validate_ConcurrentSameRecoveryCode_C2 — C2 regression:
// two concurrent logins presenting the SAME recovery code must yield exactly
// one success. The barrier guarantees both racers hold a pre-mark copy, which
// before the CAS fix let both mark-and-succeed.
func TestTOTPService_Validate_ConcurrentSameRecoveryCode_C2(t *testing.T) {
	inner := newMockTOTPRepo()
	svcSetup := newTestTOTPService(t, inner, nil, nil)
	_, codes := enableAndVerify(t, svcSetup, 1)
	if len(codes) == 0 {
		t.Fatal("no recovery codes issued")
	}

	repo := &barrierTOTPRepo{mockTOTPRepo: inner, userID: 1, racers: 2, released: make(chan struct{})}
	svc := newTestTOTPService(t, repo, nil, nil)

	var wg sync.WaitGroup
	var successes atomic.Int32
	start := make(chan struct{})
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if err := svc.Validate(context.Background(), 1, codes[0]); err == nil {
				successes.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := successes.Load(); got != 1 {
		t.Fatalf("exactly one concurrent recovery-code use must succeed, got %d/2", got)
	}
}

// ---------- C6: re-enrollment of an active device ----------

// TestTOTPService_Enable_ActiveDeviceRequiresSudo_C6 — C6 regression: Enable
// on an ENABLED device must refuse without a valid sudo token bound to the
// same user, and must leave the active device (secret + enabled) untouched —
// a stolen access token alone must not rotate or disable MFA.
func TestTOTPService_Enable_ActiveDeviceRequiresSudo_C6(t *testing.T) {
	repo := newMockTOTPRepo()
	svc := newTestTOTPService(t, repo, nil, nil)
	oldSecret, _ := enableAndVerify(t, svc, 1)
	before, err := repo.FindByUserID(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}

	if _, _, err := svc.Enable(context.Background(), 1, "user@example.com", ""); !errors.Is(err, ErrSudoRequired) {
		t.Fatalf("bare enable on active device: expected ErrSudoRequired, got %v", err)
	}
	// A sudo token minted for ANOTHER user must be refused too.
	foreign, err := testJWTManager.Issue(2, "", "", jwt.TokenTypeSudo, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Enable(context.Background(), 1, "user@example.com", foreign); !errors.Is(err, ErrSudoRequired) {
		t.Fatalf("foreign sudo token: expected ErrSudoRequired, got %v", err)
	}
	// An access token presented as sudo must be refused as well.
	access, err := testJWTManager.Issue(1, "user", "user@example.com", jwt.TokenTypeAccess, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Enable(context.Background(), 1, "user@example.com", access); !errors.Is(err, ErrSudoRequired) {
		t.Fatalf("access token as sudo: expected ErrSudoRequired, got %v", err)
	}

	d, err := repo.FindByUserID(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if !d.Enabled {
		t.Error("device must remain enabled after refused rotation")
	}
	if d.SecretEncrypted != before.SecretEncrypted || d.PendingSecretEncrypted != "" {
		t.Error("device secret must be untouched by refused rotation")
	}
	// And the untouched secret still validates logins.
	if err := svc.Validate(context.Background(), 1, totpCode(t, oldSecret)); err != nil {
		t.Fatalf("active secret must still validate: %v", err)
	}
}

// TestTOTPService_Enable_SudoRotationKeepsDeviceActive_C6 — with a valid sudo
// token the rotation stages the new secret as PENDING: logins keep validating
// against the old secret until VerifyEnable confirms the new one, so MFA is
// never disabled by re-enrollment.
func TestTOTPService_Enable_SudoRotationKeepsDeviceActive_C6(t *testing.T) {
	repo := newMockTOTPRepo()
	svc := newTestTOTPService(t, repo, nil, nil)
	oldSecret, _ := enableAndVerify(t, svc, 1)

	sudo, err := testJWTManager.Issue(1, "", "", jwt.TokenTypeSudo, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	newSecret, _, err := svc.Enable(context.Background(), 1, "user@example.com", sudo)
	if err != nil {
		t.Fatalf("sudo-gated enable: %v", err)
	}
	if newSecret == oldSecret {
		t.Fatal("rotation must produce a new secret")
	}

	d, err := repo.FindByUserID(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if !d.Enabled {
		t.Fatal("device must stay enabled during pending rotation")
	}
	if d.SecretEncrypted == "" || d.PendingSecretEncrypted == "" {
		t.Fatal("both active and pending secrets must be staged (sealed)")
	}
	if d.PendingSecretEncrypted == d.SecretEncrypted {
		t.Fatal("pending secret must differ from the active one")
	}
	// While pending, validation still accepts the OLD secret's codes and
	// rejects the new secret's codes.
	if err := svc.Validate(context.Background(), 1, totpCode(t, oldSecret)); err != nil {
		t.Fatalf("old secret must still validate during pending rotation: %v", err)
	}

	codes, err := svc.VerifyEnable(context.Background(), 1, totpCode(t, newSecret))
	if err != nil {
		t.Fatalf("confirm pending rotation: %v", err)
	}
	if len(codes) == 0 {
		t.Fatal("confirmation must issue recovery codes")
	}
	d, err = repo.FindByUserID(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if !d.Enabled || d.PendingSecretEncrypted != "" {
		t.Fatalf("post-confirm state wrong: enabled=%t pending=%q",
			d.Enabled, d.PendingSecretEncrypted)
	}
	if err := svc.Validate(context.Background(), 1, totpCode(t, newSecret)); err != nil {
		t.Fatalf("new secret must validate after confirmation: %v", err)
	}
}

// ---------- C7: TOTP secret encrypted at rest ----------

// TestTOTPService_SecretEncryptedAtRest_C7 — C7 regression: after enrollment
// the device row must carry only the AES-256-GCM sealed secret (no plaintext
// column contents, ciphertext must not embed the secret), login validation
// still works via decrypt-on-read, and a legacy plaintext row (written before
// encrypted storage existed) keeps validating — lazy migration on read.
func TestTOTPService_SecretEncryptedAtRest_C7(t *testing.T) {
	repo := newMockTOTPRepo()
	svc := newTestTOTPService(t, repo, nil, nil)
	secret, _ := enableAndVerify(t, svc, 1)

	d, err := repo.FindByUserID(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if d.Secret != "" {
		t.Errorf("plaintext Secret must be blank after enrollment, got %q", d.Secret)
	}
	if d.SecretEncrypted == "" {
		t.Fatal("SecretEncrypted must hold the sealed secret")
	}
	if strings.Contains(d.SecretEncrypted, secret) {
		t.Error("ciphertext must not embed the plaintext secret")
	}
	// Decrypt-on-read keeps login validation working.
	if err := svc.Validate(context.Background(), 1, totpCode(t, secret)); err != nil {
		t.Fatalf("validate with sealed secret: %v", err)
	}

	// Legacy row with a plaintext secret (pre-encryption deployment) — a code
	// generated from it must still validate (read falls back to Secret).
	legacyKey, err := totp.Generate(totp.GenerateOpts{Issuer: "TestIssuer", AccountName: "legacy@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.Upsert(context.Background(), &models.TOTPDevice{
		UserID: 2, Secret: legacyKey.Secret(), Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := svc.Validate(context.Background(), 2, totpCode(t, legacyKey.Secret())); err != nil {
		t.Fatalf("legacy plaintext secret must keep validating: %v", err)
	}

	// Sudo rotation stages the pending secret sealed too.
	sudo, err := testJWTManager.Issue(1, "", "", jwt.TokenTypeSudo, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	newSecret, _, err := svc.Enable(context.Background(), 1, "user@example.com", sudo)
	if err != nil {
		t.Fatal(err)
	}
	d, err = repo.FindByUserID(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if d.PendingSecretEncrypted == "" || strings.Contains(d.PendingSecretEncrypted, newSecret) {
		t.Errorf("pending secret must be sealed and not embed plaintext: set=%t", d.PendingSecretEncrypted != "")
	}
	// Confirmation promotes the sealed pending secret and stays usable.
	if _, err := svc.VerifyEnable(context.Background(), 1, totpCode(t, newSecret)); err != nil {
		t.Fatalf("confirm sealed pending rotation: %v", err)
	}
	if err := svc.Validate(context.Background(), 1, totpCode(t, newSecret)); err != nil {
		t.Fatalf("validate after sealed rotation: %v", err)
	}
}

// TestTOTPService_SuccessDoesNotFeedBruteForceWindow_C9 — C9 regression:
// successful validations must not count toward the per-user brute-force cap
// (pre-fix every ENTRY incremented it — 6 successful MFA logins in 5 minutes
// tripped 429), successes clear the window, and failures alone fill it.
func TestTOTPService_SuccessDoesNotFeedBruteForceWindow_C9(t *testing.T) {
	repo := newMockTOTPRepo()
	kv := store.NewInMemoryStore(0)
	defer kv.Close()
	cfg := config.AuthConfig{
		TOTPMaxAttempts: 5, TOTPAttemptWindow: 5 * time.Minute,
		RecoveryCodeCount: 10, RecoveryCodeBytes: 16,
	}
	svc := NewTOTPService(repo, kv, nil, "TestIssuer", cfg, testEncryptor(t), testJWTManager)
	_, codes := enableAndVerify(t, svc, 1)

	// 6 successful validations (distinct recovery codes, so TOTP replay
	// protection is not a factor) — none may trip the cap.
	for i := 0; i < 6; i++ {
		if err := svc.Validate(context.Background(), 1, codes[i]); err != nil {
			t.Fatalf("successful validation %d must not hit the brute-force cap: %v", i+1, err)
		}
	}

	// Failures DO count: 5 wrong codes then a 6th trips the cap.
	for i := 0; i < 5; i++ {
		if err := svc.Validate(context.Background(), 1, fmt.Sprintf("wrong-code-%d", i)); err == nil {
			t.Fatalf("wrong code %d must fail", i)
		}
	}
	if err := svc.Validate(context.Background(), 1, "wrong-code-final"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("6th failure in the window must trip the cap, got %v", err)
	}
}

// TestTOTP_SealedKeyMismatch_FallsBackToLegacyAndReseals — a device whose
// sealed secret was written under a DIFFERENT key (the K1/C7 rotation
// consequence) must NOT turn login-verify into an opaque 500: the legacy
// plaintext column holds the SAME shared secret, validation succeeds against
// it, and the row is re-sealed under the CURRENT key (lazy migration on read).
func TestTOTP_SealedKeyMismatch_FallsBackToLegacyAndReseals(t *testing.T) {
	repo := newMockTOTPRepo()
	svc := newTestTOTPService(t, repo, nil, nil)

	legacyKey, err := totp.Generate(totp.GenerateOpts{Issuer: "TestIssuer", AccountName: "stale@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a row sealed under an OLDER key: plaintext (same secret) plus
	// a sealed copy the CURRENT key can no longer open.
	oldKey := sha256.Sum256([]byte("a-forgotten-previous-jwt-secret"))
	oldEnc, err := crypto.NewEncryptor(oldKey[:])
	if err != nil {
		t.Fatal(err)
	}
	bogus, err := oldEnc.Encrypt("definitely-not-the-secret")
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.Upsert(context.Background(), &models.TOTPDevice{
		UserID: 9, Secret: legacyKey.Secret(), SecretEncrypted: bogus, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	if err := svc.Validate(context.Background(), 9, totpCode(t, legacyKey.Secret())); err != nil {
		t.Fatalf("legacy fallback must keep the account working: %v", err)
	}

	// The row is healed: the sealed copy now opens with the CURRENT key.
	d, err := repo.FindByUserID(context.Background(), 9)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.enc.Decrypt(d.SecretEncrypted); err != nil {
		t.Fatalf("row must be re-sealed with the current key: %v", err)
	}
}

// TestTOTP_SealedUnrecoverable_MappedError — a device with an unreadable
// sealed secret and NO legacy plaintext surfaces ErrTOTPUnrecoverable (4xx in
// the handler layer) instead of a raw crypto error (500).
func TestTOTP_SealedUnrecoverable_MappedError(t *testing.T) {
	repo := newMockTOTPRepo()
	svc := newTestTOTPService(t, repo, nil, nil)

	oldKey := sha256.Sum256([]byte("a-forgotten-previous-jwt-secret"))
	oldEnc, err := crypto.NewEncryptor(oldKey[:])
	if err != nil {
		t.Fatal(err)
	}
	bogus, err := oldEnc.Encrypt("definitely-not-the-secret")
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.Upsert(context.Background(), &models.TOTPDevice{
		UserID: 10, SecretEncrypted: bogus, Enabled: true, // Secret: "" — no fallback
	}); err != nil {
		t.Fatal(err)
	}

	err = svc.Validate(context.Background(), 10, "123456")
	if !errors.Is(err, ErrTOTPUnrecoverable) {
		t.Fatalf("want ErrTOTPUnrecoverable, got %v", err)
	}
}

func TestTOTPService_Disable_P11(t *testing.T) {
	repo := newMockTOTPRepo()
	users := newMockUserRepo()
	notify := &mockNotifier{}
	u := &models.User{
		ID:       1,
		Email:    "alice@example.com",
		Password: "hashed-password",
	}
	h, _ := hash.HashPassword("Password123", hash.MinCost)
	u.Password = h
	_ = users.Create(context.Background(), u)

	svc := newTestTOTPService(t, repo, nil, nil)
	svc.users = users
	svc.notify = notify

	// 1. Enable and verify device
	_, codes := enableAndVerify(t, svc, 1)
	if len(codes) == 0 {
		t.Fatal("expected recovery codes on enable")
	}
	d, _ := repo.FindByUserID(context.Background(), 1)
	if d == nil || !d.Enabled {
		t.Fatal("expected device enabled")
	}

	// 2. Disable with invalid password should fail
	err := svc.Disable(context.Background(), 1, "", "WrongPassword", codes[0], "127.0.0.1")
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials, got %v", err)
	}

	// 3. Disable with bad code should fail
	err = svc.Disable(context.Background(), 1, "", "Password123", "bad-code", "127.0.0.1")
	if !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("expected ErrInvalidCode, got %v", err)
	}

	// 4. Disable with valid password + recovery code should succeed
	err = svc.Disable(context.Background(), 1, "", "Password123", codes[0], "127.0.0.1")
	if err != nil {
		t.Fatalf("disable failed: %v", err)
	}

	// Verify device is disabled and codes are purged
	d, _ = repo.FindByUserID(context.Background(), 1)
	if d.Enabled {
		t.Fatal("device should be disabled")
	}
	activeCodes, _ := repo.ActiveRecoveryCodes(context.Background(), 1)
	if len(activeCodes) != 0 {
		t.Fatalf("expected 0 recovery codes after disable, got %d", len(activeCodes))
	}
	if notify.alertCount() != 1 {
		t.Fatalf("expected 1 security alert on disable, got %d", notify.alertCount())
	}
}

func TestTOTPService_GetMFAMethods_P15(t *testing.T) {
	repo := newMockTOTPRepo()
	svc := newTestTOTPService(t, repo, nil, nil)

	// Initially no MFA
	res, err := svc.GetMFAMethods(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if res.TOTPEnabled || res.DefaultMethod != "none" {
		t.Fatalf("expected no MFA, got %+v", res)
	}

	// Enable TOTP
	_, codes := enableAndVerify(t, svc, 1)
	res, err = svc.GetMFAMethods(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if !res.TOTPEnabled || res.DefaultMethod != "totp" || res.RecoveryCodesRemaining != len(codes) {
		t.Fatalf("expected TOTP enabled with default totp, got %+v", res)
	}
}

func TestTOTPService_Disable_EvictsPwdVersionCache(t *testing.T) {
	for _, tid := range []string{"default", "tenant-totp"} {
		t.Run(tid, func(t *testing.T) {
			ctx := tenant.WithTenant(context.Background(), tid)
			repo := newMockTOTPRepo()
			users := newMockUserRepo()
			kv := store.NewInMemoryStore(0)
			defer kv.Close()

			hashed, err := hash.HashPassword("Password123", hash.MinCost)
			if err != nil {
				t.Fatal(err)
			}
			u := &models.User{
				ID:       1,
				TenantID: tid,
				Email:    "alice@example.com",
				Password: hashed,
			}
			if err := users.Create(ctx, u); err != nil {
				t.Fatal(err)
			}

			svc := newTestTOTPService(t, repo, kv, nil)
			svc.users = users
			_, codes := enableAndVerify(t, svc, u.ID)

			cacheKey := tenant.PasswordVersionKey(ctx, u.ID)
			kv.Set(cacheKey, int64(0), time.Minute)
			if _, ok := kv.Get(cacheKey); !ok {
				t.Fatal("expected pwdver cache key to be seeded")
			}

			if err := svc.Disable(ctx, u.ID, "", "Password123", codes[0], "127.0.0.1"); err != nil {
				t.Fatalf("Disable failed: %v", err)
			}
			if _, ok := kv.Get(cacheKey); ok {
				t.Fatalf("expected pwdver cache key %q to be evicted after Disable", cacheKey)
			}
			updated, err := users.FindByID(ctx, u.ID)
			if err != nil || updated == nil || updated.PwdVersion != 1 {
				t.Fatalf("expected pwdVersion=1 after Disable, got %+v err=%v", updated, err)
			}
		})
	}
}

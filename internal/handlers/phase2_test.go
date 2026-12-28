package handlers_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/finnapigo/finnapigo/internal/handlers"
	"github.com/finnapigo/finnapigo/internal/middleware"
	"github.com/finnapigo/finnapigo/internal/services"
	"github.com/gin-gonic/gin"
)

// mockAdminService implements handlers.AdminServiceInterface.
type mockAdminService struct {
	users    []services.UserProfile
	sessions []services.AdminSessionInfo
	locked   map[uint]bool
	unlocked map[uint]bool
	forced   map[uint]bool
}

func newMockAdminService() *mockAdminService {
	return &mockAdminService{
		locked:   make(map[uint]bool),
		unlocked: make(map[uint]bool),
		forced:   make(map[uint]bool),
	}
}

func (m *mockAdminService) ListUsers(_ context.Context, _, _ int, _ string) ([]services.UserProfile, int64, error) {
	return m.users, int64(len(m.users)), nil
}

func (m *mockAdminService) LockUser(_ context.Context, _, targetUserID uint, _ time.Duration, _ string) error {
	m.locked[targetUserID] = true
	return nil
}

func (m *mockAdminService) UnlockUser(_ context.Context, _, targetUserID uint, _ string) error {
	m.unlocked[targetUserID] = true
	return nil
}

func (m *mockAdminService) ForceLogout(_ context.Context, _, targetUserID uint, _ string) error {
	m.forced[targetUserID] = true
	return nil
}

func (m *mockAdminService) ListTenantSessions(_ context.Context) ([]services.AdminSessionInfo, error) {
	return m.sessions, nil
}

func (m *mockAdminService) ExportAuditLogs(_ context.Context, format string) ([]byte, string, error) {
	if format == "csv" {
		return []byte("id,event\n1,login\n"), "text/csv", nil
	}
	return []byte(`{"id":1,"event":"login"}` + "\n"), "application/x-ndjson", nil
}

func TestPhase2_AdminHandlers(t *testing.T) {
	gin.SetMode(gin.TestMode)
	adminSvc := newMockAdminService()
	lockTime := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	adminSvc.users = []services.UserProfile{
		{ID: 10, Username: "alice", Email: "alice@test.local", Role: "user", IsActive: true, IsLocked: true, LockedUntil: &lockTime},
	}
	adminSvc.sessions = []services.AdminSessionInfo{
		{SessionInfo: services.SessionInfo{ID: "sess-1", IPAddress: "127.0.0.1", DeviceName: "MacBook"}, UserID: 10, Username: "alice"},
	}
	h := handlers.NewAdminHandler(adminSvc)

	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set(middleware.CtxUserID, uint(1)) // Mock admin authentication
		c.Next()
	})

	r.GET("/admin/users", h.ListUsers)
	r.POST("/admin/users/:id/lock", h.LockUser)
	r.POST("/admin/users/:id/unlock", h.UnlockUser)
	r.POST("/admin/users/:id/force-logout", h.ForceLogout)
	r.GET("/admin/sessions", h.ListSessions)
	r.GET("/admin/audit-log/export", h.ExportAuditLog)

	// 1. ListUsers
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/admin/users", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("ListUsers status = %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), `"isLocked":true`) || !strings.Contains(w.Body.String(), `"lockedUntil"`) {
		t.Fatalf("ListUsers missing lock fields: %s", w.Body.String())
	}

	// 2. LockUser
	body, _ := json.Marshal(map[string]int64{"durationSeconds": 3600})
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/admin/users/10/lock", bytes.NewReader(body)))
	if w.Code != http.StatusOK || !adminSvc.locked[10] {
		t.Fatalf("LockUser failed: status=%d, locked=%v", w.Code, adminSvc.locked[10])
	}

	// 3. UnlockUser
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/admin/users/10/unlock", nil))
	if w.Code != http.StatusOK || !adminSvc.unlocked[10] {
		t.Fatalf("UnlockUser failed: status=%d, unlocked=%v", w.Code, adminSvc.unlocked[10])
	}

	// 4. ForceLogout
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/admin/users/10/force-logout", nil))
	if w.Code != http.StatusOK || !adminSvc.forced[10] {
		t.Fatalf("ForceLogout failed: status=%d, forced=%v", w.Code, adminSvc.forced[10])
	}

	// 5. ListSessions
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/admin/sessions", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("ListSessions status = %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), `"userId":10`) || !strings.Contains(w.Body.String(), `"username":"alice"`) {
		t.Fatalf("ListSessions missing user identity fields: %s", w.Body.String())
	}

	// 6. ExportAuditLog CSV
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/admin/audit-log/export?format=csv", nil))
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "text/csv" {
		t.Fatalf("ExportAuditLog CSV failed: code=%d, type=%s", w.Code, w.Header().Get("Content-Type"))
	}
	if got := w.Header().Get("Content-Disposition"); got != `attachment; filename="audit_export.csv"` {
		t.Fatalf("ExportAuditLog CSV Content-Disposition=%q", got)
	}

	// 7. ExportAuditLog NDJSON
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/admin/audit-log/export?format=ndjson", nil))
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/x-ndjson" {
		t.Fatalf("ExportAuditLog NDJSON failed: code=%d, type=%s", w.Code, w.Header().Get("Content-Type"))
	}
	if got := w.Header().Get("Content-Disposition"); got != `attachment; filename="audit_export.ndjson"` {
		t.Fatalf("ExportAuditLog NDJSON Content-Disposition=%q", got)
	}

	// 8. ExportAuditLog invalid format -> 400 and no Content-Disposition header
	for _, rawQuery := range []string{"format=xml", "format=csv%0d%0aX-Test:1", "format=json"} {
		w = httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/admin/audit-log/export?"+rawQuery, nil))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("ExportAuditLog %s status=%d, want 400", rawQuery, w.Code)
		}
		if w.Header().Get("Content-Disposition") != "" {
			t.Fatalf("ExportAuditLog %s must not set Content-Disposition: %q", rawQuery, w.Header().Get("Content-Disposition"))
		}
	}
}

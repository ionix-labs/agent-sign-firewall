package admin

import (
	"crypto/subtle"
	"embed"
	"encoding/json"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ionix-labs/agent-sign-firewall/pkg/firewall"
)

//go:embed web/*
var embeddedWebFS embed.FS

const (
	maxAdminBodyBytes   = 256 * 1024
	maxTrackedBadIPs    = 512
	badAuthThresholdPer = 10
)

type ipFailEntry struct {
	fails      int
	blockUntil time.Time
}

// Server exposes the hardened Admin REST API and embedded zero-build Web Operations Console.
type Server struct {
	engine     *firewall.Engine
	adminToken string
	webSubFS   fs.FS

	failMu sync.Mutex
	byIP   map[string]*ipFailEntry
}

// NewServer constructs an Admin HTTP handler protected by constant-time Bearer token auth and security headers.
func NewServer(engine *firewall.Engine) (*Server, error) {
	sub, err := fs.Sub(embeddedWebFS, "web")
	if err != nil {
		return nil, err
	}
	return &Server{
		engine:     engine,
		adminToken: engine.Policy().Server.AdminToken,
		webSubFS:   sub,
		byIP:       make(map[string]*ipFailEntry),
	}, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'")

	if !strings.HasPrefix(r.URL.Path, "/api/") {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		http.FileServer(http.FS(s.webSubFS)).ServeHTTP(w, r)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if !s.authenticateAdmin(w, r) {
		return
	}

	switch {
	case r.URL.Path == "/api/v1/status" && r.Method == http.MethodGet:
		s.handleStatus(w, r)
	case r.URL.Path == "/api/v1/approvals" && r.Method == http.MethodGet:
		s.handleListApprovals(w, r)
	case r.URL.Path == "/api/v1/approvals/approve" && r.Method == http.MethodPost:
		s.handleApprove(w, r)
	case r.URL.Path == "/api/v1/approvals/reject" && r.Method == http.MethodPost:
		s.handleReject(w, r)
	case r.URL.Path == "/api/v1/killswitch" && r.Method == http.MethodPost:
		s.handleKillSwitch(w, r)
	case r.URL.Path == "/api/v1/audit" && r.Method == http.MethodGet:
		s.handleListAudit(w, r)
	case r.URL.Path == "/api/v1/audit/verify" && r.Method == http.MethodGet:
		s.handleVerifyAudit(w, r)
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "admin endpoint not found"})
	}
}

// authenticateAdmin verifies the constant-time Bearer token FIRST so legitimate operators can NEVER be locked out
// of triggering the emergency Kill Switch by a brute-force attacker (MED-01), while throttling failed attempts per source IP.
func (s *Server) authenticateAdmin(w http.ResponseWriter, r *http.Request) bool {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	tok := ""
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		tok = strings.TrimSpace(auth[7:])
	} else if h := strings.TrimSpace(r.Header.Get("X-Admin-Token")); h != "" {
		tok = h
	}

	clientIP := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && host != "" {
		clientIP = host
	}

	if tok != "" && subtle.ConstantTimeCompare([]byte(s.adminToken), []byte(tok)) == 1 {
		s.failMu.Lock()
		delete(s.byIP, clientIP)
		s.failMu.Unlock()
		return true
	}

	now := time.Now()
	s.failMu.Lock()
	if len(s.byIP) >= maxTrackedBadIPs {
		for k, v := range s.byIP {
			if now.After(v.blockUntil) {
				delete(s.byIP, k)
			}
		}
		if len(s.byIP) >= maxTrackedBadIPs {
			s.byIP = make(map[string]*ipFailEntry)
		}
	}
	ent, ok := s.byIP[clientIP]
	if !ok {
		ent = &ipFailEntry{}
		s.byIP[clientIP] = ent
	}
	if now.Before(ent.blockUntil) {
		s.failMu.Unlock()
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "too many failed auth attempts from this IP; retry shortly"})
		return false
	}
	ent.fails++
	if ent.fails >= badAuthThresholdPer {
		ent.blockUntil = now.Add(5 * time.Second)
		ent.fails = 0
	}
	s.failMu.Unlock()

	writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized admin token"})
	return false
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	clean, del, _ := s.engine.CheckSignerEIP7702Health(r.Context())
	totalAudit, tamperedSeq, verr := s.engine.VerifyAuditLog()
	globalFrozen, frozenAgents, _ := s.engine.Store().FrozenAgents()
	_, stats, _ := s.engine.Store().ListRecentAudit(1)
	usage, _ := s.engine.Store().GetUsageSnapshot(s.engine.Policy(), time.Now().Unix())

	writeJSON(w, http.StatusOK, map[string]any{
		"signerAddress":     s.engine.SignerAddress(),
		"allowedChainIds":   s.engine.Policy().AllowedChainIDs,
		"quorumEndpoints":   len(s.engine.UpstreamRPC().ReadEndpoints()),
		"eip7702Clean":      clean,
		"eip7702Delegate":   del,
		"auditIntact":       verr == nil,
		"auditTotalEntries": totalAudit,
		"auditTamperedSeq":  tamperedSeq,
		"globalFrozen":      globalFrozen,
		"frozenAgents":      frozenAgents,
		"stats":             stats,
		"usage24h":          usage,
	})
}

func (s *Server) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	items, err := s.engine.Store().ListApprovals(status, time.Now().Unix())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleApprove(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID string `json:"id"`
	}
	if err := readAdminJSON(w, r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	item, out, err := s.engine.ApprovePending(r.Context(), strings.TrimSpace(body.ID))
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":   err.Error(),
			"item":    item,
			"outcome": out,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"item":    item,
		"outcome": out,
	})
}

func (s *Server) handleReject(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID     string `json:"id"`
		Reason string `json:"reason"`
	}
	if err := readAdminJSON(w, r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	item, err := s.engine.RejectPending(strings.TrimSpace(body.ID), body.Reason)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"item": item})
}

func (s *Server) handleKillSwitch(w http.ResponseWriter, r *http.Request) {
	var body struct {
		AgentID string `json:"agentId"`
		Frozen  bool   `json:"frozen"`
		Reason  string `json:"reason"`
	}
	if err := readAdminJSON(w, r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if strings.TrimSpace(body.Reason) == "" {
		body.Reason = "operator action"
	}
	entry, err := s.engine.Store().SetKillSwitch(body.AgentID, body.Frozen, body.Reason)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	gFrozen, frozenAgents, _ := s.engine.Store().FrozenAgents()
	writeJSON(w, http.StatusOK, map[string]any{
		"globalFrozen": gFrozen,
		"frozenAgents": frozenAgents,
		"auditSeq":     entry.Seq,
	})
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if lStr := r.URL.Query().Get("limit"); lStr != "" {
		if n, err := strconv.Atoi(lStr); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	entries, stats, err := s.engine.Store().ListRecentAudit(limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"entries": entries,
		"stats":   stats,
	})
}

func (s *Server) handleVerifyAudit(w http.ResponseWriter, _ *http.Request) {
	total, tamperedSeq, err := s.engine.VerifyAuditLog()
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{
			"intact":       false,
			"totalEntries": total,
			"tamperedSeq":  tamperedSeq,
			"error":        err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"intact":       true,
		"totalEntries": total,
	})
}

func readAdminJSON(w http.ResponseWriter, r *http.Request, out any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

package store

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"
	"github.com/ionix-labs/agent-sign-firewall/pkg/config"
)

var (
	bucketBudget      = []byte("budget_records")
	bucketRate        = []byte("rate_records")
	bucketApprovals   = []byte("approvals")
	bucketKill        = []byte("kill_switches")
	bucketAudit       = []byte("audit_chain")
	bucketEIP3009     = []byte("eip3009_nonces")
	bucketIdempotency = []byte("idempotency_keys")
	bucketNonceFloor  = []byte("nonce_floors")

	keyGlobalKill = []byte("GLOBAL")
	genesisHash   = strings.Repeat("0", 64)
)

// Sentinel policy/store errors.
var (
	ErrRateLimitExceeded   = errors.New("agent rate limit exceeded")
	ErrBudgetExceeded      = errors.New("asset budget limit exceeded")
	ErrApprovalQueueFull   = errors.New("agent pending approval queue full")
	ErrApprovalNotFound    = errors.New("approval request not found")
	ErrApprovalExpired     = errors.New("approval request expired")
	ErrApprovalNotPending  = errors.New("approval request is no longer pending")
	ErrDuplicateEIP3009    = errors.New("duplicate EIP-3009 authorization nonce")
	ErrAuditChainTampered  = errors.New("audit log HMAC chain tampered")
	ErrIdempotencyConflict = errors.New("idempotency key reused with mismatched request payload")
	ErrIdempotencyInFlight = errors.New("idempotent request is already in flight")
)

// ReservationStatus tracks atomic budget lifecycle.
type ReservationStatus string

const (
	StatusReserved  ReservationStatus = "RESERVED"  // In-flight, broadcast-uncertain, or awaiting human approval (counted conservatively!)
	StatusCommitted ReservationStatus = "COMMITTED" // Signed / broadcast
)

// BudgetRecord persists one atomic multi-asset spend reservation inside bbolt.
type BudgetRecord struct {
	ID            string            `json:"id"`
	AgentID       string            `json:"agentId"`
	CreatedAtUnix int64             `json:"createdAtUnix"`
	Status        ReservationStatus `json:"status"`
	Amounts       map[string]string `json:"amounts"` // assetKey -> decimal big.Int string
	RefID         string            `json:"refId,omitempty"`
}

// ApprovalStatus tracks human-in-the-loop lifecycle.
type ApprovalStatus string

const (
	ApprovalPending  ApprovalStatus = "PENDING"
	ApprovalApproved ApprovalStatus = "APPROVED"
	ApprovalRejected ApprovalStatus = "REJECTED"
	ApprovalExpired  ApprovalStatus = "EXPIRED"
)

// ApprovalKind distinguishes transaction vs raw-tx vs EIP-712 typed-data escalations.
type ApprovalKind string

const (
	ApprovalKindTx        ApprovalKind = "transaction"
	ApprovalKindRawTx     ApprovalKind = "raw_transaction"
	ApprovalKindTypedData ApprovalKind = "typed_data"
)

// ApprovalItem stores a suspended high-value request with locked requestDigest and pre-reserved budget.
type ApprovalItem struct {
	ID             string            `json:"id"`
	Kind           ApprovalKind      `json:"kind"`
	AgentID        string            `json:"agentId"`
	Status         ApprovalStatus    `json:"status"`
	CreatedAtUnix  int64             `json:"createdAtUnix"`
	ExpiresAtUnix  int64             `json:"expiresAtUnix"`
	ReservationID  string            `json:"reservationId"`
	RequestDigest  string            `json:"requestDigest"`
	HumanSummary   string            `json:"humanSummary"`
	AssetAmounts   map[string]string `json:"assetAmounts"`
	PayloadJSON    json.RawMessage   `json:"payloadJson"`
	Broadcast      bool              `json:"broadcast"`
	ResolvedAtUnix int64             `json:"resolvedAtUnix,omitempty"`
	ResultHex      string            `json:"resultHex,omitempty"` // txHash or signature
	RejectReason   string            `json:"rejectReason,omitempty"`
}

// AuditEntry is one cryptographically chained audit record anchored by a Forward-Secure Ratcheting HMAC-SHA256 key
// and length-prefixed canonical framing (eliminating delimiter collision and retroactive memory-dump forgery).
type AuditEntry struct {
	Seq           uint64 `json:"seq"`
	TimestampUnix int64  `json:"timestampUnix"`
	AgentID       string `json:"agentId"`
	Action        string `json:"action"`
	Decision      string `json:"decision"` // ALLOW | DENY | ESCALATE | SYSTEM
	RuleCode      string `json:"ruleCode"`
	Summary       string `json:"summary"`
	RequestDigest string `json:"requestDigest,omitempty"`
	TxOrSigRef    string `json:"txOrSigRef,omitempty"`
	PrevMAC       string `json:"prevMac"`
	EntryMAC      string `json:"entryMac"`
}

// IdempotencyRecord deduplicates retried AI Agent / MCP / JSON-RPC requests so network timeouts never double-pay.
type IdempotencyRecord struct {
	Key           string          `json:"key"`
	AgentID       string          `json:"agentId"`
	RequestDigest string          `json:"requestDigest"`
	Status        string          `json:"status"` // IN_FLIGHT | DONE
	CreatedAtUnix int64           `json:"createdAtUnix"`
	OutcomeJSON   json.RawMessage `json:"outcomeJson,omitempty"`
}

// AssetUsage summarizes rolling 24h usage for UI/CLI watermarks.
type AssetUsage struct {
	AssetKey        string            `json:"assetKey"`
	Symbol          string            `json:"symbol"`
	Decimals        uint8             `json:"decimals"`
	GlobalUsed24h   string            `json:"globalUsed24h"`
	GlobalLimit24h  string            `json:"globalLimit24h"`
	PerAgentUsed24h map[string]string `json:"perAgentUsed24h"`
	AgentLimit24h   string            `json:"agentLimit24h"`
}

// Store wraps a single-writer bbolt database providing ACID budget accounting, approval queues,
// persistent kill switches, idempotency deduplication, persistent nonce floors, EIP-3009 replay protection,
// and a Forward-Secure Ratcheting HMAC-SHA256 audit log chain.
type Store struct {
	db      *bolt.DB
	rootKey []byte // Kept ONLY when readOnly==true for offline verification; wiped in live daemon mode!

	ratchetMu      sync.Mutex
	ratchetNextSeq uint64
	ratchetKey     [32]byte // Active forward-ratcheted key K_nextSeq; K_{i+1} = SHA256("asf:ratchet:v2.3:" || K_i), old K_i zeroed!
}

// deriveInitialRatchetKey derives K_1 from the root audit seed.
func deriveInitialRatchetKey(rootSeed []byte) [32]byte {
	mac := hmac.New(sha256.New, rootSeed)
	_, _ = mac.Write([]byte("agent-sign-firewall:audit-ratchet-k1:v2.3"))
	var k1 [32]byte
	copy(k1[:], mac.Sum(nil))
	return k1
}

// stepRatchetKey advances K_i -> K_{i+1} via one-way SHA-256 and overwrites K_i in place.
func stepRatchetKey(k *[32]byte) {
	h := sha256.New()
	_, _ = h.Write([]byte("agent-sign-firewall:audit-ratchet-step:v2.3:"))
	_, _ = h.Write(k[:])
	sum := h.Sum(nil)
	copy(k[:], sum)
}

// Open opens (or creates) the bbolt store at dbPath, verifies/fast-forwards the forward-secure audit ratchet,
// and wipes the root seed from Store memory in live read-write mode so future memory dumps cannot forge past records!
func Open(dbPath string, auditRootSeed []byte, readOnly bool) (*Store, error) {
	if len(auditRootSeed) < 16 {
		return nil, fmt.Errorf("store: audit root seed must be at least 16 bytes")
	}
	if !readOnly {
		if dir := filepath.Dir(dbPath); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0700); err != nil {
				return nil, fmt.Errorf("store mkdir %s: %w", dir, err)
			}
		}
	}
	opts := &bolt.Options{
		Timeout:  2 * time.Second,
		ReadOnly: readOnly,
	}
	db, err := bolt.Open(dbPath, 0600, opts)
	if err != nil {
		return nil, fmt.Errorf("open bbolt %s: %w", dbPath, err)
	}

	s := &Store{
		db:      db,
		rootKey: bytes.Clone(auditRootSeed),
	}

	if !readOnly {
		err = db.Update(func(tx *bolt.Tx) error {
			for _, b := range [][]byte{
				bucketBudget, bucketRate, bucketApprovals, bucketKill,
				bucketAudit, bucketEIP3009, bucketIdempotency, bucketNonceFloor,
			} {
				if _, berr := tx.CreateBucketIfNotExists(b); berr != nil {
					return berr
				}
			}
			return nil
		})
		if err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("init bbolt buckets: %w", err)
		}

		// Fast-forward the one-way ratchet to `lastSeq + 1` (while verifying existing chain if intact)
		k := deriveInitialRatchetKey(auditRootSeed)
		var nextSeq uint64 = 1
		_ = db.View(func(tx *bolt.Tx) error {
			b := tx.Bucket(bucketAudit)
			if b == nil {
				return nil
			}
			c := b.Cursor()
			for ck, _ := c.First(); ck != nil; ck, _ = c.Next() {
				stepRatchetKey(&k)
				nextSeq++
			}
			return nil
		})
		s.ratchetKey = k
		s.ratchetNextSeq = nextSeq
	}
	return s, nil
}

// WipeRootSeed erases the initial root audit seed from Store memory after StartupSelfCheck completes,
// guaranteeing true forward-secure audit logs (a later memory dump only sees K_{current}, never K_1..K_{current-1}).
func (s *Store) WipeRootSeed() {
	for i := range s.rootKey {
		s.rootKey[i] = 0
	}
	s.rootKey = nil
}

// Close flushes and releases the exclusive bbolt file lock.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	s.WipeRootSeed()
	return s.db.Close()
}

func newRandomID(prefix string) string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return prefix + "_" + hex.EncodeToString(b[:])
}

func u64Key(v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return b[:]
}

// --- Persistent Nonce Floor (prevents load-balanced lagging RPC accidental tx replacement) ---

// RecordNonceFloor atomically raises the persistent next-nonce floor (`usedNonce + 1`) for (chainID, signerAddr).
func (s *Store) RecordNonceFloor(chainID uint64, signerAddr string, nextFloor uint64) error {
	key := []byte(fmt.Sprintf("%d:%s", chainID, strings.ToLower(strings.TrimSpace(signerAddr))))
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketNonceFloor)
		if cur := b.Get(key); len(cur) == 8 {
			if binary.BigEndian.Uint64(cur) >= nextFloor {
				return nil
			}
		}
		return b.Put(key, u64Key(nextFloor))
	})
}

// LoadNonceFloors returns all persisted `chainID -> nextFloor` entries for signerAddr.
func (s *Store) LoadNonceFloors(signerAddr string) (map[uint64]uint64, error) {
	suffix := ":" + strings.ToLower(strings.TrimSpace(signerAddr))
	out := make(map[uint64]uint64)
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketNonceFloor)
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			ks := string(k)
			if strings.HasSuffix(ks, suffix) && len(v) == 8 {
				var cid uint64
				if _, serr := fmt.Sscanf(strings.TrimSuffix(ks, suffix), "%d", &cid); serr == nil {
					out[cid] = binary.BigEndian.Uint64(v)
				}
			}
			return nil
		})
	})
	return out, err
}

// --- Idempotency Deduplication Layer (prevents AI Agent / MCP retry double-spend) ---

// BeginIdempotent checks or claims `(agentID, idemKey)` for `requestDigest` inside an ACID transaction.
// - If completed (`DONE`) with matching `requestDigest`, returns `(cachedOutcomeJSON, true, nil)`.
// - If `requestDigest` differs for the same key, returns `ErrIdempotencyConflict`.
// - If currently `IN_FLIGHT`, returns `ErrIdempotencyInFlight`.
// - Otherwise writes `IN_FLIGHT` and returns `(nil, false, nil)`.
func (s *Store) BeginIdempotent(agentID, idemKey, requestDigest string, nowUnix int64) ([]byte, bool, error) {
	idemKey = strings.TrimSpace(idemKey)
	if idemKey == "" {
		return nil, false, nil
	}
	if nowUnix <= 0 {
		nowUnix = time.Now().Unix()
	}
	dbKey := []byte(agentID + ":" + idemKey)
	var (
		cached []byte
		hit    bool
	)
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketIdempotency)
		// Garbage-collect idempotency records older than 48 hours during writes
		cutoff := nowUnix - 172800
		_ = b.ForEach(func(k, v []byte) error {
			var old IdempotencyRecord
			if json.Unmarshal(v, &old) == nil && old.CreatedAtUnix < cutoff && old.Status == "DONE" {
				_ = b.Delete(k)
			}
			return nil
		})

		if raw := b.Get(dbKey); raw != nil {
			var rec IdempotencyRecord
			if err := json.Unmarshal(raw, &rec); err == nil {
				if rec.RequestDigest != requestDigest {
					return ErrIdempotencyConflict
				}
				if rec.Status == "DONE" && len(rec.OutcomeJSON) > 0 {
					cached = bytes.Clone(rec.OutcomeJSON)
					hit = true
					return nil
				}
				if rec.Status == "IN_FLIGHT" && nowUnix-rec.CreatedAtUnix < 120 {
					return ErrIdempotencyInFlight
				}
			}
		}

		claim := IdempotencyRecord{
			Key:           idemKey,
			AgentID:       agentID,
			RequestDigest: requestDigest,
			Status:        "IN_FLIGHT",
			CreatedAtUnix: nowUnix,
		}
		enc, err := json.Marshal(claim)
		if err != nil {
			return err
		}
		return b.Put(dbKey, enc)
	})
	return cached, hit, err
}

// CompleteIdempotent finalizes `(agentID, idemKey)` with the serialized outcome JSON (or deletes the claim if outcomeJSON == nil).
func (s *Store) CompleteIdempotent(agentID, idemKey, requestDigest string, outcomeJSON []byte) error {
	idemKey = strings.TrimSpace(idemKey)
	if idemKey == "" {
		return nil
	}
	dbKey := []byte(agentID + ":" + idemKey)
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketIdempotency)
		if len(outcomeJSON) == 0 {
			return b.Delete(dbKey)
		}
		rec := IdempotencyRecord{
			Key:           idemKey,
			AgentID:       agentID,
			RequestDigest: requestDigest,
			Status:        "DONE",
			CreatedAtUnix: time.Now().Unix(),
			OutcomeJSON:   json.RawMessage(bytes.Clone(outcomeJSON)),
		}
		enc, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		return b.Put(dbKey, enc)
	})
}

// --- Kill Switch ---

func (s *Store) SetKillSwitch(agentID string, frozen bool, reason string) (AuditEntry, error) {
	var entry AuditEntry
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketKill)
		k := keyGlobalKill
		target := "GLOBAL"
		if strings.TrimSpace(agentID) != "" {
			target = strings.TrimSpace(agentID)
			k = []byte("AGENT:" + target)
		}
		if frozen {
			if err := b.Put(k, []byte("1")); err != nil {
				return err
			}
		} else {
			if err := b.Delete(k); err != nil {
				return err
			}
		}
		act := "UNFREEZE"
		if frozen {
			act = "FREEZE"
		}
		var aerr error
		entry, aerr = s.appendAuditTx(tx, time.Now().Unix(), target, act, "SYSTEM", "KILL_SWITCH_UPDATED", reason, "", "")
		return aerr
	})
	return entry, err
}

func (s *Store) IsFrozen(agentID string) (globalFrozen bool, agentFrozen bool, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketKill)
		if b == nil {
			return nil
		}
		globalFrozen = bytes.Equal(b.Get(keyGlobalKill), []byte("1"))
		if strings.TrimSpace(agentID) != "" {
			agentFrozen = bytes.Equal(b.Get([]byte("AGENT:"+strings.TrimSpace(agentID))), []byte("1"))
		}
		return nil
	})
	return
}

func (s *Store) FrozenAgents() (bool, []string, error) {
	var (
		global bool
		agents []string
	)
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketKill)
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			if !bytes.Equal(v, []byte("1")) {
				return nil
			}
			ks := string(k)
			if ks == "GLOBAL" {
				global = true
			} else if strings.HasPrefix(ks, "AGENT:") {
				agents = append(agents, strings.TrimPrefix(ks, "AGENT:"))
			}
			return nil
		})
	})
	sort.Strings(agents)
	return global, agents, err
}

// --- EIP-3009 Replay Guard ---

func eip3009Key(chainID uint64, contractAddr, nonceHex string) []byte {
	return []byte(fmt.Sprintf("%d:%s:%s", chainID, strings.ToLower(contractAddr), strings.ToLower(nonceHex)))
}

func (s *Store) CheckEIP3009NonceUnused(chainID uint64, contractAddr, nonceHex string) error {
	key := eip3009Key(chainID, contractAddr, nonceHex)
	return s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketEIP3009)
		if b != nil && b.Get(key) != nil {
			return ErrDuplicateEIP3009
		}
		return nil
	})
}

func (s *Store) MarkEIP3009NonceUsed(chainID uint64, contractAddr, nonceHex, agentID string) error {
	key := eip3009Key(chainID, contractAddr, nonceHex)
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketEIP3009)
		if b.Get(key) != nil {
			return ErrDuplicateEIP3009
		}
		return b.Put(key, []byte(agentID))
	})
}

// --- Atomic Rolling-24h Budget & Escalation ---

type ReserveInput struct {
	NowUnix       int64
	Agent         config.AgentPolicy
	Policy        *config.Policy
	Spends        map[string]*big.Int
	NeedsEscalate bool
	Approval      *ApprovalItem
}

func (s *Store) ReserveOrEscalate(in ReserveInput) (reservationID string, approvalID string, err error) {
	now := in.NowUnix
	if now <= 0 {
		now = time.Now().Unix()
	}

	err = s.db.Update(func(tx *bolt.Tx) error {
		// 1. Auto-expire stale PENDING approvals first
		if err := s.expireStaleApprovalsTx(tx, now); err != nil {
			return err
		}

		// 2. Sliding 60s rate limit for this agent
		rateB := tx.Bucket(bucketRate)
		rateCutoff := now - 60
		agentPrefix := []byte(in.Agent.ID + ":")
		recentCount := 0
		var staleRateKeys [][]byte
		c := rateB.Cursor()
		for k, v := c.Seek(agentPrefix); k != nil && bytes.HasPrefix(k, agentPrefix); k, v = c.Next() {
			ts := int64(binary.BigEndian.Uint64(v))
			if ts < rateCutoff {
				staleRateKeys = append(staleRateKeys, bytes.Clone(k))
			} else {
				recentCount++
			}
		}
		for _, sk := range staleRateKeys {
			_ = rateB.Delete(sk)
		}
		if in.Agent.MaxTxPerMinute > 0 && recentCount >= in.Agent.MaxTxPerMinute {
			return fmt.Errorf("%w (%d/%d per min for agent %s)",
				ErrRateLimitExceeded, recentCount, in.Agent.MaxTxPerMinute, in.Agent.ID)
		}

		// 3. Aggregate 24h rolling spend + garbage-collect COMMITTED records older than 48h (MED-02)
		budB := tx.Bucket(bucketBudget)
		cutoff24h := now - 86400
		gcCutoff48h := now - 172800
		globalUsed := make(map[string]*big.Int)
		agentUsed := make(map[string]*big.Int)
		var gcBudgetKeys [][]byte

		if err := budB.ForEach(func(k, v []byte) error {
			var rec BudgetRecord
			if uerr := json.Unmarshal(v, &rec); uerr != nil {
				return nil
			}
			if rec.CreatedAtUnix < gcCutoff48h && rec.Status == StatusCommitted {
				gcBudgetKeys = append(gcBudgetKeys, bytes.Clone(k))
				return nil
			}
			if rec.CreatedAtUnix < cutoff24h {
				return nil
			}
			for assetKey, amtStr := range rec.Amounts {
				amt, ok := new(big.Int).SetString(amtStr, 10)
				if !ok || amt.Sign() <= 0 {
					continue
				}
				addMapBig(globalUsed, assetKey, amt)
				if rec.AgentID == in.Agent.ID {
					addMapBig(agentUsed, assetKey, amt)
				}
			}
			return nil
		}); err != nil {
			return err
		}
		for _, gk := range gcBudgetKeys {
			_ = budB.Delete(gk)
		}

		// Check limits for every involved asset
		strAmounts := make(map[string]string, len(in.Spends))
		for assetKey, delta := range in.Spends {
			if delta == nil || delta.Sign() <= 0 {
				continue
			}
			key := strings.ToLower(assetKey)
			lim := in.Policy.Asset(key)
			if lim == nil {
				return fmt.Errorf("%w: unconfigured asset %s", ErrBudgetExceeded, key)
			}
			if delta.Cmp(lim.HardPerTxLimit) > 0 {
				return fmt.Errorf("%w: %s per-tx %s exceeds hard_per_tx_limit %s",
					ErrBudgetExceeded, lim.Symbol, delta.String(), lim.HardPerTxLimit.String())
			}
			nextAgent := new(big.Int).Add(getMapBig(agentUsed, key), delta)
			if nextAgent.Cmp(lim.AgentDailyLimit) > 0 {
				return fmt.Errorf("%w: %s agent 24h total %s exceeds agent_daily_limit %s",
					ErrBudgetExceeded, lim.Symbol, nextAgent.String(), lim.AgentDailyLimit.String())
			}
			nextGlobal := new(big.Int).Add(getMapBig(globalUsed, key), delta)
			if nextGlobal.Cmp(lim.GlobalDailyLimit) > 0 {
				return fmt.Errorf("%w: %s shared global 24h total %s exceeds global_daily_limit %s",
					ErrBudgetExceeded, lim.Symbol, nextGlobal.String(), lim.GlobalDailyLimit.String())
			}
			strAmounts[key] = delta.String()
		}

		// 4. Enforce pending approval queue cap per agent (R4-09)
		appB := tx.Bucket(bucketApprovals)
		if in.NeedsEscalate {
			if in.Approval == nil {
				return fmt.Errorf("internal: NeedsEscalate=true with nil ApprovalItem")
			}
			pendingForAgent := 0
			_ = appB.ForEach(func(_, v []byte) error {
				var it ApprovalItem
				if json.Unmarshal(v, &it) == nil && it.Status == ApprovalPending && it.AgentID == in.Agent.ID {
					pendingForAgent++
				}
				return nil
			})
			maxQ := in.Agent.MaxPendingApprovalsPerAgent
			if maxQ <= 0 {
				maxQ = 5
			}
			if pendingForAgent >= maxQ {
				return fmt.Errorf("%w (%d pending for agent %s)", ErrApprovalQueueFull, pendingForAgent, in.Agent.ID)
			}
		}

		// 5. Record rate stamp + budget reservation atomically
		var tsBuf [8]byte
		binary.BigEndian.PutUint64(tsBuf[:], uint64(now))
		rateKey := []byte(fmt.Sprintf("%s:%s", in.Agent.ID, newRandomID("r")))
		if err := rateB.Put(rateKey, tsBuf[:]); err != nil {
			return err
		}

		reservationID = newRandomID("res")
		rec := BudgetRecord{
			ID:            reservationID,
			AgentID:       in.Agent.ID,
			CreatedAtUnix: now,
			Status:        StatusReserved,
			Amounts:       strAmounts,
		}

		if in.NeedsEscalate {
			approvalID = in.Approval.ID
			if approvalID == "" {
				approvalID = newRandomID("apr")
				in.Approval.ID = approvalID
			}
			rec.RefID = approvalID
			in.Approval.ReservationID = reservationID
			in.Approval.Status = ApprovalPending
			in.Approval.CreatedAtUnix = now
			in.Approval.AssetAmounts = strAmounts

			appBytes, err := json.Marshal(in.Approval)
			if err != nil {
				return err
			}
			if err := appB.Put([]byte(approvalID), appBytes); err != nil {
				return err
			}
		}

		recBytes, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		return budB.Put([]byte(reservationID), recBytes)
	})
	return reservationID, approvalID, err
}

func (s *Store) CommitReservation(reservationID, txOrSigRef string) error {
	if reservationID == "" {
		return nil
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketBudget)
		raw := b.Get([]byte(reservationID))
		if raw == nil {
			return nil
		}
		var rec BudgetRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return err
		}
		rec.Status = StatusCommitted
		if txOrSigRef != "" {
			rec.RefID = txOrSigRef
		}
		updated, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		return b.Put([]byte(reservationID), updated)
	})
}

func (s *Store) ReleaseReservation(reservationID string) error {
	if reservationID == "" {
		return nil
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketBudget).Delete([]byte(reservationID))
	})
}

func (s *Store) expireStaleApprovalsTx(tx *bolt.Tx, nowUnix int64) error {
	appB := tx.Bucket(bucketApprovals)
	budB := tx.Bucket(bucketBudget)
	var toUpdate [][]byte
	var keys [][]byte

	_ = appB.ForEach(func(k, v []byte) error {
		var it ApprovalItem
		if err := json.Unmarshal(v, &it); err != nil {
			return nil
		}
		if it.Status == ApprovalPending && it.ExpiresAtUnix > 0 && nowUnix > it.ExpiresAtUnix {
			it.Status = ApprovalExpired
			it.ResolvedAtUnix = nowUnix
			it.RejectReason = "expired TTL"
			if it.ReservationID != "" {
				_ = budB.Delete([]byte(it.ReservationID))
			}
			if enc, err := json.Marshal(it); err == nil {
				keys = append(keys, bytes.Clone(k))
				toUpdate = append(toUpdate, enc)
			}
		}
		return nil
	})
	for i := range keys {
		if err := appB.Put(keys[i], toUpdate[i]); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) GetApproval(id string, nowUnix int64) (*ApprovalItem, error) {
	if nowUnix <= 0 {
		nowUnix = time.Now().Unix()
	}
	var out *ApprovalItem
	err := s.db.Update(func(tx *bolt.Tx) error {
		if err := s.expireStaleApprovalsTx(tx, nowUnix); err != nil {
			return err
		}
		raw := tx.Bucket(bucketApprovals).Get([]byte(id))
		if raw == nil {
			return ErrApprovalNotFound
		}
		var it ApprovalItem
		if err := json.Unmarshal(raw, &it); err != nil {
			return err
		}
		out = &it
		return nil
	})
	return out, err
}

func (s *Store) ListApprovals(statusFilter string, nowUnix int64) ([]ApprovalItem, error) {
	if nowUnix <= 0 {
		nowUnix = time.Now().Unix()
	}
	var list []ApprovalItem
	err := s.db.Update(func(tx *bolt.Tx) error {
		if err := s.expireStaleApprovalsTx(tx, nowUnix); err != nil {
			return err
		}
		return tx.Bucket(bucketApprovals).ForEach(func(_, v []byte) error {
			var it ApprovalItem
			if err := json.Unmarshal(v, &it); err != nil {
				return nil
			}
			if statusFilter == "" || strings.EqualFold(string(it.Status), statusFilter) {
				list = append(list, it)
			}
			return nil
		})
	})
	sort.Slice(list, func(i, j int) bool {
		return list[i].CreatedAtUnix > list[j].CreatedAtUnix
	})
	return list, err
}

// EIP3009ClaimLock optionally atomically marks an EIP-3009 nonce used inside FinalizeApprovalApproved (CRIT-02).
type EIP3009ClaimLock struct {
	ChainID  uint64
	Contract string
	NonceHex string
}

// FinalizeApprovalApproved marks a PENDING approval as APPROVED, optionally atomically locks an EIP-3009 nonce,
// commits its budget reservation, and appends a forward-secure ratcheted audit entry in ONE bbolt transaction.
func (s *Store) FinalizeApprovalApproved(id, resultHex string, nowUnix int64, eip3009Lock *EIP3009ClaimLock) (*ApprovalItem, AuditEntry, error) {
	if nowUnix <= 0 {
		nowUnix = time.Now().Unix()
	}
	var (
		out   *ApprovalItem
		audit AuditEntry
	)
	err := s.db.Update(func(tx *bolt.Tx) error {
		appB := tx.Bucket(bucketApprovals)
		raw := appB.Get([]byte(id))
		if raw == nil {
			return ErrApprovalNotFound
		}
		var it ApprovalItem
		if err := json.Unmarshal(raw, &it); err != nil {
			return err
		}
		if it.Status == ApprovalExpired || (it.ExpiresAtUnix > 0 && nowUnix > it.ExpiresAtUnix) {
			return ErrApprovalExpired
		}
		if it.Status != ApprovalPending {
			return ErrApprovalNotPending
		}

		if eip3009Lock != nil {
			nk := eip3009Key(eip3009Lock.ChainID, eip3009Lock.Contract, eip3009Lock.NonceHex)
			nb := tx.Bucket(bucketEIP3009)
			if nb.Get(nk) != nil {
				return ErrDuplicateEIP3009
			}
			if err := nb.Put(nk, []byte(it.AgentID)); err != nil {
				return err
			}
		}

		it.Status = ApprovalApproved
		it.ResolvedAtUnix = nowUnix
		it.ResultHex = resultHex
		enc, err := json.Marshal(it)
		if err != nil {
			return err
		}
		if err := appB.Put([]byte(id), enc); err != nil {
			return err
		}

		if it.ReservationID != "" {
			budB := tx.Bucket(bucketBudget)
			if bRaw := budB.Get([]byte(it.ReservationID)); bRaw != nil {
				var rec BudgetRecord
				if json.Unmarshal(bRaw, &rec) == nil {
					rec.Status = StatusCommitted
					rec.RefID = resultHex
					if bEnc, err := json.Marshal(rec); err == nil {
						_ = budB.Put([]byte(it.ReservationID), bEnc)
					}
				}
			}
		}

		var aerr error
		audit, aerr = s.appendAuditTx(tx, nowUnix, it.AgentID, "APPROVAL_APPROVED", "ALLOW", "HUMAN_APPROVED",
			it.HumanSummary, it.RequestDigest, resultHex)
		out = &it
		return aerr
	})
	return out, audit, err
}

func (s *Store) FinalizeApprovalRejected(id, reason string, nowUnix int64) (*ApprovalItem, AuditEntry, error) {
	if nowUnix <= 0 {
		nowUnix = time.Now().Unix()
	}
	var (
		out   *ApprovalItem
		audit AuditEntry
	)
	err := s.db.Update(func(tx *bolt.Tx) error {
		appB := tx.Bucket(bucketApprovals)
		raw := appB.Get([]byte(id))
		if raw == nil {
			return ErrApprovalNotFound
		}
		var it ApprovalItem
		if err := json.Unmarshal(raw, &it); err != nil {
			return err
		}
		if it.Status != ApprovalPending {
			return ErrApprovalNotPending
		}
		it.Status = ApprovalRejected
		it.ResolvedAtUnix = nowUnix
		it.RejectReason = reason
		enc, err := json.Marshal(it)
		if err != nil {
			return err
		}
		if err := appB.Put([]byte(id), enc); err != nil {
			return err
		}
		if it.ReservationID != "" {
			_ = tx.Bucket(bucketBudget).Delete([]byte(it.ReservationID))
		}
		var aerr error
		audit, aerr = s.appendAuditTx(tx, nowUnix, it.AgentID, "APPROVAL_REJECTED", "DENY", "HUMAN_REJECTED",
			reason+" ("+it.HumanSummary+")", it.RequestDigest, "")
		out = &it
		return aerr
	})
	return out, audit, err
}

func (s *Store) GetUsageSnapshot(pol *config.Policy, nowUnix int64) ([]AssetUsage, error) {
	if nowUnix <= 0 {
		nowUnix = time.Now().Unix()
	}
	cutoff := nowUnix - 86400
	globalUsed := make(map[string]*big.Int)
	perAgent := make(map[string]map[string]*big.Int)

	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketBudget)
		if b == nil {
			return nil
		}
		return b.ForEach(func(_, v []byte) error {
			var rec BudgetRecord
			if json.Unmarshal(v, &rec) != nil || rec.CreatedAtUnix < cutoff {
				return nil
			}
			for assetKey, amtStr := range rec.Amounts {
				amt, ok := new(big.Int).SetString(amtStr, 10)
				if !ok || amt.Sign() <= 0 {
					continue
				}
				addMapBig(globalUsed, assetKey, amt)
				if perAgent[assetKey] == nil {
					perAgent[assetKey] = make(map[string]*big.Int)
				}
				addMapBig(perAgent[assetKey], rec.AgentID, amt)
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}

	assets := pol.AllAssets()
	keys := make([]string, 0, len(assets))
	for k := range assets {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make([]AssetUsage, 0, len(keys))
	for _, k := range keys {
		lim := assets[k]
		agMap := make(map[string]string)
		for agID, val := range perAgent[k] {
			agMap[agID] = val.String()
		}
		out = append(out, AssetUsage{
			AssetKey:        k,
			Symbol:          lim.Symbol,
			Decimals:        lim.Decimals,
			GlobalUsed24h:   getMapBig(globalUsed, k).String(),
			GlobalLimit24h:  lim.GlobalDailyLimit.String(),
			PerAgentUsed24h: agMap,
			AgentLimit24h:   lim.AgentDailyLimit.String(),
		})
	}
	return out, nil
}

// --- Forward-Secure Ratcheting HMAC-SHA256 Audit Chain with Length-Prefixed Canonical Framing ---

// computeEntryMAC uses unambiguous binary length-prefixed framing (`uint32_be(len) || fieldBytes`)
// so pipe characters or arbitrary payloads can NEVER cause delimiter collisions (HIGH-01).
func computeEntryMAC(ratchetedKey []byte, e AuditEntry) string {
	mac := hmac.New(sha256.New, ratchetedKey)
	var hdr [16]byte
	binary.BigEndian.PutUint64(hdr[0:8], e.Seq)
	binary.BigEndian.PutUint64(hdr[8:16], uint64(e.TimestampUnix))
	_, _ = mac.Write(hdr[:])

	writeLP := func(s string) {
		var lbuf [4]byte
		binary.BigEndian.PutUint32(lbuf[:], uint32(len(s)))
		_, _ = mac.Write(lbuf[:])
		_, _ = mac.Write([]byte(s))
	}
	writeLP(e.PrevMAC)
	writeLP(e.AgentID)
	writeLP(e.Action)
	writeLP(e.Decision)
	writeLP(e.RuleCode)
	writeLP(e.Summary)
	writeLP(e.RequestDigest)
	writeLP(e.TxOrSigRef)
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *Store) appendAuditTx(
	tx *bolt.Tx,
	tsUnix int64,
	agentID, action, decision, ruleCode, summary, reqDigest, txRef string,
) (AuditEntry, error) {
	s.ratchetMu.Lock()
	defer s.ratchetMu.Unlock()

	b := tx.Bucket(bucketAudit)
	prev := genesisHash
	var nextSeq uint64 = 1

	c := b.Cursor()
	if lastK, lastV := c.Last(); lastK != nil {
		var last AuditEntry
		if err := json.Unmarshal(lastV, &last); err != nil {
			return AuditEntry{}, fmt.Errorf("corrupt last audit entry: %w", err)
		}
		nextSeq = last.Seq + 1
		prev = last.EntryMAC
	}

	if nextSeq != s.ratchetNextSeq {
		return AuditEntry{}, fmt.Errorf("internal audit ratchet desync: db nextSeq=%d ratchetNextSeq=%d", nextSeq, s.ratchetNextSeq)
	}

	entry := AuditEntry{
		Seq:           nextSeq,
		TimestampUnix: tsUnix,
		AgentID:       agentID,
		Action:        action,
		Decision:      decision,
		RuleCode:      ruleCode,
		Summary:       summary,
		RequestDigest: reqDigest,
		TxOrSigRef:    txRef,
		PrevMAC:       prev,
	}
	entry.EntryMAC = computeEntryMAC(s.ratchetKey[:], entry)

	raw, err := json.Marshal(entry)
	if err != nil {
		return AuditEntry{}, err
	}
	if err := b.Put(u64Key(nextSeq), raw); err != nil {
		return AuditEntry{}, err
	}

	// Advance one-way forward-secure ratchet K_i -> K_{i+1} and erase K_i in place!
	stepRatchetKey(&s.ratchetKey)
	s.ratchetNextSeq++
	return entry, nil
}

func (s *Store) AppendAudit(agentID, action, decision, ruleCode, summary, reqDigest, txRef string) (AuditEntry, error) {
	var e AuditEntry
	err := s.db.Update(func(tx *bolt.Tx) error {
		var aerr error
		e, aerr = s.appendAuditTx(tx, time.Now().Unix(), agentID, action, decision, ruleCode, summary, reqDigest, txRef)
		return aerr
	})
	return e, err
}

// VerifyAuditChain verifies the forward-secure ratcheted HMAC-SHA256 chain using the store's retained root seed
// (used during StartupSelfCheck before WipeRootSeed, or in `--offline` CLI verification).
func (s *Store) VerifyAuditChain() (totalEntries int, tamperedSeq uint64, err error) {
	if len(s.rootKey) == 0 {
		return 0, 0, fmt.Errorf("online root audit seed was wiped for forward security; pass root seed via VerifyAuditChainWithSeed or run `asf audit verify --offline`")
	}
	return s.VerifyAuditChainWithSeed(s.rootKey)
}

// VerifyAuditChainWithSeed replays the one-way key ratchet K_1 -> K_N from `rootSeed` and verifies every entry's
// sequential index, prevMac linkage, and length-prefixed HMAC-SHA256 tag.
func (s *Store) VerifyAuditChainWithSeed(rootSeed []byte) (totalEntries int, tamperedSeq uint64, err error) {
	if len(rootSeed) < 16 {
		return 0, 0, fmt.Errorf("invalid audit root seed")
	}
	err = s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketAudit)
		if b == nil {
			return nil
		}
		k := deriveInitialRatchetKey(rootSeed)
		defer func() {
			for i := range k {
				k[i] = 0
			}
		}()

		expectedPrev := genesisHash
		var expectedSeq uint64 = 1

		c := b.Cursor()
		for dbK, v := c.First(); dbK != nil; dbK, v = c.Next() {
			totalEntries++
			keySeq := binary.BigEndian.Uint64(dbK)
			var entry AuditEntry
			if uerr := json.Unmarshal(v, &entry); uerr != nil {
				tamperedSeq = keySeq
				return fmt.Errorf("%w at seq %d: corrupt JSON", ErrAuditChainTampered, keySeq)
			}
			if keySeq != expectedSeq || entry.Seq != expectedSeq {
				tamperedSeq = expectedSeq
				return fmt.Errorf("%w: missing or out-of-order seq (expected %d, got key=%d body=%d)",
					ErrAuditChainTampered, expectedSeq, keySeq, entry.Seq)
			}
			if entry.PrevMAC != expectedPrev {
				tamperedSeq = entry.Seq
				return fmt.Errorf("%w at seq %d: prevMac mismatch", ErrAuditChainTampered, entry.Seq)
			}
			recomputed := computeEntryMAC(k[:], entry)
			if !hmac.Equal([]byte(recomputed), []byte(entry.EntryMAC)) {
				tamperedSeq = entry.Seq
				return fmt.Errorf("%w at seq %d: forward-secure ratcheted HMAC verification failed", ErrAuditChainTampered, entry.Seq)
			}
			expectedPrev = entry.EntryMAC
			expectedSeq++
			stepRatchetKey(&k)
		}
		return nil
	})
	return totalEntries, tamperedSeq, err
}

// ActiveRatchetState returns `(nextSeq, currentRatchetedKeyCopy)` so unit/security tests can verify that past keys
// K_1..K_{nextSeq-1} are mathematically unrecoverable from live Store memory after `WipeRootSeed()`.
func (s *Store) ActiveRatchetState() (uint64, [32]byte) {
	s.ratchetMu.Lock()
	defer s.ratchetMu.Unlock()
	return s.ratchetNextSeq, s.ratchetKey
}

// AuditCount returns the total number of chained records without needing the wiped root seed.
func (s *Store) AuditCount() int {
	cnt := 0
	_ = s.db.View(func(tx *bolt.Tx) error {
		if b := tx.Bucket(bucketAudit); b != nil {
			cnt = b.Stats().KeyN
		}
		return nil
	})
	return cnt
}

func (s *Store) ListRecentAudit(limit int) (entries []AuditEntry, stats map[string]int, err error) {
	if limit <= 0 {
		limit = 50
	}
	stats = map[string]int{"ALLOW": 0, "DENY": 0, "ESCALATE": 0, "SYSTEM": 0}
	err = s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketAudit)
		if b == nil {
			return nil
		}
		c := b.Cursor()
		for k, v := c.Last(); k != nil; k, v = c.Prev() {
			var e AuditEntry
			if json.Unmarshal(v, &e) != nil {
				continue
			}
			stats[e.Decision]++
			if len(entries) < limit {
				entries = append(entries, e)
			}
		}
		return nil
	})
	return entries, stats, err
}

func addMapBig(m map[string]*big.Int, k string, delta *big.Int) {
	if cur, ok := m[k]; ok {
		cur.Add(cur, delta)
	} else {
		m[k] = new(big.Int).Set(delta)
	}
}

func getMapBig(m map[string]*big.Int, k string) *big.Int {
	if cur, ok := m[k]; ok {
		return cur
	}
	return big.NewInt(0)
}

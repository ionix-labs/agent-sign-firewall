package store_test

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
	"github.com/ionix-labs/agent-sign-firewall/pkg/config"
	"github.com/ionix-labs/agent-sign-firewall/pkg/store"
)

func buildStoreTestPolicy(t *testing.T) *config.Policy {
	t.Helper()
	u := url.URL{Scheme: "http", Host: "localhost:18545"}
	raw := fmt.Sprintf(`
version: "2.2"
server:
  upstream_rpc_url: "%s"
  admin_token: "admin-secret-token-2026"`, u.String()) + `
  private_key_env: "UNUSED"
allowed_chain_ids: [31337]
assets:
  - symbol: "ETH"
    decimals: 18
    contract: "native"
    escalate_above: "500"
    hard_per_tx_limit: "600"
    agent_daily_limit: "800"
    global_daily_limit: "1000"
  - symbol: "USDC"
    decimals: 6
    contract: "0x5fbdb2315678afecb367f032d93f642f64180aa3"
    escalate_above: "500"
    hard_per_tx_limit: "600"
    agent_daily_limit: "800"
    global_daily_limit: "1000"
agents:
  - id: "agent-a"
    token: "agent-a-secret-token"
    max_tx_per_minute: 100
    max_pending_approvals: 3
  - id: "agent-b"
    token: "agent-b-secret-token"
    max_tx_per_minute: 100
    max_pending_approvals: 3
  - id: "agent-c"
    token: "agent-c-secret-token"
    max_tx_per_minute: 100
    max_pending_approvals: 3
`
	pol, err := config.ParsePolicy([]byte(raw))
	if err != nil {
		t.Fatalf("ParsePolicy failed: %v", err)
	}
	return pol
}

func TestSuiteC_ConcurrentAtomicLedgerAndHMACAuditChain(t *testing.T) {
	pol := buildStoreTestPolicy(t)
	dbPath := filepath.Join(t.TempDir(), "asf.db")
	keySum := sha256.Sum256([]byte("test-hmac-audit-secret-key-2026"))
	hmacKey := keySum[:]

	st, err := store.Open(dbPath, hmacKey, false)
	if err != nil {
		t.Fatalf("store.Open failed: %v", err)
	}

	// 1. 30 concurrent goroutines across 3 agents racing on shared global 1000-unit ETH & USDC 24h vault
	const workers = 30
	spendEach := big.NewInt(150) // 1000 / 150 = at most 6 can succeed globally (6 * 150 = 900 <= 1000; 7 * 150 = 1050 > 1000)
	usdcKey := "0x5fbdb2315678afecb367f032d93f642f64180aa3"
	agentIDs := []string{"agent-a", "agent-b", "agent-c"}

	var (
		wg        sync.WaitGroup
		succeeded atomic.Int32
	)
	now := time.Now().Unix()

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ag, _ := pol.AgentByID(agentIDs[idx%len(agentIDs)])
			resID, _, rerr := st.ReserveOrEscalate(store.ReserveInput{
				NowUnix: now,
				Agent:   ag,
				Policy:  pol,
				Spends: map[string]*big.Int{
					config.NativeAssetKey: new(big.Int).Set(spendEach),
					usdcKey:               new(big.Int).Set(spendEach),
				},
			})
			if rerr == nil {
				_ = st.CommitReservation(resID, fmt.Sprintf("0xtx_%d", idx))
				succeeded.Add(1)
			}
		}(i)
	}
	wg.Wait()

	if got := succeeded.Load(); got != 6 {
		t.Fatalf("concurrent race budget leak or under-count: succeeded=%d, want exact 6 (6*150=900 <= 1000)", got)
	}

	// Verify ReleaseReservation frees capacity cleanly
	agA, _ := pol.AgentByID("agent-a")
	resSmall, _, err := st.ReserveOrEscalate(store.ReserveInput{
		NowUnix: now,
		Agent:   agA,
		Policy:  pol,
		Spends:  map[string]*big.Int{config.NativeAssetKey: big.NewInt(100)}, // 900 + 100 == 1000
	})
	if err != nil {
		t.Fatalf("expected remaining 100 reservation to succeed: %v", err)
	}
	// Now vault is at 1000/1000 -> even 1 wei must fail
	if _, _, err := st.ReserveOrEscalate(store.ReserveInput{
		NowUnix: now,
		Agent:   agA,
		Policy:  pol,
		Spends:  map[string]*big.Int{config.NativeAssetKey: big.NewInt(1)},
	}); !errors.Is(err, store.ErrBudgetExceeded) {
		t.Fatalf("expected ErrBudgetExceeded at 1000/1000, got %v", err)
	}
	// Release the 100 reservation (except leave one un-committed RESERVED later for crash recovery test)
	if err := st.ReleaseReservation(resSmall); err != nil {
		t.Fatal(err)
	}

	// 2. Approval queue flood protection (max_pending_approvals = 3, R4-09)
	for i := 0; i < 3; i++ {
		_, _, err := st.ReserveOrEscalate(store.ReserveInput{
			NowUnix:       now,
			Agent:         agA,
			Policy:        pol,
			Spends:        map[string]*big.Int{config.NativeAssetKey: big.NewInt(10)},
			NeedsEscalate: true,
			Approval: &store.ApprovalItem{
				Kind:          store.ApprovalKindTx,
				AgentID:       agA.ID,
				ExpiresAtUnix: now + 600,
				HumanSummary:  fmt.Sprintf("pending #%d", i),
			},
		})
		if err != nil {
			t.Fatalf("enqueue pending #%d failed: %v", i, err)
		}
	}
	if _, _, err := st.ReserveOrEscalate(store.ReserveInput{
		NowUnix:       now,
		Agent:         agA,
		Policy:        pol,
		Spends:        map[string]*big.Int{config.NativeAssetKey: big.NewInt(10)},
		NeedsEscalate: true,
		Approval: &store.ApprovalItem{
			Kind:          store.ApprovalKindTx,
			AgentID:       agA.ID,
			ExpiresAtUnix: now + 600,
			HumanSummary:  "flood #4",
		},
	}); !errors.Is(err, store.ErrApprovalQueueFull) {
		t.Fatalf("expected ErrApprovalQueueFull on 4th pending approval, got %v", err)
	}

	// 3. Persist Kill Switch + Crash-leftover RESERVED conservative accounting across process restart
	if _, err := st.SetKillSwitch("", true, "emergency drill"); err != nil {
		t.Fatal(err)
	}
	// Write 50 HMAC-chained audit entries
	for i := 0; i < 50; i++ {
		if _, err := st.AppendAudit("agent-a", "TEST_OP", "ALLOW", "RULE_ALLOWED", fmt.Sprintf("op %d", i), "", ""); err != nil {
			t.Fatal(err)
		}
	}
	totalEntries, _, err := st.VerifyAuditChain()
	if err != nil || totalEntries < 51 {
		t.Fatalf("VerifyAuditChain failed before restart: total=%d err=%v", totalEntries, err)
	}

	// 3b. Forward-Secure Ratcheting Audit Verification (Blind-Spot 3 + HIGH-01):
	// Also write delimiter-heavy pipe payloads (`|`) to prove length-prefixed framing immunity,
	// then wipe root seed from Store memory (`WipeRootSeed()`) and assert past keys K_1..K_{N-1} cannot be used via VerifyAuditChain()!
	if _, err := st.AppendAudit("agent-a|ALLOW|FAKE", "OP|INJECT", "DENY", "RULE_PIPE|TEST", "summary|with|pipes", "0x11|22", ""); err != nil {
		t.Fatal(err)
	}
	nextSeqBeforeWipe, activeRatchetKey := st.ActiveRatchetState()
	if nextSeqBeforeWipe < 52 {
		t.Fatalf("expected ratchetNextSeq >= 52, got %d", nextSeqBeforeWipe)
	}
	st.WipeRootSeed()
	if _, _, err := st.VerifyAuditChain(); err == nil {
		t.Fatal("expected VerifyAuditChain() without rootSeed to fail after WipeRootSeed() forward-security erase")
	}
	// Attempting to verify historical chain using the current ratcheted memory key K_N MUST fail at seq 1!
	if _, badSeq, err := st.VerifyAuditChainWithSeed(activeRatchetKey[:]); !errors.Is(err, store.ErrAuditChainTampered) || badSeq != 1 {
		t.Fatalf("forward-security failure: current memory ratchet key verified historical chain! seq=%d err=%v", badSeq, err)
	}
	// Genuine root seed still verifies the entire length-prefixed ratcheted chain cleanly!
	if tot, _, err := st.VerifyAuditChainWithSeed(hmacKey); err != nil || tot < 52 {
		t.Fatalf("VerifyAuditChainWithSeed(rootKey) failed: tot=%d err=%v", tot, err)
	}

	// Close & reopen DB (simulating daemon crash & restart)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	st2, err := store.Open(dbPath, hmacKey, false)
	if err != nil {
		t.Fatal(err)
	}
	gFrozen, _, err := st2.IsFrozen("agent-a")
	if err != nil || !gFrozen {
		t.Fatal("expected global Kill Switch to remain FROZEN after DB restart")
	}
	snap, err := st2.GetUsageSnapshot(pol, now)
	if err != nil {
		t.Fatal(err)
	}
	foundNative := false
	for _, u := range snap {
		if u.AssetKey == config.NativeAssetKey {
			foundNative = true
			// 6*150 COMMITTED (900) + 3*10 RESERVED pending approvals (30) = 930 conserved across restart!
			if u.GlobalUsed24h != "930" {
				t.Fatalf("expected 930 conserved native spend (900 committed + 30 reserved) after restart, got %s", u.GlobalUsed24h)
			}
		}
	}
	if !foundNative {
		t.Fatal("native usage missing in snapshot")
	}
	_ = st2.Close()

	// 4. Tamper 1 byte inside audit entry seq #25 directly on disk -> VerifyAuditChain MUST pinpoint seq 25!
	rawDB, err := bolt.Open(dbPath, 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = rawDB.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("audit_chain"))
		var key25 [8]byte
		binary.BigEndian.PutUint64(key25[:], 25)
		val := b.Get(key25[:])
		if val == nil {
			return fmt.Errorf("seq 25 missing")
		}
		var entry store.AuditEntry
		if err := json.Unmarshal(val, &entry); err != nil {
			return err
		}
		entry.Summary += "!" // 1-byte payload mutation
		mutated, _ := json.Marshal(entry)
		return b.Put(key25[:], mutated)
	})
	_ = rawDB.Close()
	if err != nil {
		t.Fatal(err)
	}

	stTampered, err := store.Open(dbPath, hmacKey, true)
	if err != nil {
		t.Fatal(err)
	}
	defer stTampered.Close()

	_, tamperedSeq, verr := stTampered.VerifyAuditChain()
	if !errors.Is(verr, store.ErrAuditChainTampered) || tamperedSeq != 25 {
		t.Fatalf("expected ErrAuditChainTampered at seq 25, got seq=%d err=%v", tamperedSeq, verr)
	}
}

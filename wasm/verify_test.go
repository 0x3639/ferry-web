package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/btcsuite/btcd/txscript"
	"github.com/zenon/ferry-web/wasm/znn"
)

// The token an HTLC holds is as much a term of the trade as how much of it, and
// nothing else in Verify constrains it: a counterparty can issue a token this
// morning and lock the agreed NUMBER of units of it, satisfying the hashlock,
// both parties, the expiry and the amount.
func TestZenonVerifyRefusesTheWrongToken(t *testing.T) {
	c := &znn.Client{}
	base := func() *znn.HtlcInfo {
		return &znn.HtlcInfo{
			HashLocked: "z1me", TimeLocked: "z1them",
			HashType: znn.HashTypeSHA256, KeyMaxSize: 32,
			Amount:        "1000000000",
			TokenStandard: znn.ZnnTokenStandard,
		}
	}
	want := znn.VerifyParams{
		ExpectRecipient: "z1me", ExpectSender: "z1them",
		ExpectTokenStandard: znn.ZnnTokenStandard,
		MinAmount:           big.NewInt(1_000_000_000),
	}
	if err := c.Verify(base(), want); err != nil {
		t.Fatalf("rejected an HTLC holding the agreed token: %v", err)
	}

	scam := base()
	scam.TokenStandard = "zts1scamxxxxxxxxxxxxxxxxxxx"
	err := c.Verify(scam, want)
	if err == nil {
		t.Fatal("accepted an HTLC holding a token nobody agreed to")
	}
	if !strings.Contains(err.Error(), "zts1scam") {
		t.Errorf("the rejection does not name the token that was found: %v", err)
	}
}

// A swap record written before the token field was defaulted still has to
// verify, and the creation form has always said a blank token means ZNN. If
// AgreedToken did not resolve that, such a record would produce an empty
// expectation -- which is the no-token-check hole all over again -- or an
// unfixable refusal, since the token is not editable after creation.
func TestAgreedTokenDefaultsToZnn(t *testing.T) {
	if got := (ZenonLeg{}).AgreedToken(); got != znn.ZnnTokenStandard {
		t.Errorf("a blank token standard resolves to %q, want %q", got, znn.ZnnTokenStandard)
	}
	const other = "zts1qsrxxxxxxxxxxxxxmrhjll"
	if got := (ZenonLeg{TokenStandard: other}).AgreedToken(); got != other {
		t.Errorf("a named token standard resolves to %q, want %q", got, other)
	}
	// And the expectation handed to Verify carries it, so a record with no
	// token still constrains which token the HTLC may hold.
	sw := &Swap{Leg: LegSend, Role: RoleInitiator}
	if got := zenonVerifyParams(sw).ExpectTokenStandard; got != znn.ZnnTokenStandard {
		t.Errorf("verification expects token %q, want %q", got, znn.ZnnTokenStandard)
	}
}

// An amount that was agreed and then not compared must not come back as one
// that matched. This is the fail-open the token-decimals lookup used to have:
// any error there left MinAmount nil, Verify returned nil, and the card printed
// "amount ... all match".
func TestZenonVerifyRefusesAnUncheckableAmount(t *testing.T) {
	c := &znn.Client{}
	info := &znn.HtlcInfo{
		HashLocked: "z1me", TimeLocked: "z1them",
		HashType: znn.HashTypeSHA256, KeyMaxSize: 32, Amount: "1000000000",
	}
	err := c.Verify(info, znn.VerifyParams{
		ExpectRecipient:   "z1me",
		AmountUncheckable: "could not read token zts1... from the node",
	})
	if err == nil {
		t.Fatal("reported a skipped amount check as a passed one")
	}
	if !strings.Contains(err.Error(), "could not be checked") {
		t.Errorf("the rejection does not say the check was skipped: %v", err)
	}
}

// Nothing an entry says may become one of the swap's own terms. Adopting the
// observed token as the agreed one is what would let a rejected HTLC pass on a
// second attempt: the first verification records the counterparty's token as
// "what we agreed", and the second finds them equal.
func TestVerificationNeverAdoptsTheObservedToken(t *testing.T) {
	const scam = "zts1scamxxxxxxxxxxxxxxxxxxx"
	for name, sw := range map[string]*Swap{
		"a swap that named a token":    {Zenon: ZenonLeg{TokenStandard: znn.ZnnTokenStandard}},
		"a swap that named none":       {},
		"a swap with an amount agreed": {Zenon: ZenonLeg{AmountDisplay: "10"}},
	} {
		// The write-back VerifyZenon performs, without the node round trip.
		sw.Zenon.HtlcID = "aa" + strings.Repeat("00", 31)
		sw.Zenon.ObservedToken = scam
		sw.Zenon.Verified = false

		if sw.Zenon.TokenStandard == scam {
			t.Errorf("%s: the observed token became the agreed one", name)
		}
		if got := zenonVerifyParams(sw).ExpectTokenStandard; got == scam {
			t.Errorf("%s: a re-verification would now expect the counterparty's token", name)
		}
	}
}

// The node is asked for one entry. An answer describing a different one is not
// the object being verified, whatever it says.
func TestZenonVerifyRefusesAnotherEntry(t *testing.T) {
	c := &znn.Client{}
	info := &znn.HtlcInfo{
		ID: "aa" + strings.Repeat("00", 31), HashLocked: "z1me",
		HashType: znn.HashTypeSHA256, KeyMaxSize: 32, Amount: "1",
	}
	if err := c.Verify(info, znn.VerifyParams{ExpectID: info.ID}); err != nil {
		t.Fatalf("rejected the entry that was asked for: %v", err)
	}
	if err := c.Verify(info, znn.VerifyParams{ExpectID: "bb" + strings.Repeat("00", 31)}); err == nil {
		t.Error("accepted an answer describing a different entry")
	}
}

// A 64-character hex string is also valid base64, decoding without complaint
// into 48 meaningless bytes -- so "try base64, fall back to hex on error" never
// reached the fallback and a hex hashlock failed verification against a
// 96-character value.
func TestHashLockAcceptsBothEncodings(t *testing.T) {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i)
	}
	wantHex := hex.EncodeToString(raw)

	for name, encoded := range map[string]string{
		"base64 (what a go-zenon node sends)": base64.StdEncoding.EncodeToString(raw),
		"hex (what some tooling sends)":       wantHex,
	} {
		info := &znn.HtlcInfo{HashLock: encoded}
		if got := info.HashLockHex(); got != wantHex {
			t.Errorf("%s: HashLockHex = %s, want %s", name, got, wantHex)
		}
	}
}

// A locktime the parser reads as a sensible number but CHECKLOCKTIMEVERIFY
// refuses to read at all is a contract that passes every check this program
// makes and has a refund branch no node will ever execute. The parser is the
// last point before funding at which that can be caught.
func TestParseRejectsLocktimesTheScriptEngineWillNot(t *testing.T) {
	refund, redeem := mustKey(t), mustKey(t)
	_, hash, _ := NewSecret()
	locktime := time.Now().Add(48 * time.Hour).Unix()

	good := buildTemplate(t, SecretSize, hash, redeem.PKH, locktime, refund.PKH)
	if _, err := ParseContract(good); err != nil {
		t.Fatalf("rejected a well-formed contract: %v", err)
	}

	// The same value, padded to eight bytes. Bitcoin's CLTV reads at most five.
	padded := make([]byte, 8)
	for i, v := 0, locktime; i < 8; i, v = i+1, v>>8 {
		padded[i] = byte(v)
	}
	if _, err := ParseContract(templateWithRawLocktime(t, hash, redeem.PKH, padded, refund.PKH)); err == nil {
		t.Error("accepted a locktime wider than CHECKLOCKTIMEVERIFY will read")
	}

	// Five bytes is legal for CLTV, but only when the fifth is not pure padding.
	nonMinimal := make([]byte, 5)
	for i, v := 0, locktime; i < 5; i, v = i+1, v>>8 {
		nonMinimal[i] = byte(v)
	}
	if nonMinimal[4] != 0 {
		t.Fatalf("test needs a locktime that fits in four bytes, got a fifth byte of %#x", nonMinimal[4])
	}
	if _, err := ParseContract(templateWithRawLocktime(t, hash, redeem.PKH, nonMinimal, refund.PKH)); err == nil {
		t.Error("accepted a non-minimally-encoded locktime, which MINIMALDATA rejects")
	}
}

// templateWithRawLocktime emits the contract shape with the locktime pushed as
// exactly the given bytes, which ScriptBuilder.AddInt64 will not do.
func templateWithRawLocktime(t *testing.T, hash, pkhRedeem, locktime, pkhRefund []byte) []byte {
	t.Helper()
	b := txscript.NewScriptBuilder()
	b.AddOp(txscript.OP_IF)
	b.AddOp(txscript.OP_SIZE)
	b.AddInt64(SecretSize)
	b.AddOp(txscript.OP_EQUALVERIFY)
	b.AddOp(txscript.OP_SHA256)
	b.AddData(hash)
	b.AddOp(txscript.OP_EQUALVERIFY)
	b.AddOp(txscript.OP_DUP)
	b.AddOp(txscript.OP_HASH160)
	b.AddData(pkhRedeem)
	b.AddOp(txscript.OP_ELSE)
	b.AddData(locktime)
	b.AddOp(txscript.OP_CHECKLOCKTIMEVERIFY)
	b.AddOp(txscript.OP_DROP)
	b.AddOp(txscript.OP_DUP)
	b.AddOp(txscript.OP_HASH160)
	b.AddData(pkhRefund)
	b.AddOp(txscript.OP_ENDIF)
	b.AddOp(txscript.OP_EQUALVERIFY)
	b.AddOp(txscript.OP_CHECKSIG)
	script, err := b.Script()
	if err != nil {
		t.Fatalf("build template: %v", err)
	}
	return script
}

// A node that cannot answer is not a chain that disagrees.
//
// The two used to be recorded identically -- VerifyPending cleared, Verified
// false -- and everything downstream reads that as an answer: useAutoRefresh
// stops re-reading the leg, `owed` in the UI never releases the HTLC id over a
// session because it waits on `verified`, and autopilot will not fund the
// participant's Bitcoin leg. So one unreadable token lookup, on an HTLC that
// was entirely correct, silently ended the swap's ability to move on its own
// and left somebody to notice and press Send by hand.
func TestAnUnansweredCheckLeavesTheLegPending(t *testing.T) {
	const (
		id     = "aa" + "00000000000000000000000000000000000000000000000000000000000000"
		mine   = "z1me"
		theirs = "z1them"
	)
	secretHash := bytes.Repeat([]byte{0xab}, 32)

	// A node that knows the entry, and answers everything else asked of it
	// except the one call `tokenOK` switches off.
	node := func(tokenOK bool, hashLock []byte) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				ID     int    `json:"id"`
				Method string `json:"method"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			reply := func(result any) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": req.ID, "result": result,
				})
			}
			switch req.Method {
			case "ledger.getFrontierMomentum":
				reply(map[string]any{"height": 30000, "timestamp": time.Now().Unix()})
			case "embedded.htlc.getById":
				reply(map[string]any{
					"id": id, "timeLocked": mine, "hashLocked": theirs,
					"tokenStandard": znn.ZnnTokenStandard, "amount": "1000000000",
					"expirationTime": time.Now().Add(48 * time.Hour).Unix(),
					"hashType":       znn.HashTypeSHA256, "keyMaxSize": 32,
					"hashLock": base64.StdEncoding.EncodeToString(hashLock),
				})
			case "embedded.token.getByZts":
				if !tokenOK {
					http.Error(w, "node is having a bad minute", http.StatusServiceUnavailable)
					return
				}
				reply(map[string]any{
					"name": "Zenon", "symbol": "ZNN",
					"tokenStandard": znn.ZnnTokenStandard, "decimals": 8,
				})
			default:
				http.Error(w, "unexpected method "+req.Method, http.StatusNotFound)
			}
		}))
	}

	// LegReceive is this user's own Zenon HTLC -- the one whose id has to reach
	// the counterparty, which is where the stall was felt.
	verify := func(t *testing.T, srv *httptest.Server) *Swap {
		t.Helper()
		m := &Manager{Store: NewStore(NewMemStorage()), Znn: znn.New(srv.URL), Network: "regtest"}
		sw := &Swap{
			ID: "abcdef0123456789", Network: "regtest",
			Role: RoleInitiator, Leg: LegReceive, SecretHash: secretHash,
			Zenon: ZenonLeg{
				HtlcID: id, SelfAddress: mine, PeerAddress: theirs,
				TokenStandard: znn.ZnnTokenStandard, AmountDisplay: "10",
			},
		}
		if err := m.Store.Save(sw); err != nil {
			t.Fatalf("could not save the swap: %v", err)
		}
		got, _, err := m.VerifyZenon(t.Context(), sw.ID, id)
		if err == nil {
			t.Fatal("accepted an HTLC it could not fully check")
		}
		if got == nil {
			t.Fatal("no swap came back from a refusal that read the entry")
		}
		return got
	}

	t.Run("a check that could not run keeps asking", func(t *testing.T) {
		srv := node(false, secretHash)
		defer srv.Close()
		got := verify(t, srv)
		if got.Zenon.Verified {
			t.Error("an unchecked amount was reported as verified")
		}
		if !got.Zenon.VerifyPending {
			t.Error("a node that could not answer was recorded as a verdict: the leg will " +
				"never be re-read, and its id will never reach the counterparty")
		}
	})

	t.Run("a disagreement is an answer", func(t *testing.T) {
		srv := node(true, bytes.Repeat([]byte{0xcd}, 32))
		defer srv.Close()
		got := verify(t, srv)
		if got.Zenon.VerifyPending {
			t.Error("an HTLC read and found wanting was left pending, which reads as " +
				"'not checked yet' and hides a real mismatch behind a spinner")
		}
		if got.Zenon.VerifyError == "" {
			t.Error("a refusal recorded no reason")
		}
	})
}

// A term the swap never recorded is not a check switched off; it is a check
// that cannot run, and a check that cannot run must not read as one that
// passed. This is the finding: an HTLC paying the counterparty's own address
// verified clean on a swap created without an address of its own, and the
// unlock that followed published the preimage for it.
func TestVerifyRefusesTermsThatWereNeverAgreed(t *testing.T) {
	c := &znn.Client{}
	info := &znn.HtlcInfo{
		HashLocked: "z1attacker", TimeLocked: "z1them",
		HashType: znn.HashTypeSHA256, KeyMaxSize: 32,
		Amount: "1000000000", TokenStandard: znn.ZnnTokenStandard,
	}
	err := c.Verify(info, znn.VerifyParams{
		ExpectTokenStandard: znn.ZnnTokenStandard,
		MissingTerms:        []string{"this swap records no Zenon address of your own"},
	})
	if err == nil {
		t.Fatal("an HTLC verified with no recipient to check it against")
	}
	if !strings.Contains(err.Error(), "no Zenon address of your own") {
		t.Errorf("the refusal does not name the missing term: %v", err)
	}
	if znn.CheckIncomplete(err) {
		t.Error("a term nobody agreed was recorded as a check to ask the node about again")
	}
}

// zenonStubNode is a Zenon node that knows one HTLC entry, described by
// `entry` each time it is asked, and one token with the given decimals.
func zenonStubNode(t *testing.T, entry func() map[string]any, decimals int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		reply := func(result any) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
		}
		switch req.Method {
		case "ledger.getFrontierMomentum":
			reply(map[string]any{"height": 30000, "timestamp": time.Now().Unix()})
		case "embedded.htlc.getById":
			reply(entry())
		case "embedded.token.getByZts":
			reply(map[string]any{"name": "Zenon", "symbol": "ZNN",
				"tokenStandard": znn.ZnnTokenStandard, "decimals": decimals})
		default:
			http.Error(w, "unexpected method "+req.Method, http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

const (
	f03Mine     = "z1qq6eg8n43g032hanpsfp02qcdmv7zfj3y2lt5d"
	f03Attacker = "z1qqvwzz2xq7q5gwk6uhcddgrpxlfcyzc8rsu82s"
	f03HtlcID   = "9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f"
)

// An entry that matches every term but the payee, which is whatever paysTo says.
func f03Entry(hash []byte, paysTo *string) func() map[string]any {
	return func() map[string]any {
		return map[string]any{
			"id": f03HtlcID, "timeLocked": f03Attacker, "hashLocked": *paysTo,
			"tokenStandard": znn.ZnnTokenStandard, "amount": "1000000000",
			"expirationTime": time.Now().Add(20 * time.Hour).Unix(),
			"hashType":       znn.HashTypeSHA256, "keyMaxSize": 32,
			"hashLock": base64.StdEncoding.EncodeToString(hash),
		}
	}
}

// The same thing through the manager, against a node: the counterparty's HTLC
// matches every term this swap recorded -- hashlock, token, amount, expiry --
// and pays THEM. With no address of this user's own on the swap, it must be
// refused, not pending; once the address is added it must be refused by name;
// and an HTLC that pays this user must then verify.
func TestIncomingHtlcNeedsARecipientAndAnAmount(t *testing.T) {
	hash := bytes.Repeat([]byte{0xab}, 32)
	paysTo := f03Attacker
	node := zenonStubNode(t, f03Entry(hash, &paysTo), 8)
	m := &Manager{Store: NewStore(NewMemStorage()), Znn: znn.New(node.URL), Network: "regtest"}
	// The Bitcoin initiator who receives ZNN: the counterparty's HTLC is the
	// incoming one, and it has to pay this user. Created without a Zenon
	// address of their own, which the form allows.
	sw := &Swap{
		ID: "abcdef0123456700", Network: "regtest", Role: RoleInitiator, Leg: LegSend,
		State: StateFunded, SecretHash: hash, AmountSats: 400_000,
		LockTime: time.Now().Add(48 * time.Hour).Unix(),
		Zenon:    ZenonLeg{PeerAddress: f03Attacker, AmountDisplay: "10"},
	}
	if err := m.Store.Save(sw); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, _, err := m.VerifyZenon(t.Context(), sw.ID, f03HtlcID)
	if err == nil {
		t.Fatal("an HTLC paying the counterparty verified on a swap with no address of its own")
	}
	if !strings.Contains(err.Error(), "no Zenon address of your own") {
		t.Errorf("the refusal does not say what is missing: %v", err)
	}
	if got.Zenon.Verified || got.Zenon.VerifyPending {
		t.Errorf("verified=%v pending=%v after a refusal for a missing term; want neither",
			got.Zenon.Verified, got.Zenon.VerifyPending)
	}

	// The address is added. It cannot be adopted from what the entry pays --
	// that is the attacker's -- so it comes from the user, and the HTLC is now
	// refused by name.
	if _, err := m.SetZenonTerms(t.Context(), sw.ID, f03Mine, "", ""); err != nil {
		t.Fatalf("SetZenonTerms: %v", err)
	}
	_, _, err = m.VerifyZenon(t.Context(), sw.ID, f03HtlcID)
	if err == nil || !strings.Contains(err.Error(), "hashLocked address is "+f03Attacker) {
		t.Errorf("an HTLC paying the attacker was not refused by name: %v", err)
	}

	// An HTLC that pays this user, with every term on the swap: verified.
	paysTo = f03Mine
	got, _, err = m.VerifyZenon(t.Context(), sw.ID, f03HtlcID)
	if err != nil {
		t.Fatalf("an HTLC paying this user on a complete swap was refused: %v", err)
	}
	if !got.Zenon.Verified {
		t.Error("verified flag not set")
	}

	// With the amount blank, or zero, an HTLC is refused for that.
	for i, amount := range []string{"", "0", "0.00"} {
		m2 := &Manager{Store: NewStore(NewMemStorage()), Znn: m.Znn, Network: m.Network}
		noAmount := &Swap{
			ID: fmt.Sprintf("abcdef012345671%d", i), Network: "regtest", Role: RoleInitiator, Leg: LegSend,
			State: StateFunded, SecretHash: hash, AmountSats: 400_000,
			LockTime: time.Now().Add(48 * time.Hour).Unix(),
			Zenon:    ZenonLeg{SelfAddress: f03Mine, PeerAddress: f03Attacker, AmountDisplay: amount},
		}
		if err := m2.Store.Save(noAmount); err != nil {
			t.Fatalf("Save: %v", err)
		}
		got, _, err = m2.VerifyZenon(t.Context(), noAmount.ID, f03HtlcID)
		if err == nil || !strings.Contains(err.Error(), "Zenon amount") {
			t.Errorf("amount %q: an HTLC verified anyway: %v", amount, err)
		}
		if got != nil && got.Zenon.VerifyPending {
			t.Errorf("amount %q: recorded as pending rather than refused", amount)
		}
	}
}

// The other direction: this user created the HTLC and it must pay the
// counterparty. With no counterparty address recorded there is nothing to hold
// it to, and a verdict would release the id over a session as verified.
func TestOwnHtlcNeedsTheCounterpartysAddress(t *testing.T) {
	hash := bytes.Repeat([]byte{0xab}, 32)
	paysTo := f03Attacker
	node := zenonStubNode(t, f03Entry(hash, &paysTo), 8)
	m := &Manager{Store: NewStore(NewMemStorage()), Znn: znn.New(node.URL), Network: "regtest"}
	sw := &Swap{
		ID: "abcdef0123456733", Network: "regtest", Role: RoleInitiator, Leg: LegReceive,
		SecretHash: hash, Zenon: ZenonLeg{SelfAddress: f03Mine, AmountDisplay: "10"},
	}
	if err := m.Store.Save(sw); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, _, err := m.VerifyZenon(t.Context(), sw.ID, f03HtlcID)
	if err == nil || !strings.Contains(err.Error(), "no Zenon address for the counterparty") {
		t.Errorf("an own HTLC verified with no counterparty address: %v", err)
	}
	if got != nil && (got.Zenon.Verified || got.Zenon.VerifyPending) {
		t.Error("refused, but recorded as verified or pending")
	}
}

// A verdict stored by the release that had this finding survives an upgrade in
// localStorage and in a backup, and `verified` is what the unlock trusts. So it
// is withdrawn on load, the unlock refuses over missing terms regardless, and
// even a complete, verified record is checked against the node again before
// the preimage goes into a block.
func TestStaleVerdictsDoNotUnlock(t *testing.T) {
	// A real secret and its hash: a backup import checks that they agree.
	secret, hash, err := NewSecret()
	if err != nil {
		t.Fatalf("NewSecret: %v", err)
	}
	paysTo := f03Attacker
	node := zenonStubNode(t, f03Entry(hash, &paysTo), 8)
	m := &Manager{Store: NewStore(NewMemStorage()), Znn: znn.New(node.URL), Network: "regtest"}

	// What the old release could have written: verified, with no own address.
	stale := &Swap{
		ID: "abcdef0123456744", Network: "regtest", Role: RoleInitiator, Leg: LegSend,
		State: StateFunded, Key: mustKey(t), Secret: secret, SecretHash: hash, AmountSats: 400_000,
		LockTime: time.Now().Add(48 * time.Hour).Unix(),
		Zenon: ZenonLeg{PeerAddress: f03Attacker, AmountDisplay: "10", HtlcID: f03HtlcID,
			Verified: true},
	}
	if err := m.Store.Save(stale); err != nil {
		t.Fatalf("Save: %v", err)
	}
	loaded, err := m.Store.Load(stale.ID)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Zenon.Verified || loaded.Zenon.VerifyPending {
		t.Error("a verdict reached against incomplete terms survived a load")
	}
	if !strings.Contains(loaded.Zenon.VerifyError, "earlier release") {
		t.Errorf("the withdrawal is not explained: %q", loaded.Zenon.VerifyError)
	}
	// The same record through a backup.
	backup, err := m.Store.Export()
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	fresh := &Manager{Store: NewStore(NewMemStorage()), Znn: m.Znn, Network: "regtest"}
	if _, _, _, err := fresh.Store.Import(backup); err != nil {
		t.Fatalf("Import: %v", err)
	}
	imported, err := fresh.Store.Load(stale.ID)
	if err != nil {
		t.Fatalf("Load after import: %v", err)
	}
	if imported.Zenon.Verified {
		t.Error("a stale verdict survived export and import")
	}

	// planUnlock, handed the record as the old release left it in memory:
	// refused over the missing term before anything else.
	plan := &walletBlockPlan{Block: newWalletBlock(69, f03Mine)}
	err = planUnlock(t.Context(), m, stale, f03Mine, false, plan)
	if err == nil || !strings.Contains(err.Error(), "no Zenon address of your own") {
		t.Errorf("an unlock was planned over a missing term: %v", err)
	}
	if plan.Block.Data != "" {
		t.Error("the preimage was packed into the block")
	}

	// A complete record whose stored verdict is stale in the other way: the
	// entry has changed since. Verified says yes; the node, asked again, says
	// the HTLC pays the attacker.
	complete := &Swap{
		ID: "abcdef0123456755", Network: "regtest", Role: RoleInitiator, Leg: LegSend,
		State: StateFunded, Key: mustKey(t), Secret: secret, SecretHash: hash, AmountSats: 400_000,
		LockTime: time.Now().Add(48 * time.Hour).Unix(),
		Zenon: ZenonLeg{SelfAddress: f03Mine, PeerAddress: f03Attacker, AmountDisplay: "10",
			HtlcID: f03HtlcID, Verified: true},
	}
	plan = &walletBlockPlan{Block: newWalletBlock(69, f03Mine)}
	err = planUnlock(t.Context(), m, complete, f03Mine, false, plan)
	if err == nil || !strings.Contains(err.Error(), "does not pass verification now") {
		t.Errorf("an unlock was planned on a stale verified flag: %v", err)
	}
	if plan.Block.Data != "" {
		t.Error("the preimage was packed into the block")
	}
	// And once the entry really pays this user, the unlock is planned.
	paysTo = f03Mine
	plan = &walletBlockPlan{Block: newWalletBlock(69, f03Mine)}
	if err := planUnlock(t.Context(), m, complete, f03Mine, false, plan); err != nil {
		t.Fatalf("a good unlock was refused: %v", err)
	}
	if plan.Block.Data == "" {
		t.Error("no data in the unlock block")
	}
}

// Terms are filled in where blank and never changed where not: a term that can
// be edited after the fact is one that can be edited to match whatever the
// counterparty locked. Filling one in un-verifies the leg. An amount is
// checked against the token before it becomes immutable.
func TestZenonTermsFillBlanksOnly(t *testing.T) {
	node := zenonStubNode(t, func() map[string]any { return nil }, 8)
	m := &Manager{Store: NewStore(NewMemStorage()), Znn: znn.New(node.URL), Network: "regtest"}
	sw := &Swap{ID: "abcdef0123456722", Network: "regtest", Role: RoleInitiator, Leg: LegSend,
		Zenon: ZenonLeg{PeerAddress: f03Attacker, HtlcID: "9f", Verified: true}}
	if err := m.Store.Save(sw); err != nil {
		t.Fatalf("Save: %v", err)
	}
	ctx := t.Context()
	if _, err := m.SetZenonTerms(ctx, sw.ID, "not-an-address", "", ""); err == nil {
		t.Error("an unparseable address was accepted")
	}
	for _, bad := range []string{"10\nprintf PWNED", "0", "00.0", "1e3"} {
		if _, err := m.SetZenonTerms(ctx, sw.ID, "", "", bad); err == nil {
			t.Errorf("amount %q was accepted", bad)
		}
	}
	// More decimal places than the token has.
	if _, err := m.SetZenonTerms(ctx, sw.ID, "", "", "1.123456789"); err == nil ||
		!strings.Contains(err.Error(), "decimal places") {
		t.Errorf("an amount the token cannot represent was accepted: %v", err)
	}
	// No node: the precision cannot be checked, so the amount is refused.
	noNode := &Manager{Store: m.Store, Network: "regtest"}
	if _, err := noNode.SetZenonTerms(ctx, sw.ID, "", "", "10"); err == nil ||
		!strings.Contains(err.Error(), "Zenon node") {
		t.Errorf("an amount was recorded with no node to check it against: %v", err)
	}
	got, err := m.SetZenonTerms(ctx, sw.ID, f03Mine, "", "10")
	if err != nil {
		t.Fatalf("filling blanks: %v", err)
	}
	if got.Zenon.SelfAddress != f03Mine || got.Zenon.AmountDisplay != "10" {
		t.Errorf("blanks not filled: %+v", got.Zenon)
	}
	if got.Zenon.Verified {
		t.Error("the leg stayed verified after its terms changed")
	}
	if _, err := m.SetZenonTerms(ctx, sw.ID, f03Attacker, "", ""); err == nil ||
		!strings.Contains(err.Error(), "cannot be changed") {
		t.Errorf("an agreed address was changed: %v", err)
	}
	if _, err := m.SetZenonTerms(ctx, sw.ID, "", f03Mine, ""); err == nil ||
		!strings.Contains(err.Error(), "cannot be changed") {
		t.Errorf("the counterparty's agreed address was changed: %v", err)
	}
	if _, err := m.SetZenonTerms(ctx, sw.ID, "", "", "11"); err == nil ||
		!strings.Contains(err.Error(), "cannot be changed") {
		t.Errorf("the agreed amount was changed: %v", err)
	}
	// Resubmitting what is already there is not a change.
	if _, err := m.SetZenonTerms(ctx, sw.ID, f03Mine, f03Attacker, "10"); err != nil {
		t.Errorf("resubmitting the same terms was refused: %v", err)
	}
}

// The nit from review: an HTLC the node cannot answer for leaves the block
// empty. And a zero recorded before the rule is repairable, not stuck.
func TestUnlockLookupFailureAndZeroRepair(t *testing.T) {
	secret, hash, err := NewSecret()
	if err != nil {
		t.Fatalf("NewSecret: %v", err)
	}
	// A node with no such entry.
	node := zenonStubNode(t, func() map[string]any { return nil }, 8)
	m := &Manager{Store: NewStore(NewMemStorage()), Znn: znn.New(node.URL), Network: "regtest"}
	sw := &Swap{
		ID: "abcdef0123456766", Network: "regtest", Role: RoleInitiator, Leg: LegSend,
		State: StateFunded, Key: mustKey(t), Secret: secret, SecretHash: hash, AmountSats: 400_000,
		LockTime: time.Now().Add(48 * time.Hour).Unix(),
		Zenon: ZenonLeg{SelfAddress: f03Mine, PeerAddress: f03Attacker, AmountDisplay: "10",
			HtlcID: f03HtlcID, Verified: true},
	}
	plan := &walletBlockPlan{Block: newWalletBlock(69, f03Mine)}
	if err := planUnlock(t.Context(), m, sw, f03Mine, false, plan); err == nil ||
		!strings.Contains(err.Error(), "could not re-read") {
		t.Errorf("an unlock was planned though the entry could not be read: %v", err)
	}
	if plan.Block.Data != "" {
		t.Error("the preimage was packed into the block")
	}

	// A zero amount, as an older record could hold it: missing, withdrawn on
	// load, and replaceable -- the one way an agreed term may move, because
	// zero was never a term.
	zero := &Swap{ID: "abcdef0123456777", Network: "regtest", Role: RoleInitiator, Leg: LegSend,
		Key: mustKey(t), SecretHash: hash,
		Zenon: ZenonLeg{SelfAddress: f03Mine, PeerAddress: f03Attacker, AmountDisplay: "0.00",
			HtlcID: f03HtlcID, Verified: true}}
	if err := m.Store.Save(zero); err != nil {
		t.Fatalf("Save: %v", err)
	}
	loaded, err := m.Store.Load(zero.ID)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Zenon.Verified {
		t.Error("a verdict over a zero amount survived a load")
	}
	if ms := loaded.MissingZenonTerms(); len(ms) != 1 || ms[0].Key != "amount" {
		t.Errorf("a zero amount is not reported as the missing term: %+v", ms)
	}
	got, err := m.SetZenonTerms(t.Context(), zero.ID, "", "", "10")
	if err != nil {
		t.Fatalf("a zero amount could not be repaired: %v", err)
	}
	if got.Zenon.AmountDisplay != "10" || len(got.MissingZenonTerms()) != 0 {
		t.Errorf("repair did not take: %+v", got.Zenon)
	}

	// And zero is refused at both doors it could come in by.
	if _, err := m.Create(CreateParams{Role: RoleInitiator, Leg: LegSend, AmountSats: 400_000,
		DestAddr: regtestDest, ZenonAmount: "0"}); err == nil || !strings.Contains(err.Error(), "zero") {
		t.Errorf("a zero amount was accepted at create: %v", err)
	}
	offer := Offer{Version: 1, Network: "regtest", FromRole: RoleInitiator, BTCLeg: LegSend,
		SecretHash: strings.Repeat("ab", 32), PKH: strings.Repeat("cd", 20), AmountSats: 400_000,
		ZenonAmt: "00.0"}
	enc, err := offer.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if _, err := DecodeOffer(enc); err == nil || !strings.Contains(err.Error(), "zero") {
		t.Errorf("a zero amount was accepted in an offer: %v", err)
	}
}

// An offer's Zenon address and token are held to their shape at the door,
// like its amount: every field that can reach a printed command is a
// stranger's input.
func TestOfferZenonFieldsAreValidatedAtDecode(t *testing.T) {
	base := Offer{Version: 1, Network: "regtest", FromRole: RoleInitiator, BTCLeg: LegSend,
		SecretHash: strings.Repeat("ab", 32), PKH: strings.Repeat("cd", 20), AmountSats: 400_000}
	good := base
	good.ZenonAddr, good.ZenonToken = f03Mine, znn.ZnnTokenStandard
	enc, _ := good.Encode()
	if _, err := DecodeOffer(enc); err != nil {
		t.Errorf("a well-formed offer was refused: %v", err)
	}
	for name, bad := range map[string]Offer{
		"address with shell syntax":  func() Offer { o := base; o.ZenonAddr = "z1$(id)"; return o }(),
		"address that is not bech32": func() Offer { o := base; o.ZenonAddr = "not an address"; return o }(),
		"token with shell syntax":    func() Offer { o := base; o.ZenonToken = "zts1`id`"; return o }(),
	} {
		enc, _ := bad.Encode()
		if _, err := DecodeOffer(enc); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Participant's own Zenon HTLC (where the initiator unlocks and the preimage
// arrives on Zenon) must reject keyMaxSize > 32 (such as znn-cli's hardcoded
// 255), while an initiator-created HTLC remains valid above 32.
func TestVerifyRejectsOversizedKeyMaxSizeOnParticipantOwnHtlc(t *testing.T) {
	c := &znn.Client{}
	_, hash, _ := NewSecret()
	hashB64 := base64.StdEncoding.EncodeToString(hash)
	entry := &znn.HtlcInfo{
		HashLocked: f03Attacker, TimeLocked: f03Mine,
		TokenStandard: znn.ZnnTokenStandard, Amount: "1000000000",
		HashType: znn.HashTypeSHA256, KeyMaxSize: 255, HashLock: hashB64,
	}

	// Participant's own HTLC (LegReceive, RoleParticipant -> SecretArrivesOnZenon):
	partSw := &Swap{
		Role: RoleParticipant, Leg: LegReceive, SecretHash: hash,
		Zenon: ZenonLeg{SelfAddress: f03Mine, PeerAddress: f03Attacker, AmountDisplay: "10"},
	}
	wantPart := zenonVerifyParams(partSw)
	if wantPart.MaxKeyMaxSize != SecretSize {
		t.Fatalf("MaxKeyMaxSize = %d, want %d", wantPart.MaxKeyMaxSize, SecretSize)
	}
	if err := c.Verify(entry, wantPart); err == nil || !strings.Contains(err.Error(), "keyMaxSize is 255") {
		t.Fatalf("participant Verify accepted keyMaxSize=255: %v", err)
	}

	// Same entry at keyMaxSize=32 passes.
	entry32 := *entry
	entry32.KeyMaxSize = 32
	if err := c.Verify(&entry32, wantPart); err != nil {
		t.Fatalf("participant Verify rejected keyMaxSize=32: %v", err)
	}

	// Initiator-created HTLC (participant sends BTC, unlocks initiator's HTLC):
	// keyMaxSize=255 is safe because Bitcoin's OP_SIZE < 33 caps the secret.
	sendPartSw := &Swap{
		Role: RoleParticipant, Leg: LegSend, SecretHash: hash,
		Zenon: ZenonLeg{SelfAddress: f03Mine, PeerAddress: f03Attacker, AmountDisplay: "10"},
	}
	initEntry := *entry
	initEntry.HashLocked, initEntry.TimeLocked = f03Mine, f03Attacker
	wantInit := zenonVerifyParams(sendPartSw)
	if wantInit.MaxKeyMaxSize != 0 {
		t.Fatalf("initiator-created HTLC should not cap MaxKeyMaxSize, got %d", wantInit.MaxKeyMaxSize)
	}
	if err := c.Verify(&initEntry, wantInit); err != nil {
		t.Fatalf("Verify rejected initiator-created HTLC with keyMaxSize=255: %v", err)
	}
}

// A counterparty cannot poison the preimage search anchor by sending an
// unrelated newer HTLC id (or from their own address): htlcCreateMomentumTimeFor
// validates sender, destination, and hashlock, binds the cache to the specific
// HtlcID, and surfaces truncation and RPC errors distinctly in Refresh and VerifyZenon.
func TestPreimageAnchorValidationCacheAndTruncation(t *testing.T) {
	secret, hash, _ := NewSecret()
	const (
		realHtlcID      = "1111111111111111111111111111111111111111111111111111111111111111"
		fakeHtlcID      = "2222222222222222222222222222222222222222222222222222222222222222"
		unlockTx        = "3333333333333333333333333333333333333333333333333333333333333333"
		wrongHashSelfID = "4444444444444444444444444444444444444444444444444444444444444444"
		newerSelfHtlcID = "5555555555555555555555555555555555555555555555555555555555555555"
		unconfirmedHtlc = "6666666666666666666666666666666666666666666666666666666666666666"
	)

	createData := append([]byte{0x1a, 0x2b, 0x3c, 0x4d}, append(make([]byte, 96), hash...)...)
	wrongHashData := append([]byte{0x1a, 0x2b, 0x3c, 0x4d}, append(make([]byte, 96), bytes.Repeat([]byte{0xee}, 32)...)...)
	unlockPayload, err := znn.PackUnlock(bytes.Repeat([]byte{0x11}, 32), secret)
	if err != nil {
		t.Fatalf("PackUnlock: %v", err)
	}

	// Build a contract chain with 60 noise blocks above the real unlock (at ts=1500)
	// and realHtlcID created at ts=1000, while fakeHtlcID was created later at ts=5000.
	totalBlocks := 65
	contractBlocks := make([]*znn.AccountBlock, totalBlocks)
	for i := range totalBlocks {
		ts := int64(4000 - i*30)
		b := &znn.AccountBlock{
			Hash: fmt.Sprintf("recv-%d", i), Address: znn.HtlcContractAddress,
			Height: uint64(totalBlocks - i), BlockType: 5,
			FromBlockHash: fmt.Sprintf("noise-%d", i),
			ConfirmationDetail: &struct {
				MomentumHeight    uint64 `json:"momentumHeight"`
				MomentumTimestamp int64  `json:"momentumTimestamp"`
			}{MomentumHeight: uint64(totalBlocks - i), MomentumTimestamp: ts},
		}
		if i == 60 {
			b.FromBlockHash = unlockTx
			b.ConfirmationDetail.MomentumTimestamp = 1500
			b.DescendantBlocks = []*znn.AccountBlock{
				{Hash: "payout", Address: znn.HtlcContractAddress, ToAddress: f03Attacker, BlockType: 4},
			}
		}
		contractBlocks[i] = b
	}

	var hideUnlock bool
	var forceRPCError bool
	var forceByHashRPCError bool
	var extraBlocks int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
			Params []any  `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		reply := func(res any) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": res})
		}
		switch req.Method {
		case "embedded.htlc.getById":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req.ID,
				"error": map[string]any{"code": -32000, "message": "data non existent"},
			})
		case "ledger.getAccountBlockByHash":
			h, _ := req.Params[0].(string)
			switch h {
			case realHtlcID:
				reply(&znn.AccountBlock{
					Hash: realHtlcID, Address: f03Mine, ToAddress: znn.HtlcContractAddress,
					Data: base64.StdEncoding.EncodeToString(createData),
					ConfirmationDetail: &struct {
						MomentumHeight    uint64 `json:"momentumHeight"`
						MomentumTimestamp int64  `json:"momentumTimestamp"`
					}{MomentumHeight: 10, MomentumTimestamp: 1000},
				})
			case fakeHtlcID:
				// Created by attacker AFTER the unlock, even carrying the same hash:
				// must NEVER be accepted as our swap's anchor.
				reply(&znn.AccountBlock{
					Hash: fakeHtlcID, Address: f03Attacker, ToAddress: znn.HtlcContractAddress,
					Data: base64.StdEncoding.EncodeToString(createData),
					ConfirmationDetail: &struct {
						MomentumHeight    uint64 `json:"momentumHeight"`
						MomentumTimestamp int64  `json:"momentumTimestamp"`
					}{MomentumHeight: 99, MomentumTimestamp: 5000},
				})
			case wrongHashSelfID:
				// Sent by SelfAddress to HTLC contract, but with a DIFFERENT hash:
				// must be rejected as an anchor.
				reply(&znn.AccountBlock{
					Hash: wrongHashSelfID, Address: f03Mine, ToAddress: znn.HtlcContractAddress,
					Data: base64.StdEncoding.EncodeToString(wrongHashData),
					ConfirmationDetail: &struct {
						MomentumHeight    uint64 `json:"momentumHeight"`
						MomentumTimestamp int64  `json:"momentumTimestamp"`
					}{MomentumHeight: 99, MomentumTimestamp: 5000},
				})
			case newerSelfHtlcID:
				// A second valid create from SelfAddress at a later timestamp:
				// must never move an already-validated earlier anchor forward.
				reply(&znn.AccountBlock{
					Hash: newerSelfHtlcID, Address: f03Mine, ToAddress: znn.HtlcContractAddress,
					Data: base64.StdEncoding.EncodeToString(createData),
					ConfirmationDetail: &struct {
						MomentumHeight    uint64 `json:"momentumHeight"`
						MomentumTimestamp int64  `json:"momentumTimestamp"`
					}{MomentumHeight: 99, MomentumTimestamp: 5000},
				})
			case unconfirmedHtlc:
				reply(&znn.AccountBlock{
					Hash: unconfirmedHtlc, Address: f03Mine, ToAddress: znn.HtlcContractAddress,
					Data: base64.StdEncoding.EncodeToString(createData),
				})
			case unlockTx:
				if forceByHashRPCError {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"jsonrpc": "2.0", "id": req.ID,
						"error": map[string]any{"code": -32000, "message": "rate limited"},
					})
					return
				}
				if hideUnlock {
					reply(nil)
					return
				}
				reply(&znn.AccountBlock{
					Hash: unlockTx, Address: f03Attacker, ToAddress: znn.HtlcContractAddress,
					BlockType: 2, Data: base64.StdEncoding.EncodeToString(unlockPayload),
				})
			default:
				reply(nil)
			}
		case "ledger.getAccountBlocksByPage":
			if forceRPCError {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"error": map[string]any{"code": -32000, "message": "node overloaded"},
				})
				return
			}
			addr, _ := req.Params[0].(string)
			page := int(req.Params[1].(float64))
			size := int(req.Params[2].(float64))
			if !strings.EqualFold(addr, znn.HtlcContractAddress) {
				reply(map[string]any{"count": 0, "more": false, "list": []*znn.AccountBlock{}})
				return
			}
			count := len(contractBlocks) + extraBlocks
			start := page * size
			if extraBlocks > 0 {
				// Return a full page of newer noise blocks (ts=3000) past maxPages.
				pageList := make([]*znn.AccountBlock, size)
				for i := range size {
					pageList[i] = &znn.AccountBlock{
						Hash: fmt.Sprintf("spam-%d-%d", page, i), Address: znn.HtlcContractAddress,
						Height: uint64(count - start - i), BlockType: 5, FromBlockHash: "0000",
						ConfirmationDetail: &struct {
							MomentumHeight    uint64 `json:"momentumHeight"`
							MomentumTimestamp int64  `json:"momentumTimestamp"`
						}{MomentumHeight: 50, MomentumTimestamp: 3000},
					}
				}
				reply(map[string]any{"count": count, "more": false, "list": pageList})
				return
			}
			if start >= len(contractBlocks) {
				reply(map[string]any{"count": len(contractBlocks), "more": false, "list": []*znn.AccountBlock{}})
				return
			}
			end := min(start+size, len(contractBlocks))
			reply(map[string]any{"count": len(contractBlocks), "more": false, "list": contractBlocks[start:end]})
		default:
			reply(nil)
		}
	}))
	t.Cleanup(srv.Close)

	m := newManager(t, &stubBackend{feeRate: 2})
	m.Znn = znn.New(srv.URL)

	// Build a participant receiving-BTC swap whose HTLC was poisoned with fakeHtlcID.
	refundKey := mustKey(t)
	sw, err := m.Create(CreateParams{
		Role: RoleParticipant, Leg: LegReceive, AmountSats: 400_000,
		DestAddr: regtestDest, SecretHashHex: hex.EncodeToString(hash),
		ZenonSelfAddress: f03Mine, ZenonPeerAddress: f03Attacker, ZenonAmount: "10",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	contract, _ := BuildContract(refundKey.PKH, sw.Key.PKH, time.Now().Add(48*time.Hour).Unix(), hash)
	if _, err := m.AuditContract(sw.ID, hex.EncodeToString(contract)); err != nil {
		t.Fatalf("AuditContract: %v", err)
	}
	loaded, _ := m.Store.Load(sw.ID)
	loaded.Zenon.HtlcID = fakeHtlcID
	if err := m.Store.Save(loaded); err != nil {
		t.Fatalf("Save: %v", err)
	}

	// 1. Refresh must reject fakeHtlcID as anchor (wrong sender) and still find
	// the real unlock on page 1 (index 60, with more=false).
	refreshed, err := m.Refresh(t.Context(), sw.ID)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if !bytes.Equal(refreshed.Secret, secret) || !refreshed.Zenon.UnlockSeen {
		t.Fatalf("poisoned HtlcID prevented preimage recovery: secret=%x unlockSeen=%v",
			refreshed.Secret, refreshed.Zenon.UnlockSeen)
	}

	// 2. Truncation in Refresh & VerifyZenon: with 2500 spam blocks above realHtlcID,
	// VerifyZenon must report truncation and Refresh must log truncatedPreimageNote.
	extraBlocks = 2500
	m2 := newManager(t, &stubBackend{feeRate: 2})
	m2.Znn = m.Znn
	sw2, _ := m2.Create(CreateParams{
		Role: RoleParticipant, Leg: LegReceive, AmountSats: 400_000,
		DestAddr: regtestDest, SecretHashHex: hex.EncodeToString(hash),
		ZenonSelfAddress: f03Mine, ZenonPeerAddress: f03Attacker, ZenonAmount: "10",
	})
	c2, _ := BuildContract(refundKey.PKH, sw2.Key.PKH, time.Now().Add(48*time.Hour).Unix(), hash)
	_, _ = m2.AuditContract(sw2.ID, hex.EncodeToString(c2))
	l2, _ := m2.Store.Load(sw2.ID)
	// First run unanchored with an unconfirmed HTLC id: must log
	// unanchoredPreimageTruncatedNote and NOT consume truncatedPreimageNote.
	l2.Zenon.HtlcID = unconfirmedHtlc
	_ = m2.Store.Save(l2)
	l2, err = m2.Refresh(t.Context(), sw2.ID)
	if err != nil {
		t.Fatalf("unanchored Refresh: %v", err)
	}
	if !loggedOnce(l2, unanchoredPreimageTruncatedNote) {
		t.Fatal("unanchored Refresh with HtlcID did not log unanchoredPreimageTruncatedNote")
	}
	if loggedOnce(l2, truncatedPreimageNote) {
		t.Fatal("unanchored Refresh prematurely logged anchored truncatedPreimageNote")
	}
	// Verify that a self-sent block with the WRONG hash is rejected as anchor.
	if ts := m2.htlcCreateMomentumTimeFor(t.Context(), l2, wrongHashSelfID, false); ts != 0 {
		t.Fatalf("self-sent wrong-hash block accepted as anchor: ts=%d", ts)
	}
	// Verify that VerifyZenon on an unanchored HTLC reports truncation without
	// claiming "before reaching the HTLC's creation time".
	if _, _, verr := m2.VerifyZenon(t.Context(), sw2.ID, unconfirmedHtlc); verr == nil ||
		!strings.Contains(verr.Error(), "without confirming whether it was unlocked") {
		t.Fatalf("unanchored VerifyZenon truncation wording wrong: %v", verr)
	}
	// Now set realHtlcID and verify VerifyZenon surfaces anchored truncation.
	if _, _, verr := m2.VerifyZenon(t.Context(), sw2.ID, realHtlcID); verr == nil ||
		!strings.Contains(verr.Error(), "before reaching the HTLC's creation time") {
		t.Fatalf("VerifyZenon dropped truncation error: %v", verr)
	}
	// Anchored Refresh must cache realHtlcID's anchor and log truncatedPreimageNote.
	l2.Zenon.HtlcID = realHtlcID
	_ = m2.Store.Save(l2)
	l2, err = m2.Refresh(t.Context(), sw2.ID)
	if err != nil {
		t.Fatalf("anchored Refresh: %v", err)
	}
	if l2.Zenon.CreatedAtMomentum != 1000 || l2.Zenon.CreatedAtMomentumHtlcID != realHtlcID {
		t.Fatalf("anchor not cached properly: ts=%d id=%q", l2.Zenon.CreatedAtMomentum, l2.Zenon.CreatedAtMomentumHtlcID)
	}
	if !loggedOnce(l2, truncatedPreimageNote) {
		t.Fatal("anchored Refresh did not log truncatedPreimageNote")
	}
	// Switching HtlcID to a newer valid self-sent create must NOT move the
	// already-validated earlier anchor forward; switching from newer to older
	// must move it earlier.
	if ts := m2.htlcCreateMomentumTimeFor(t.Context(), l2, newerSelfHtlcID, true); ts != 1000 {
		t.Fatalf("newer self-sent HTLC moved anchor forward to %d, want 1000", ts)
	}
	l2.Zenon.CreatedAtMomentum = 5000
	l2.Zenon.CreatedAtMomentumHtlcID = newerSelfHtlcID
	if ts := m2.htlcCreateMomentumTimeFor(t.Context(), l2, realHtlcID, true); ts != 1000 || l2.Zenon.CreatedAtMomentumHtlcID != realHtlcID {
		t.Fatalf("changed HtlcID did not update cache to earlier anchor: ts=%d id=%q", ts, l2.Zenon.CreatedAtMomentumHtlcID)
	}

	// 3. RPC errors during Refresh must NOT be logged as noPreimageYetNote, and
	// repeated RPC errors must NOT append a log line on every refresh.
	extraBlocks = 0
	forceRPCError = true
	m3 := newManager(t, &stubBackend{feeRate: 2})
	m3.Znn = m.Znn
	sw3, _ := m3.Create(CreateParams{
		Role: RoleParticipant, Leg: LegReceive, AmountSats: 400_000,
		DestAddr: regtestDest, SecretHashHex: hex.EncodeToString(hash),
		ZenonSelfAddress: f03Mine, ZenonPeerAddress: f03Attacker, ZenonAmount: "10",
	})
	c3, _ := BuildContract(refundKey.PKH, sw3.Key.PKH, time.Now().Add(48*time.Hour).Unix(), hash)
	_, _ = m3.AuditContract(sw3.ID, hex.EncodeToString(c3))
	l3, err := m3.Refresh(t.Context(), sw3.ID)
	if err != nil {
		t.Fatalf("Refresh on RPC error: %v", err)
	}
	if loggedOnce(l3, noPreimageYetNote) {
		t.Fatal("RPC error was misreported as normal noPreimageYetNote")
	}
	eventsAfterFirst := len(l3.Events)
	for i := range 5 {
		l3, err = m3.Refresh(t.Context(), sw3.ID)
		if err != nil {
			t.Fatalf("repeat Refresh %d on RPC error: %v", i, err)
		}
	}
	if len(l3.Events) != eventsAfterFirst {
		t.Fatalf("repeated RPC errors grew event log from %d to %d lines", eventsAfterFirst, len(l3.Events))
	}

	// 4. Failed candidate GetAccountBlockByHash lookups during preimageFromContract
	// must NOT be reported as ErrPreimageNotFound / noPreimageYetNote.
	forceRPCError = false
	forceByHashRPCError = true
	m4 := newManager(t, &stubBackend{feeRate: 2})
	m4.Znn = m.Znn
	sw4, _ := m4.Create(CreateParams{
		Role: RoleParticipant, Leg: LegReceive, AmountSats: 400_000,
		DestAddr: regtestDest, SecretHashHex: hex.EncodeToString(hash),
		ZenonSelfAddress: f03Mine, ZenonPeerAddress: f03Attacker, ZenonAmount: "10",
	})
	c4, _ := BuildContract(refundKey.PKH, sw4.Key.PKH, time.Now().Add(48*time.Hour).Unix(), hash)
	_, _ = m4.AuditContract(sw4.ID, hex.EncodeToString(c4))
	l4, err := m4.Refresh(t.Context(), sw4.ID)
	if err != nil {
		t.Fatalf("Refresh on by-hash RPC error: %v", err)
	}
	if loggedOnce(l4, noPreimageYetNote) {
		t.Fatal("failed candidate GetAccountBlockByHash lookup was misreported as noPreimageYetNote")
	}
	if !loggedOnceWithPrefix(l4, preimageSearchErrorPrefix) {
		t.Fatalf("failed candidate lookup did not log search error: %+v", l4.Events)
	}
}

// Reusing a secret hash across two swaps lets a malicious initiator create one
// Zenon HTLC and have it verify on both swaps, collecting two Bitcoin payments
// for one single-use Zenon lock. Create must refuse duplicate hashes (including
// against archived swaps), and VerifyZenon / FindZenonHtlc must refuse an HTLC
// id already claimed by another swap (while an unrelated failed verification on
// another swap must not block the real owner).
func TestSecretHashAndHtlcIDAreSingleUseAcrossSwaps(t *testing.T) {
	_, hash, _ := NewSecret()
	hashHex := hex.EncodeToString(hash)
	const htlcID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	now := time.Now().Unix()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
			Params []any  `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		reply := func(res any) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": res})
		}
		switch req.Method {
		case "embedded.htlc.getById":
			reply(&znn.HtlcInfo{
				ID:             htlcID,
				TimeLocked:     f03Attacker,
				HashLocked:     f03Mine,
				TokenStandard:  znn.ZnnTokenStandard,
				Amount:         "1000000000",
				ExpirationTime: now + int64((72*time.Hour)/time.Second),
				HashType:       znn.HashTypeSHA256,
				KeyMaxSize:     32,
				HashLock:       base64.StdEncoding.EncodeToString(hash),
			})
		case "ledger.getFrontierMomentum":
			reply(&znn.Momentum{Height: 100, Timestamp: now, ChainIdentifier: 1})
		case "embedded.token.getByZts":
			reply(&znn.Token{
				Name: "Zenon", Symbol: "ZNN",
				TokenStandard: znn.ZnnTokenStandard, Decimals: 8,
			})
		default:
			reply(nil)
		}
	}))
	t.Cleanup(srv.Close)

	m := newManager(t, &stubBackend{feeRate: 2})
	m.Znn = znn.New(srv.URL)

	// First participant swap with hash succeeds.
	swA, err := m.Create(CreateParams{
		Role: RoleParticipant, Leg: LegSend, AmountSats: 100_000,
		DestAddr: regtestDest, SecretHashHex: hashHex,
		ZenonSelfAddress: f03Mine, ZenonPeerAddress: f03Attacker, ZenonAmount: "10",
	})
	if err != nil {
		t.Fatalf("Create A: %v", err)
	}

	// A second swap reusing the same secret hash must be refused.
	if _, err := m.Create(CreateParams{
		Role: RoleParticipant, Leg: LegSend, AmountSats: 100_000,
		DestAddr: regtestDest, SecretHashHex: hashHex,
		ZenonSelfAddress: f03Mine, ZenonPeerAddress: f03Attacker, ZenonAmount: "10",
	}); err == nil {
		t.Fatal("Create accepted a second swap reusing the same secret hash")
	}

	// Archiving A must still prevent secret hash reuse.
	if _, err := m.Archive(swA.ID, true); err != nil {
		t.Fatalf("Archive A: %v", err)
	}
	if _, err := m.Create(CreateParams{
		Role: RoleParticipant, Leg: LegSend, AmountSats: 100_000,
		DestAddr: regtestDest, SecretHashHex: hashHex,
		ZenonSelfAddress: f03Mine, ZenonPeerAddress: f03Attacker, ZenonAmount: "10",
	}); err == nil {
		t.Fatal("Create accepted a duplicate secret hash after the first swap was archived")
	}

	// An unrelated swap whose verification of htlcID FAILED (wrong hashlock)
	// must NOT block swA from verifying its own real htlcID.
	_, otherHash, _ := NewSecret()
	swOther, err := m.Create(CreateParams{
		Role: RoleParticipant, Leg: LegSend, AmountSats: 100_000,
		DestAddr: regtestDest, SecretHashHex: hex.EncodeToString(otherHash),
		ZenonSelfAddress: f03Mine, ZenonPeerAddress: f03Attacker, ZenonAmount: "10",
	})
	if err != nil {
		t.Fatalf("Create other: %v", err)
	}
	if _, _, verr := m.VerifyZenon(t.Context(), swOther.ID, htlcID); verr == nil {
		t.Fatal("unrelated swap verified against wrong hashlock")
	}

	// Now swA verifies htlcID cleanly.
	if _, _, err := m.VerifyZenon(t.Context(), swA.ID, htlcID); err != nil {
		t.Fatalf("VerifyZenon A failed after unrelated swap's failed attempt: %v", err)
	}

	// Seed a legacy/imported second swap sharing hash (as if from an older
	// release) and prove VerifyZenon refuses to verify the already-claimed id.
	keyB, _ := NewSwapKey()
	swB := &Swap{
		ID: "bbbbbbbbbbbbbbbb", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
		Network: "regtest", Role: RoleParticipant, Leg: LegSend, State: StateDraft,
		Key: keyB, SecretHash: hash, AmountSats: 100_000, DestAddr: regtestDest,
		Zenon: ZenonLeg{
			SelfAddress: f03Mine, PeerAddress: f03Attacker,
			TokenStandard: znn.ZnnTokenStandard, AmountDisplay: "10",
			HashType: znn.HashTypeSHA256, KeyMaxSize: SecretSize,
		},
	}
	if err := m.Store.Save(swB); err != nil {
		t.Fatalf("Save legacy B: %v", err)
	}
	if _, _, err := m.VerifyZenon(t.Context(), swB.ID, htlcID); err == nil {
		t.Fatal("VerifyZenon allowed a second swap to verify an already-claimed HTLC id")
	}
	reloadedB, _ := m.Store.Load(swB.ID)
	if reloadedB.Zenon.Verified {
		t.Fatal("swap B became Verified despite HTLC id already claimed by swap A")
	}

	// Importing a backup containing a duplicate Verified verdict for htlcID
	// still imports the swap (preserving its key) but withdraws Verified.
	keyC, _ := NewSwapKey()
	swC := &Swap{
		ID: "cccccccccccccccc", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
		Network: "regtest", Role: RoleParticipant, Leg: LegSend, State: StateDraft,
		Key: keyC, SecretHash: hash, AmountSats: 100_000, DestAddr: regtestDest,
		Zenon: ZenonLeg{
			HtlcID: htlcID, Verified: true,
			SelfAddress: f03Mine, PeerAddress: f03Attacker,
			TokenStandard: znn.ZnnTokenStandard, AmountDisplay: "10",
			HashType: znn.HashTypeSHA256, KeyMaxSize: SecretSize,
		},
	}
	backup, _ := json.Marshal(map[string]any{"swaps": []*Swap{swC}})
	added, _, rejected, err := m.Store.Import(backup)
	if err != nil || added != 1 || rejected != 0 {
		t.Fatalf("Import C: added=%d rejected=%d err=%v", added, rejected, err)
	}
	gotC, err := m.Store.Load(swC.ID)
	if err != nil {
		t.Fatalf("Load C: %v", err)
	}
	if gotC.Zenon.Verified {
		t.Fatal("Import preserved duplicate Verified verdict for an already-claimed HTLC id")
	}

	// 0x-prefixed HTLC id must also be recognised as already claimed by swA.
	if _, _, err := m.VerifyZenon(t.Context(), swB.ID, "0x"+strings.ToUpper(htlcID)); err == nil {
		t.Fatal("VerifyZenon allowed 0x-prefixed duplicate of an already-claimed HTLC id")
	}
}

// Covers all review findings on HTLC id claims:
//  1. Pre-upgrade duplicate Verified verdicts in localStorage: Load/List keep
//     only the funded/higher-priority swap's verdict and withdraw the duplicate.
//  2. Hostile peer sending a failing HTLC id to a receive-leg swap does not
//     claim that id or block the legitimate owner or handleWalletSent.
//  3. A failing HTLC id sent to a verified swap cannot overwrite HtlcID to
//     release its claim.
//  4. Exporting newest-first and re-importing prefers the funded older swap
//     over an unfunded newer duplicate (and also withdraws VerifyPending).
//  5. FindZenonHtlc skips an HTLC id already claimed by another swap.
func TestHtlcClaimPriorityProtectionAndFindSkip(t *testing.T) {
	_, hash, _ := NewSecret()
	_, otherHash, _ := NewSecret()
	const (
		htlcX = "1111111111111111111111111111111111111111111111111111111111111111"
		htlcY = "2222222222222222222222222222222222222222222222222222222222222222"
	)
	now := time.Now().Unix()
	createPayload := append([]byte{0x1a, 0x2b, 0x3c, 0x4d}, append(make([]byte, 96), hash...)...)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
			Params []any  `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		reply := func(res any) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": res})
		}
		switch req.Method {
		case "embedded.htlc.getById":
			id, _ := req.Params[0].(string)
			hl := hash
			if strings.EqualFold(id, htlcY) {
				hl = otherHash
			}
			reply(&znn.HtlcInfo{
				ID: id, TimeLocked: f03Attacker, HashLocked: f03Mine,
				TokenStandard: znn.ZnnTokenStandard, Amount: "1000000000",
				ExpirationTime: now + int64((72*time.Hour)/time.Second),
				HashType:       znn.HashTypeSHA256, KeyMaxSize: 32,
				HashLock: base64.StdEncoding.EncodeToString(hl),
			})
		case "ledger.getFrontierMomentum":
			reply(&znn.Momentum{Height: 100, Timestamp: now, ChainIdentifier: 1})
		case "embedded.token.getByZts":
			reply(&znn.Token{Name: "Zenon", Symbol: "ZNN", TokenStandard: znn.ZnnTokenStandard, Decimals: 8})
		case "ledger.getAccountBlocksByPage":
			reply(map[string]any{
				"count": 1, "more": false,
				"list": []*znn.AccountBlock{{
					Hash: htlcX, Address: f03Attacker, ToAddress: znn.HtlcContractAddress,
					Data: base64.StdEncoding.EncodeToString(createPayload),
				}},
			})
		default:
			reply(nil)
		}
	}))
	t.Cleanup(srv.Close)

	m := newManager(t, &stubBackend{feeRate: 2})
	m.Znn = znn.New(srv.URL)

	// 1 & 4: Pre-upgrade store with older funded swap A and newer unfunded swap B
	// both persisted as Verified on htlcX. Load, List, and Export->Import must
	// all keep A verified and withdraw B's verdict.
	keyA, _ := NewSwapKey()
	keyB, _ := NewSwapKey()
	tOld := time.Now().UTC().Add(-2 * time.Hour)
	tNew := time.Now().UTC().Add(-1 * time.Hour)
	swA := &Swap{
		ID: "aaaaaaaaaaaaaaaa", CreatedAt: tOld, UpdatedAt: tOld,
		Network: "regtest", Role: RoleParticipant, Leg: LegSend, State: StateFunded,
		Key: keyA, SecretHash: hash, AmountSats: 100_000, DestAddr: regtestDest,
		Funding: &FundingOutput{TxID: strings.Repeat("aa", 32), Vout: 0, Value: 100_000},
		Zenon: ZenonLeg{
			HtlcID: htlcX, Verified: true, SelfAddress: f03Mine, PeerAddress: f03Attacker,
			TokenStandard: znn.ZnnTokenStandard, AmountDisplay: "10", HashType: 1, KeyMaxSize: 32,
		},
	}
	swB := &Swap{
		ID: "bbbbbbbbbbbbbbbb", CreatedAt: tNew, UpdatedAt: tNew,
		Network: "regtest", Role: RoleParticipant, Leg: LegSend, State: StateAwaitingFunding,
		Key: keyB, SecretHash: hash, AmountSats: 100_000, DestAddr: regtestDest,
		Zenon: ZenonLeg{
			HtlcID: htlcX, Verified: true, VerifyPending: true, SelfAddress: f03Mine, PeerAddress: f03Attacker,
			TokenStandard: znn.ZnnTokenStandard, AmountDisplay: "10", HashType: 1, KeyMaxSize: 32,
		},
	}
	if err := m.Store.Save(swA); err != nil {
		t.Fatalf("Save A: %v", err)
	}
	if err := m.Store.Save(swB); err != nil {
		t.Fatalf("Save B: %v", err)
	}
	loadedA, _ := m.Store.Load(swA.ID)
	loadedB, _ := m.Store.Load(swB.ID)
	if !loadedA.Zenon.Verified {
		t.Fatal("older funded swap A lost its Verified verdict on Load")
	}
	if loadedB.Zenon.Verified || loadedB.Zenon.VerifyPending {
		t.Fatal("newer unfunded duplicate swap B kept Verified/VerifyPending on Load")
	}

	// Export (newest-first!) -> Import into fresh store must keep A verified and withdraw B.
	rawBackup, err := m.Store.Export()
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	freshStore := NewStore(NewMemStorage())
	if added, _, rejected, err := freshStore.Import(rawBackup); err != nil || added != 2 || rejected != 0 {
		t.Fatalf("Import: added=%d rejected=%d err=%v", added, rejected, err)
	}
	impA, _ := freshStore.Load(swA.ID)
	impB, _ := freshStore.Load(swB.ID)
	if !impA.Zenon.Verified {
		t.Fatal("funded swap A lost Verified after newest-first Export->Import")
	}
	if impB.Zenon.Verified || impB.Zenon.VerifyPending {
		t.Fatal("unfunded duplicate swap B kept Verified/VerifyPending after Export->Import")
	}

	// 3: Sending a failing HTLC id (htlcY, wrong hashlock) to verified swap A
	// must NOT overwrite A's HtlcID or release A's claim on htlcX.
	if _, _, verr := m.VerifyZenon(t.Context(), swA.ID, htlcY); verr == nil {
		t.Fatal("VerifyZenon accepted wrong-hashlock htlcY on swap A")
	}
	afterA, _ := m.Store.Load(swA.ID)
	if !afterA.Zenon.Verified || afterA.Zenon.HtlcID != htlcX {
		t.Fatalf("failing htlcY overwrote verified swap A: htlc=%q verified=%v",
			afterA.Zenon.HtlcID, afterA.Zenon.Verified)
	}
	// Because A kept its claim on htlcX, B still cannot verify or find htlcX.
	if _, _, err := m.VerifyZenon(t.Context(), swB.ID, htlcX); err == nil {
		t.Fatal("swap B verified htlcX after failing htlcY was sent to A")
	}
	if _, _, err := m.FindZenonHtlc(t.Context(), swB.ID); err == nil || !strings.Contains(err.Error(), "already recorded on swap") {
		t.Fatalf("FindZenonHtlc did not skip already-claimed htlcX: %v", err)
	}

	// 2: A failed verification on a receive-leg swap must NOT claim the id or
	// block another swap from verifying or walletSent from recording it.
	m2 := newManager(t, &stubBackend{feeRate: 2})
	m2.Znn = m.Znn
	recvOther, err := m2.Create(CreateParams{
		Role: RoleParticipant, Leg: LegReceive, AmountSats: 100_000,
		DestAddr: regtestDest, SecretHashHex: hex.EncodeToString(otherHash),
		ZenonSelfAddress: f03Mine, ZenonPeerAddress: f03Attacker, ZenonAmount: "10",
	})
	if err != nil {
		t.Fatalf("Create recvOther: %v", err)
	}
	if _, _, verr := m2.VerifyZenon(t.Context(), recvOther.ID, htlcX); verr == nil {
		t.Fatal("recvOther verified wrong-hashlock htlcX")
	}
	afterRecvOther, _ := m2.Store.Load(recvOther.ID)
	if afterRecvOther.Zenon.HtlcID != "" {
		t.Fatalf("wrong-hashlock htlcX was stored on recvOther: %q", afterRecvOther.Zenon.HtlcID)
	}
	legit, err := m2.Create(CreateParams{
		Role: RoleParticipant, Leg: LegSend, AmountSats: 100_000,
		DestAddr: regtestDest, SecretHashHex: hex.EncodeToString(hash),
		ZenonSelfAddress: f03Mine, ZenonPeerAddress: f03Attacker, ZenonAmount: "10",
	})
	if err != nil {
		t.Fatalf("Create legit: %v", err)
	}
	if _, _, err := m2.VerifyZenon(t.Context(), legit.ID, "0x"+strings.ToUpper(htlcX)); err != nil {
		t.Fatalf("failed verification on receive-leg swap blocked legit VerifyZenon: %v", err)
	}
	// A 0x-prefixed duplicate of the same HTLC id must still be refused on a
	// third swap.
	_, thirdHash, _ := NewSecret()
	third, err := m2.Create(CreateParams{
		Role: RoleParticipant, Leg: LegSend, AmountSats: 100_000,
		DestAddr: regtestDest, SecretHashHex: hex.EncodeToString(thirdHash),
		ZenonSelfAddress: f03Mine, ZenonPeerAddress: f03Attacker, ZenonAmount: "10",
	})
	if err != nil {
		t.Fatalf("Create third: %v", err)
	}
	if _, _, err := m2.VerifyZenon(t.Context(), third.ID, htlcX); err == nil {
		t.Fatal("VerifyZenon allowed duplicate htlcX after 0x-prefixed claim")
	}

	// 4: Withdrawn pre-upgrade duplicate verdict is persisted so deleting the
	// winner does NOT resurrect the loser's Verified flag.
	if err := m.Store.Delete(swA.ID); err != nil {
		t.Fatalf("Delete winner swA: %v", err)
	}
	afterDeleteB, err := m.Store.Load(swB.ID)
	if err != nil {
		t.Fatalf("Load loser swB after winner deleted: %v", err)
	}
	if afterDeleteB.Zenon.Verified || afterDeleteB.Zenon.VerifyPending {
		t.Fatalf("withdrawn duplicate swB resurrected Verified=%v VerifyPending=%v after winner deleted",
			afterDeleteB.Zenon.Verified, afterDeleteB.Zenon.VerifyPending)
	}

	// 5: A live funded swap must outrank a refunded swap claiming the same HTLC id.
	mRank := newManager(t, &stubBackend{feeRate: 2})
	t0 := time.Now().Add(-2 * time.Hour)
	refundedSw := &Swap{
		ID: "001122334455aa10", Network: "regtest", Role: RoleParticipant, Leg: LegSend,
		State: StateRefunded, CreatedAt: t0, SecretHash: hash, AmountSats: 100_000,
		Funding: &FundingOutput{TxID: strings.Repeat("77", 32), Vout: 0, Value: 100_000},
		Zenon: ZenonLeg{
			HtlcID: htlcX, Verified: true, SelfAddress: f03Mine, PeerAddress: f03Attacker, AmountDisplay: "10",
		},
	}
	liveFundedSw := &Swap{
		ID: "001122334455aa11", Network: "regtest", Role: RoleParticipant, Leg: LegSend,
		State: StateFunded, CreatedAt: t0.Add(time.Minute), SecretHash: hash, AmountSats: 100_000,
		Funding: &FundingOutput{TxID: strings.Repeat("88", 32), Vout: 0, Value: 100_000},
		Zenon: ZenonLeg{
			HtlcID: htlcX, Verified: true, SelfAddress: f03Mine, PeerAddress: f03Attacker, AmountDisplay: "10",
		},
	}
	if err := mRank.Store.Save(refundedSw); err != nil {
		t.Fatalf("Save refundedSw: %v", err)
	}
	if err := mRank.Store.Save(liveFundedSw); err != nil {
		t.Fatalf("Save liveFundedSw: %v", err)
	}
	gotLive, _ := mRank.Store.Load(liveFundedSw.ID)
	gotRef, _ := mRank.Store.Load(refundedSw.ID)
	if !gotLive.Zenon.Verified {
		t.Fatal("live funded swap lost Verified to a refunded swap")
	}
	if gotRef.Zenon.Verified {
		t.Fatal("refunded swap kept Verified over a live funded swap")
	}
}

// Exercises the remaining round-2 edge cases:
//  1. fate.Existed preimage recovery must NEVER replace an existing HtlcID (so
//     a peer cannot hijack an unrelated id via UnlockSeen), and when HtlcID is
//     empty it adopts the id only if its create block carries sw.SecretHash.
//  2. handleWalletSent records PublishedByWallet; a dead/never-landed wallet
//     create on our own leg can be replaced by a verified znn-cli HTLC, whereas
//     a live wallet-published HTLC cannot be replaced.
//  3. A wrong-hashlock HTLC sent to a swap that already has an unclaimed HtlcID
//     must not overwrite its observed expiry/amount fields.
//  4. AuditContract refuses adopting a secret hash already used by another swap.
//  5. Concurrent VerifyZenon calls on two swaps for one HTLC id let at most one win.
func TestHtlcFateOverwriteWalletReplacementAndConcurrency(t *testing.T) {
	secret1, hash1, _ := NewSecret()
	_, hash2, _ := NewSecret()
	const (
		htlcX      = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
		htlcY      = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"
		deadWallet = "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3"
		ownCliHTLC = "d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4"
		raceHTLC   = "e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5"
	)
	now := time.Now().Unix()
	unlockPayload, err := znn.PackUnlock(bytes.Repeat([]byte{0xa1}, 32), secret1)
	if err != nil {
		t.Fatalf("PackUnlock: %v", err)
	}
	createData2 := append([]byte{0x1a, 0x2b, 0x3c, 0x4d}, append(make([]byte, 96), hash2...)...)

	htlcYLive := false
	deadWalletLive := false
	var mu sync.Mutex
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     any               `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		reply := func(res any) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": res})
		}
		notFound := func() {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req.ID,
				"error": map[string]any{"code": -32000, "message": "data non existent"},
			})
		}
		switch req.Method {
		case "embedded.htlc.getById":
			var id string
			if len(req.Params) > 0 {
				_ = json.Unmarshal(req.Params[0], &id)
			}
			mu.Lock()
			yLive, dLive := htlcYLive, deadWalletLive
			mu.Unlock()
			switch id {
			case htlcY:
				if !yLive {
					notFound()
					return
				}
				reply(map[string]any{
					"id": htlcY, "timeLocked": f03Attacker, "hashLocked": f03Mine,
					"tokenStandard": znn.ZnnTokenStandard, "amount": "1000000000",
					"expirationTime": now + 10*3600, "hashType": 1, "keyMaxSize": 32,
					"hashLock": base64.StdEncoding.EncodeToString(hash2),
				})
			case deadWallet:
				if !dLive {
					notFound()
					return
				}
				reply(map[string]any{
					"id": deadWallet, "timeLocked": f03Mine, "hashLocked": f03Attacker,
					"tokenStandard": znn.ZnnTokenStandard, "amount": "1000000000",
					"expirationTime": now + 10*3600, "hashType": 1, "keyMaxSize": 32,
					"hashLock": base64.StdEncoding.EncodeToString(hash1),
				})
			case ownCliHTLC:
				reply(map[string]any{
					"id": ownCliHTLC, "timeLocked": f03Mine, "hashLocked": f03Attacker,
					"tokenStandard": znn.ZnnTokenStandard, "amount": "1000000000",
					"expirationTime": now + 10*3600, "hashType": 1, "keyMaxSize": 32,
					"hashLock": base64.StdEncoding.EncodeToString(hash1),
				})
			case raceHTLC:
				reply(map[string]any{
					"id": raceHTLC, "timeLocked": f03Attacker, "hashLocked": f03Mine,
					"tokenStandard": znn.ZnnTokenStandard, "amount": "1000000000",
					"expirationTime": now + 10*3600, "hashType": 1, "keyMaxSize": 32,
					"hashLock": base64.StdEncoding.EncodeToString(hash1),
				})
			default:
				notFound()
			}
		case "ledger.getAccountBlockByHash":
			var h string
			if len(req.Params) > 0 {
				_ = json.Unmarshal(req.Params[0], &h)
			}
			if h == htlcY {
				reply(&znn.AccountBlock{
					Hash: htlcY, Address: f03Attacker, ToAddress: znn.HtlcContractAddress,
					Data: base64.StdEncoding.EncodeToString(createData2),
				})
				return
			}
			reply(nil)
		case "ledger.getAccountBlocksByPage":
			var addr string
			if len(req.Params) > 0 {
				_ = json.Unmarshal(req.Params[0], &addr)
			}
			if addr == f03Attacker {
				reply(map[string]any{
					"count": 1, "more": false,
					"list": []*znn.AccountBlock{{
						Hash: strings.Repeat("f1", 32), Address: f03Attacker,
						ToAddress: znn.HtlcContractAddress, BlockType: 2,
						Data: base64.StdEncoding.EncodeToString(unlockPayload),
					}},
				})
				return
			}
			reply(map[string]any{"count": 0, "more": false, "list": []*znn.AccountBlock{}})
		case "ledger.getFrontierMomentum":
			reply(map[string]any{"timestamp": now, "height": 100})
		case "embedded.token.getByZts":
			reply(map[string]any{"tokenStandard": znn.ZnnTokenStandard, "decimals": 8, "symbol": "ZNN"})
		default:
			reply(nil)
		}
	}))
	t.Cleanup(node.Close)

	m := newManager(t, &stubBackend{feeRate: 2})
	m.Znn = znn.New(node.URL)

	// 1. fate.Existed on S1 (already owning verified htlcX) when peer sends
	// unconfirmed htlcY must save S1's recovered secret WITHOUT replacing
	// S1.Zenon.HtlcID with htlcY or blocking S2 from verifying htlcY later.
	s1, err := m.Create(CreateParams{
		Role: RoleParticipant, Leg: LegReceive, AmountSats: 100_000,
		DestAddr: regtestDest, SecretHashHex: hex.EncodeToString(hash1),
		ZenonSelfAddress: f03Mine, ZenonPeerAddress: f03Attacker, ZenonAmount: "10",
	})
	if err != nil {
		t.Fatalf("Create s1: %v", err)
	}
	s1.Zenon.HtlcID = htlcX
	s1.Zenon.Verified = true
	s1.Zenon.PublishedByWallet = true
	if err := m.Store.Save(s1); err != nil {
		t.Fatalf("Save s1: %v", err)
	}
	gotS1, _, _ := m.VerifyZenon(t.Context(), s1.ID, htlcY)
	if gotS1 == nil || !bytes.Equal(gotS1.Secret, secret1) {
		t.Fatalf("fate.Existed did not preserve recovered secret: got=%+v", gotS1)
	}
	if gotS1.Zenon.HtlcID != htlcX {
		t.Fatalf("fate.Existed overwrote s1 HtlcID from %s to %s", htlcX, gotS1.Zenon.HtlcID)
	}
	mu.Lock()
	htlcYLive = true
	mu.Unlock()
	s2, err := m.Create(CreateParams{
		Role: RoleParticipant, Leg: LegSend, AmountSats: 100_000,
		DestAddr: regtestDest, SecretHashHex: hex.EncodeToString(hash2),
		ZenonSelfAddress: f03Mine, ZenonPeerAddress: f03Attacker, ZenonAmount: "10",
	})
	if err != nil {
		t.Fatalf("Create s2: %v", err)
	}
	if _, _, err := m.VerifyZenon(t.Context(), s2.ID, htlcY); err != nil {
		t.Fatalf("s1's fate.Existed blocked s2 from verifying htlcY: %v", err)
	}

	// 2. handleWalletSent records PublishedByWallet; a dead/unlanded wallet
	// create on our own leg can be replaced by verified ownCliHTLC, whereas a
	// live wallet-published HTLC cannot be replaced.
	a := &API{Store: NewStore(NewMemStorage())}
	swOwn := &Swap{
		ID: "001122334455cc01", Network: "regtest", Role: RoleParticipant, Leg: LegReceive,
		State: StateFunded, SecretHash: hash1, AmountSats: 100_000,
		Zenon: ZenonLeg{SelfAddress: f03Mine, PeerAddress: f03Attacker, AmountDisplay: "10", TokenStandard: znn.ZnnTokenStandard},
	}
	if err := a.Store.Save(swOwn); err != nil {
		t.Fatalf("Save swOwn: %v", err)
	}
	sentBody, _ := json.Marshal(map[string]any{
		"id": swOwn.ID, "action": "create", "hash": deadWallet,
		"settings": map[string]any{"network": "regtest", "znnUrl": node.URL},
	})
	if _, err := handleWalletSent(t.Context(), a, sentBody); err != nil {
		t.Fatalf("handleWalletSent: %v", err)
	}
	afterSent, _ := a.Store.Load(swOwn.ID)
	if !afterSent.Zenon.PublishedByWallet || afterSent.Zenon.HtlcID != deadWallet {
		t.Fatalf("handleWalletSent did not set PublishedByWallet/HtlcID: %+v", afterSent.Zenon)
	}
	mOwn := &Manager{Store: a.Store, Chain: &stubBackend{feeRate: 2}, Znn: znn.New(node.URL), Network: "regtest"}
	// While deadWallet is LIVE on-chain, replacement must be refused.
	mu.Lock()
	deadWalletLive = true
	mu.Unlock()
	if _, _, err := mOwn.VerifyZenon(t.Context(), swOwn.ID, ownCliHTLC); err == nil {
		t.Fatal("VerifyZenon replaced a live wallet-published HTLC")
	}
	// When deadWallet is NOT in the contract (never landed), verified ownCliHTLC
	// replaces it cleanly.
	mu.Lock()
	deadWalletLive = false
	mu.Unlock()
	replaced, _, err := mOwn.VerifyZenon(t.Context(), swOwn.ID, ownCliHTLC)
	if err != nil || !replaced.Zenon.Verified || replaced.Zenon.HtlcID != ownCliHTLC || replaced.Zenon.PublishedByWallet {
		t.Fatalf("VerifyZenon failed to replace dead wallet create: sw=%+v err=%v", replaced, err)
	}

	// 3. Wrong-hashlock HTLC sent to a swap that already has an unclaimed HtlcID
	// must NOT overwrite its ExpirationTime or Amount.
	swUnclaimed := &Swap{
		ID: "001122334455cc02", Network: "regtest", Role: RoleParticipant, Leg: LegReceive,
		State: StateFunded, SecretHash: hash1, AmountSats: 100_000,
		Zenon: ZenonLeg{
			SelfAddress: f03Mine, PeerAddress: f03Attacker, AmountDisplay: "10",
			HtlcID: ownCliHTLC, ExpirationTime: 123456, Amount: "999",
		},
	}
	mMixed := newManager(t, &stubBackend{feeRate: 2})
	mMixed.Znn = znn.New(node.URL)
	_ = mMixed.Store.Save(swUnclaimed)
	if _, _, verr := mMixed.VerifyZenon(t.Context(), swUnclaimed.ID, htlcY); verr == nil {
		t.Fatal("VerifyZenon accepted wrong-hashlock htlcY")
	}
	afterMixed, _ := mMixed.Store.Load(swUnclaimed.ID)
	if afterMixed.Zenon.HtlcID != ownCliHTLC || afterMixed.Zenon.ExpirationTime != 123456 || afterMixed.Zenon.Amount != "999" {
		t.Fatalf("wrong-hashlock htlcY clobbered existing unclaimed HTLC fields: %+v", afterMixed.Zenon)
	}

	// 4. AuditContract refuses adopting a secret hash already used by another swap.
	mAud := newManager(t, &stubBackend{feeRate: 2})
	refundKey := mustKey(t)
	_, err = mAud.Create(CreateParams{
		Role: RoleParticipant, Leg: LegSend, AmountSats: 100_000,
		DestAddr: regtestDest, SecretHashHex: hex.EncodeToString(hash1),
	})
	if err != nil {
		t.Fatalf("Create first hash1 swap: %v", err)
	}
	blankHashSw := &Swap{
		ID: "001122334455cc03", Network: "regtest", Role: RoleParticipant, Leg: LegReceive,
		State: StateAwaitingFunding, Key: mustKey(t), AmountSats: 100_000, DestAddr: regtestDest,
	}
	if err := mAud.Store.Save(blankHashSw); err != nil {
		t.Fatalf("Save blankHashSw: %v", err)
	}
	cDup, err := BuildContract(refundKey.PKH, blankHashSw.Key.PKH, now+48*3600, hash1)
	if err != nil {
		t.Fatalf("BuildContract: %v", err)
	}
	if _, err := mAud.AuditContract(blankHashSw.ID, hex.EncodeToString(cDup)); err == nil {
		t.Fatal("AuditContract allowed adopting a secret hash already used by another swap")
	}

	// 5. Concurrent VerifyZenon on two swaps with the same HTLC id lets at most one win.
	mRace := newManager(t, &stubBackend{feeRate: 2})
	mRace.Znn = znn.New(node.URL)
	r1 := &Swap{
		ID: "001122334455dd01", Network: "regtest", Role: RoleParticipant, Leg: LegSend,
		State: StateAwaitingFunding, SecretHash: hash1, AmountSats: 100_000,
		Zenon: ZenonLeg{SelfAddress: f03Mine, PeerAddress: f03Attacker, AmountDisplay: "10", TokenStandard: znn.ZnnTokenStandard},
	}
	r2 := &Swap{
		ID: "001122334455dd02", Network: "regtest", Role: RoleParticipant, Leg: LegSend,
		State: StateAwaitingFunding, SecretHash: hash1, AmountSats: 100_000,
		Zenon: ZenonLeg{SelfAddress: f03Mine, PeerAddress: f03Attacker, AmountDisplay: "10", TokenStandard: znn.ZnnTokenStandard},
	}
	_ = mRace.Store.Save(r1)
	_ = mRace.Store.Save(r2)
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, swID := range []string{r1.ID, r2.ID} {
		wg.Add(1)
		go func(idx int, id string) {
			defer wg.Done()
			<-start
			_, _, errs[idx] = mRace.VerifyZenon(t.Context(), id, raceHTLC)
		}(i, swID)
	}
	close(start)
	wg.Wait()
	r1After, _ := mRace.Store.Load(r1.ID)
	r2After, _ := mRace.Store.Load(r2.ID)
	verifiedCount := 0
	if r1After.Zenon.Verified {
		verifiedCount++
	}
	if r2After.Zenon.Verified {
		verifiedCount++
	}
	if verifiedCount != 1 {
		t.Fatalf("concurrent VerifyZenon resulted in %d verified swaps (errs=%v), want exactly 1",
			verifiedCount, errs)
	}
}

// Participant Bitcoin funding must be blocked until the initiator's Zenon HTLC
// exists, is verified, and has safe remaining life, and send-leg Bitcoin
// funding for either role must be blocked once the contract's own locktime is
// past or too close. Live btcFundingCheck must re-verify the HTLC on-chain and
// withdraw stale verdicts when the HTLC was reclaimed or is near expiry.
func TestBtcFundingBlockerAndLiveCheck(t *testing.T) {
	_, hash, _ := NewSecret()
	const htlcID = "abababababababababababababababababababababababababababababababab"
	now := time.Now().Unix()

	htlcLive := true
	htlcHTTP503 := false
	var waitUntilUnix atomic.Int64
	htlcExp := now + 30*3600
	htlcAmt := "1000000000"
	htlcExistedInLedger := true
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		reply := func(res any) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": res})
		}
		switch req.Method {
		case "embedded.htlc.getById":
			if htlcHTTP503 {
				http.Error(w, "service unavailable", http.StatusServiceUnavailable)
				return
			}
			if !htlcLive {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"error": map[string]any{"code": -32000, "message": "data non existent"},
				})
				return
			}
			reply(map[string]any{
				"id": htlcID, "timeLocked": f03Attacker, "hashLocked": f03Mine,
				"tokenStandard": znn.ZnnTokenStandard, "amount": htlcAmt,
				"expirationTime": htlcExp, "hashType": 1, "keyMaxSize": 32,
				"hashLock": base64.StdEncoding.EncodeToString(hash),
			})
		case "ledger.getAccountBlockByHash":
			if !htlcExistedInLedger {
				reply(nil)
				return
			}
			reply(map[string]any{"hash": htlcID, "toAddress": znn.HtlcContractAddress, "address": f03Attacker})
		case "ledger.getFrontierMomentum":
			reply(map[string]any{"timestamp": now, "height": 100})
		case "embedded.token.getByZts":
			if until := waitUntilUnix.Load(); until > 0 {
				for time.Now().Unix() < until {
					time.Sleep(25 * time.Millisecond)
				}
			}
			reply(map[string]any{"tokenStandard": znn.ZnnTokenStandard, "decimals": 8, "symbol": "ZNN"})
		default:
			reply(nil)
		}
	}))
	t.Cleanup(node.Close)

	a := &API{Store: NewStore(NewMemStorage())}
	peerKey := mustKey(t)
	mkPart := func(id string, lock int64, z ZenonLeg) *Swap {
		a.Store = NewStore(NewMemStorage())
		myKey := mustKey(t)
		var contract []byte
		if lock > 0 {
			contract, _ = BuildContract(myKey.PKH, peerKey.PKH, lock, hash)
		}
		sw := &Swap{
			ID: id, Network: "regtest", Role: RoleParticipant, Leg: LegSend,
			State: StateAwaitingFunding, Key: myKey, CounterpartyPKH: peerKey.PKH,
			SecretHash: hash, AmountSats: 400_000, DestAddr: regtestDest,
			LockTime: lock, Contract: contract, ContractAddr: "2NtestContractAddr",
			Zenon: z,
		}
		if err := a.Store.Save(sw); err != nil {
			t.Fatalf("Save %s: %v", id, err)
		}
		return sw
	}
	checkReqOpts := func(id, net, znnURL string, allowResend bool) ([]byte, error) {
		body, _ := json.Marshal(map[string]any{
			"id":          id,
			"allowResend": allowResend,
			"settings":    map[string]any{"network": net, "znnUrl": znnURL},
		})
		res, err := handleBtcFundingCheck(t.Context(), a, body)
		if err != nil {
			return nil, err
		}
		raw, _ := json.Marshal(res)
		return raw, nil
	}
	checkReq := func(id, znnURL string) ([]byte, error) {
		return checkReqOpts(id, "regtest", znnURL, false)
	}

	lockOK := now + 24*3600
	baseZ := ZenonLeg{SelfAddress: f03Mine, PeerAddress: f03Attacker, AmountDisplay: "10", TokenStandard: znn.ZnnTokenStandard}

	// 1. Participant with no Zenon HTLC -> blocked ("zenon_missing") in both
	// BtcFundingBlockerAt and view().
	swMissing := mkPart("bb01000000000001", lockOK, baseZ)
	if v := view(swMissing); v.BtcFundingBlockerReason != "zenon_missing" || v.BtcFundingBlocker == "" {
		t.Fatalf("missing HTLC view = (%q, %q), want zenon_missing", v.BtcFundingBlockerReason, v.BtcFundingBlocker)
	}
	if _, err := checkReq(swMissing.ID, node.URL); err == nil {
		t.Fatal("btcFundingCheck allowed funding with no Zenon HTLC")
	}

	// 2. Participant with unverified Zenon HTLC (WITH valid ExpirationTime set,
	// so ONLY !s.Zenon.Verified triggers!) -> blocked ("zenon_unverified").
	zUnv := baseZ
	zUnv.HtlcID = htlcID
	zUnv.ExpirationTime = htlcExp
	swUnv := mkPart("bb01000000000002", lockOK, zUnv)
	if r, _ := swUnv.BtcFundingBlockerAt(time.Unix(now, 0)); r != "zenon_unverified" {
		t.Fatalf("unverified HTLC (with ExpirationTime) reason = %q, want zenon_unverified", r)
	}
	if _, err := checkReq(swUnv.ID, node.URL); err == nil {
		t.Fatal("btcFundingCheck allowed funding with unverified Zenon HTLC")
	}

	// 3. Participant with stale Verified=true whose HTLC was reclaimed on chain
	// (existed in ledger, gone from contract) -> btcFundingCheck refuses AND
	// withdraws Verified with VerifyPending=false.
	zVer := baseZ
	zVer.HtlcID = htlcID
	zVer.Verified = true
	zVer.ExpirationTime = htlcExp
	swStale := mkPart("bb01000000000003", lockOK, zVer)
	htlcLive = false
	htlcExistedInLedger = true
	if _, err := checkReq(swStale.ID, node.URL); err == nil {
		t.Fatal("btcFundingCheck allowed funding after HTLC was reclaimed")
	}
	reloaded, _ := a.Store.Load(swStale.ID)
	if reloaded.Zenon.Verified || reloaded.Zenon.VerifyPending {
		t.Fatalf("reclaimed HTLC left verified=%v pending=%v, want false/false",
			reloaded.Zenon.Verified, reloaded.Zenon.VerifyPending)
	}
	// If the node has never seen the tx (lagging node, !fate.Existed), withdraw
	// Verified but keep VerifyPending=true so auto-refresh retries.
	swLag := mkPart("bb0100000000003b", lockOK, zVer)
	htlcExistedInLedger = false
	if _, err := checkReq(swLag.ID, node.URL); err == nil {
		t.Fatal("btcFundingCheck allowed funding against lagging node")
	}
	reloadedLag, _ := a.Store.Load(swLag.ID)
	if reloadedLag.Zenon.Verified || !reloadedLag.Zenon.VerifyPending {
		t.Fatalf("lagging node left verified=%v pending=%v, want false/true",
			reloadedLag.Zenon.Verified, reloadedLag.Zenon.VerifyPending)
	}

	// A transient HTTP 503 on getById (while the create tx exists in the ledger)
	// must NOT be classified as "no longer in the contract": it withdraws
	// Verified and keeps VerifyPending=true so auto-refresh retries.
	sw503 := mkPart("bb0100000000003c", lockOK, zVer)
	htlcLive = true
	htlcExistedInLedger = true
	htlcHTTP503 = true
	if _, err := checkReq(sw503.ID, node.URL); err == nil {
		t.Fatal("btcFundingCheck allowed funding on HTTP 503")
	} else if strings.Contains(err.Error(), "no longer in the contract") {
		t.Fatalf("HTTP 503 was misreported as reclaimed/unlocked: %v", err)
	}
	reloaded503, _ := a.Store.Load(sw503.ID)
	if reloaded503.Zenon.Verified || !reloaded503.Zenon.VerifyPending {
		t.Fatalf("HTTP 503 left verified=%v pending=%v, want false/true",
			reloaded503.Zenon.Verified, reloaded503.Zenon.VerifyPending)
	}
	htlcHTTP503 = false

	// 4. Live mismatch when stored record looks completely healthy (stored
	// ExpirationTime = now+30h, Verified=true), but LIVE node reports short
	// amount -> passes static check and is caught by live VerifyZenon!
	htlcLive = true
	htlcExistedInLedger = true
	htlcExp = now + 30*3600
	htlcAmt = "500000000" // 5 ZNN instead of agreed 10 ZNN
	swLiveBad := mkPart("bb01000000000004", lockOK, zVer)
	if r, d := swLiveBad.BtcFundingBlockerAt(time.Unix(now, 0)); r != "" {
		t.Fatalf("stored-healthy swap blocked statically: (%q, %q)", r, d)
	}
	if _, err := checkReq(swLiveBad.ID, node.URL); err == nil || !strings.Contains(err.Error(), "live re-check") {
		t.Fatalf("btcFundingCheck missed live amount mismatch: %v", err)
	}
	reloadedLive, _ := a.Store.Load(swLiveBad.ID)
	if reloadedLive.Zenon.Verified {
		t.Fatal("live VerifyZenon failure did not clear Verified on stored swap")
	}
	htlcAmt = "1000000000"

	// 4b. Static Zenon blockers: zenon_expired, zenon_near_expiry, zenon_ordering,
	// and participant <2h Bitcoin floor (btc_near_expiry) + missing locktime.
	zExp := zVer
	zExp.ExpirationTime = now - 60
	swZExp := mkPart("bb01000000000041", lockOK, zExp)
	if r, _ := swZExp.BtcFundingBlockerAt(time.Unix(now, 0)); r != "zenon_expired" {
		t.Fatalf("expired Zenon reason = %q, want zenon_expired", r)
	}
	zNear := zVer
	zNear.ExpirationTime = now + 1800
	swZNear := mkPart("bb01000000000042", lockOK, zNear)
	if r, _ := swZNear.BtcFundingBlockerAt(time.Unix(now, 0)); r != "zenon_near_expiry" {
		t.Fatalf("near-expiry Zenon reason = %q, want zenon_near_expiry", r)
	}
	zOrd := zVer
	zOrd.ExpirationTime = lockOK + 3600 // only 1h after lockOK (< 2h MinLegGap)
	swZOrd := mkPart("bb01000000000043", lockOK, zOrd)
	if r, _ := swZOrd.BtcFundingBlockerAt(time.Unix(now, 0)); r != "zenon_ordering" {
		t.Fatalf("ordering-violating Zenon reason = %q, want zenon_ordering", r)
	}
	swPartNearBTC := mkPart("bb01000000000044", now+1800, zVer)
	if r, _ := swPartNearBTC.BtcFundingBlockerAt(time.Unix(now, 0)); r != "btc_near_expiry" {
		t.Fatalf("participant <2h BTC locktime reason = %q, want btc_near_expiry", r)
	}
	swNoLock := mkPart("bb01000000000045", 0, zVer)
	if r, _ := swNoLock.BtcFundingBlockerAt(time.Unix(now, 0)); r != "btc_expired" {
		t.Fatalf("missing locktime reason = %q, want btc_expired", r)
	}
	// Contract script locktime takes precedence over stored LockTime if they disagree.
	swDisagree := mkPart("bb01000000000046", now-600, zVer)
	swDisagree.LockTime = lockOK // stale/edited future LockTime, but contract bytes are expired
	if r, _ := swDisagree.BtcFundingBlockerAt(time.Unix(now, 0)); r != "btc_expired" {
		t.Fatalf("contract-vs-LockTime disagreement trusted LockTime: %q", r)
	}

	// 5. Unfunded participant contract whose Bitcoin LockTime has ALREADY passed:
	// VerifyZenon MUST refuse it cleanly (not pending), whereas once Funding or
	// FundingBroadcast IS set, RejectReason MUST NOT fire (so a participant who
	// already paid can still verify/unlock their ZNN).
	htlcExp = now + 2*3600 + 300
	lockPast := now - 600
	swPast := mkPart("bb01000000000005", lockPast, baseZ)
	if r, _ := swPast.BtcFundingBlockerAt(time.Unix(now, 0)); r != "btc_expired" {
		t.Fatalf("past-locktime BTC reason = %q, want btc_expired", r)
	}
	verifyOn := func(id string) (*Swap, *znn.HtlcInfo, error) {
		m := &Manager{Store: a.Store, Chain: &stubBackend{feeRate: 2}, Znn: znn.New(node.URL), Network: "regtest"}
		return m.VerifyZenon(t.Context(), id, htlcID)
	}
	if _, _, verr := verifyOn(swPast.ID); verr == nil {
		t.Fatal("VerifyZenon accepted a late Zenon HTLC for an unfunded expired Bitcoin contract")
	} else if znn.CheckIncomplete(verr) {
		t.Fatalf("VerifyZenon marked expired-BTC refusal as incomplete/pending: %v", verr)
	}
	// Once Funding (or FundingBroadcast) is set, the same expired Bitcoin
	// contract MUST NOT trigger RejectReason so the participant can still verify/unlock.
	swPastFunded := mkPart("bb0100000000005b", lockPast, baseZ)
	swPastFunded.Funding = &FundingOutput{TxID: strings.Repeat("44", 32), Vout: 0, Value: 400_000, Confirmed: true}
	_ = a.Store.Save(swPastFunded)
	if _, _, verr := verifyOn(swPastFunded.ID); verr != nil {
		t.Fatalf("RejectReason wrongly blocked already-funded expired participant swap: %v", verr)
	}
	swPastBcast := mkPart("bb0100000000005c", lockPast, baseZ)
	swPastBcast.FundingBroadcast = &FundingBroadcast{TxID: strings.Repeat("45", 32)}
	_ = a.Store.Save(swPastBcast)
	if _, _, verr := verifyOn(swPastBcast.ID); verr != nil {
		t.Fatalf("RejectReason wrongly blocked already-broadcast expired participant swap: %v", verr)
	}

	// 5b. Unfunded participant contract whose Bitcoin LockTime is still in the
	// future but < MinLegRemaining (<2h): RejectReason must also refuse it
	// cleanly when unfunded, and allow VerifyZenon once funded.
	htlcExp = now + 4*3600
	lockNearFuture := now + 1800
	swNearFuture := mkPart("bb0100000000005d", lockNearFuture, baseZ)
	if _, _, verr := verifyOn(swNearFuture.ID); verr == nil {
		t.Fatal("VerifyZenon accepted HTLC for unfunded participant contract with <2h BTC locktime")
	} else if znn.CheckIncomplete(verr) {
		t.Fatalf("VerifyZenon marked <2h-BTC refusal as incomplete/pending: %v", verr)
	}
	swNearFutureFunded := mkPart("bb0100000000005e", lockNearFuture, baseZ)
	swNearFutureFunded.Funding = &FundingOutput{TxID: strings.Repeat("46", 32), Vout: 0, Value: 400_000, Confirmed: true}
	_ = a.Store.Save(swNearFutureFunded)
	if _, _, verr := verifyOn(swNearFutureFunded.ID); verr != nil {
		t.Fatalf("RejectReason wrongly blocked already-funded <2h participant swap: %v", verr)
	}

	// 5c. A dust payment (< agreed amount) sent to the contract must NOT clear
	// BtcFundingBlockerAt, so the card continues withholding the address and
	// never invites topping up before the Zenon HTLC is verified.
	swDust := mkPart("bb0100000000005f", lockOK, baseZ)
	swDust.Funding = &FundingOutput{TxID: strings.Repeat("47", 32), Vout: 0, Value: 546, Confirmed: true}
	if r, _ := swDust.BtcFundingBlockerAt(time.Unix(now, 0)); r != "zenon_missing" {
		t.Fatalf("dust-funded swap cleared funding blocker: got %q, want zenon_missing", r)
	}

	// 5d. Post-VerifyZenon BtcFundingBlockerAt gate: contract locktime passes
	// both the initial BtcFundingBlockerAt check and VerifyZenon's RejectReason
	// check, then crosses under 2h during embedded.token.getByZts (after
	// RejectReason was computed) so VerifyZenon itself succeeds and the
	// post-VerifyZenon BtcFundingBlockerAt check in handleBtcFundingCheck is
	// what catches it.
	edgeLock := time.Now().Unix() + int64(MinLegRemaining/time.Second) + 2
	htlcExp = edgeLock + 4*3600
	zEdge := baseZ
	zEdge.HtlcID = htlcID
	zEdge.Verified = true
	zEdge.ExpirationTime = htlcExp
	swPostCheck := mkPart("bb01000000000059", edgeLock, zEdge)
	waitUntilUnix.Store(edgeLock - int64(MinLegRemaining/time.Second) + 1)
	if _, err := checkReq(swPostCheck.ID, node.URL); err == nil ||
		!strings.Contains(err.Error(), "minimum needed") ||
		strings.Contains(err.Error(), "live re-check") {
		t.Fatalf("post-VerifyZenon blocker check did not catch locktime crossing under 2h: %v", err)
	}
	waitUntilUnix.Store(0)

	// 6. Participant with valid locktime and live valid Zenon HTLC -> passes,
	// unless network mismatches, already funded, or already broadcast without AllowResend.
	htlcExp = now + 30*3600
	zGood := baseZ
	zGood.HtlcID = htlcID
	zGood.Verified = true
	zGood.ExpirationTime = htlcExp
	swGood := mkPart("bb01000000000006", lockOK, zGood)
	if r, d := swGood.BtcFundingBlockerAt(time.Unix(now, 0)); r != "" {
		t.Fatalf("valid participant swap blocked: (%q, %q)", r, d)
	}
	if _, err := checkReqOpts(swGood.ID, "mainnet", node.URL, false); err == nil || !strings.Contains(err.Error(), "regtest") {
		t.Fatalf("btcFundingCheck allowed cross-network call: %v", err)
	}
	if _, err := checkReq(swGood.ID, node.URL); err != nil {
		t.Fatalf("btcFundingCheck refused valid participant swap: %v", err)
	}
	// Already broadcast without AllowResend -> refused; with AllowResend -> allowed.
	swGood, err := a.Store.Load(swGood.ID)
	if err != nil {
		t.Fatalf("Load swGood: %v", err)
	}
	swGood.FundingBroadcast = &FundingBroadcast{TxID: strings.Repeat("99", 32)}
	if err := a.Store.Save(swGood); err != nil {
		t.Fatalf("Save swGood FundingBroadcast: %v", err)
	}
	if _, err := checkReqOpts(swGood.ID, "regtest", node.URL, false); err == nil || !strings.Contains(err.Error(), "already broadcast") {
		t.Fatalf("btcFundingCheck allowed duplicate send without AllowResend: %v", err)
	}
	if _, err := checkReqOpts(swGood.ID, "regtest", node.URL, true); err != nil {
		t.Fatalf("btcFundingCheck refused explicit resend: %v", err)
	}
	// Already funded -> refused even with AllowResend.
	swGood, err = a.Store.Load(swGood.ID)
	if err != nil {
		t.Fatalf("Load swGood 2: %v", err)
	}
	swGood.Funding = &FundingOutput{TxID: strings.Repeat("99", 32), Vout: 0, Value: 400_000}
	if err := a.Store.Save(swGood); err != nil {
		t.Fatalf("Save swGood Funding: %v", err)
	}
	if _, err := checkReqOpts(swGood.ID, "regtest", node.URL, true); err == nil || !strings.Contains(err.Error(), "already funded") {
		t.Fatalf("btcFundingCheck allowed funding already-funded swap: %v", err)
	}

	// 7. Initiator sending BTC with valid locktime (>4h) and NO Zenon HTLC ->
	// passes without needing a Zenon node; with <4h remaining -> blocked.
	initKey := mustKey(t)
	initContract, _ := BuildContract(initKey.PKH, peerKey.PKH, now+48*3600, hash)
	swInit := &Swap{
		ID: "bb01000000000007", Network: "regtest", Role: RoleInitiator, Leg: LegSend,
		State: StateAwaitingFunding, Key: initKey, CounterpartyPKH: peerKey.PKH,
		SecretHash: hash, AmountSats: 400_000, DestAddr: regtestDest,
		LockTime: now + 48*3600, Contract: initContract, ContractAddr: "2NinitContract",
	}
	_ = a.Store.Save(swInit)
	if r, d := swInit.BtcFundingBlockerAt(time.Unix(now, 0)); r != "" {
		t.Fatalf("valid initiator send-leg swap blocked: (%q, %q)", r, d)
	}
	if _, err := checkReq(swInit.ID, ""); err != nil {
		t.Fatalf("btcFundingCheck refused valid initiator send-leg swap: %v", err)
	}
	initNearContract, _ := BuildContract(initKey.PKH, peerKey.PKH, now+3*3600, hash)
	swInitNear := *swInit
	swInitNear.ID = "bb01000000000008"
	swInitNear.LockTime = now + 3*3600
	swInitNear.Contract = initNearContract
	_ = a.Store.Save(&swInitNear)
	if r, _ := swInitNear.BtcFundingBlockerAt(time.Unix(now, 0)); r != "btc_near_expiry" {
		t.Fatalf("initiator <4h locktime reason = %q, want btc_near_expiry", r)
	}
	if _, err := checkReq(swInitNear.ID, ""); err == nil {
		t.Fatal("btcFundingCheck allowed funding initiator contract with <4h locktime")
	}

	// 8. Create refuses un-fundably short LockHours on LegSend (<=4h initiator, <=2h participant).
	mCreate := newManager(t, &stubBackend{feeRate: 2})
	if _, err := mCreate.Create(CreateParams{
		Role: RoleInitiator, Leg: LegSend, AmountSats: 100_000, DestAddr: regtestDest, LockHours: 4,
	}); err == nil {
		t.Fatal("Create allowed initiator LegSend with lockHours=4 (unfundable)")
	}
	if _, err := mCreate.Create(CreateParams{
		Role: RoleParticipant, Leg: LegSend, AmountSats: 100_000, DestAddr: regtestDest,
		SecretHashHex: hex.EncodeToString(hash), LockHours: 2,
	}); err == nil {
		t.Fatal("Create allowed participant LegSend with lockHours=2 (unfundable)")
	}
}

// Once the counterparty has revealed the preimage (participant on LegSend),
// planUnlock must NOT block claiming a live HTLC paying our address over
// pre-commitment time checks (2h MinRemaining, leg ordering) or a stale stored
// verdict, while still refusing expired, wrong-recipient, wrong-hash,
// wrong-id, un-unlockable, or unconfirmed short/wrong-token decoy HTLCs. For
// the initiator (whose unlock is the FIRST publication of the secret), all
// strict checks must remain enforced.
func TestPublicPreimageUnlockAllowsParticipantBeforeExpiryAndKeepsInitiatorStrict(t *testing.T) {
	secret, hash, _ := NewSecret()
	const htlcID = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
	const wrongID = "edededededededededededededededededededededededededededededededed"
	const decoyToken = "zts1qsrxxxxxxxxxxxxxmrhjll"
	now := time.Now().Unix()

	htlcRespID := htlcID
	htlcExp := now + 300 // only 5 minutes left (well under 2h MinRemaining)
	htlcRecipient := f03Mine
	htlcSender := f03Attacker
	htlcHashLock := hash
	htlcHashType := uint8(znn.HashTypeSHA256)
	htlcKeyMaxSize := uint8(32)
	htlcToken := znn.ZnnTokenStandard
	htlcAmount := "1000000000" // 10 ZNN (full agreed amount)

	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		reply := func(res any) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": res})
		}
		switch req.Method {
		case "embedded.htlc.getById":
			reply(map[string]any{
				"id": htlcRespID, "timeLocked": htlcSender, "hashLocked": htlcRecipient,
				"tokenStandard": htlcToken, "amount": htlcAmount,
				"expirationTime": htlcExp, "hashType": htlcHashType,
				"keyMaxSize": htlcKeyMaxSize,
				"hashLock":   base64.StdEncoding.EncodeToString(htlcHashLock),
			})
		case "ledger.getFrontierMomentum":
			reply(map[string]any{"timestamp": now, "height": 100})
		case "embedded.token.getByZts":
			reply(map[string]any{"tokenStandard": znn.ZnnTokenStandard, "decimals": 8, "symbol": "ZNN"})
		default:
			reply(nil)
		}
	}))
	t.Cleanup(node.Close)

	m := &Manager{Store: NewStore(NewMemStorage()), Znn: znn.New(node.URL), Network: "regtest"}
	myKey, peerKey := mustKey(t), mustKey(t)
	lockFuture := now + 24*3600
	contract, _ := BuildContract(myKey.PKH, peerKey.PKH, lockFuture, hash)

	mkSendSwap := func(role Role, verified bool, amountDisplay string) *Swap {
		return &Swap{
			ID: "cc01000000000001", Network: "regtest", Role: role, Leg: LegSend,
			State: StateRedeemed, Key: myKey, CounterpartyPKH: peerKey.PKH,
			Secret: secret, SecretHash: hash, AmountSats: 400_000,
			LockTime: lockFuture, Contract: contract,
			Zenon: ZenonLeg{
				SelfAddress: f03Mine, PeerAddress: f03Attacker,
				TokenStandard: znn.ZnnTokenStandard, AmountDisplay: amountDisplay,
				HtlcID: htlcID, Verified: verified,
			},
		}
	}

	// 0. Participant with a fully verified, >2h, properly ordered HTLC:
	// builds cleanly with Discrepancy=false so Auto Mode can proceed.
	htlcExp = lockFuture + 4*3600
	partClean := mkSendSwap(RoleParticipant, true, "10")
	plan := &walletBlockPlan{Action: "unlock", Block: newWalletBlock(69, f03Mine)}
	if err := planUnlock(t.Context(), m, partClean, f03Mine, false, plan); err != nil {
		t.Fatalf("clean participant unlock failed: %v", err)
	}
	if plan.Discrepancy {
		t.Fatalf("clean participant unlock unexpectedly set Discrepancy=true: %v", plan.Warnings)
	}

	// 1. Participant with <2h remaining, leg-ordering violation (htlcExp < LockTime+2h),
	// and Verified=false: MUST build a valid unlock block with clean warnings
	// (no "so this is a refusal" text) and Discrepancy=true (so Auto Mode halts).
	htlcExp = now + 300
	part := mkSendSwap(RoleParticipant, false, "10")
	plan = &walletBlockPlan{Action: "unlock", Block: newWalletBlock(69, f03Mine)}
	if err := planUnlock(t.Context(), m, part, f03Mine, false, plan); err != nil {
		t.Fatalf("participant public-preimage unlock was refused: %v", err)
	}
	if plan.Block.Data == "" {
		t.Fatal("participant unlock block carried no call data")
	}
	if !plan.Discrepancy {
		t.Fatal("expected Discrepancy=true when pre-commitment checks were waived")
	}
	for _, w := range plan.Warnings {
		if strings.Contains(w, "so this is a refusal") {
			t.Errorf("participant warning echoed refusal wording: %q", w)
		}
	}

	// 2. Participant with short amount or wrong token (decoy HTLC):
	// MUST BE REFUSED by default (allowMismatch=false) so a decoy cannot mark
	// the leg settled while the real HTLC expires, and allowed ONLY when
	// allowMismatch=true (explicit user confirmation).
	htlcAmount = "1" // dust decoy
	plan = &walletBlockPlan{Action: "unlock", Block: newWalletBlock(69, f03Mine)}
	if err := planUnlock(t.Context(), m, part, f03Mine, false, plan); err == nil ||
		!strings.Contains(err.Error(), "without explicit confirmation") {
		t.Fatalf("short decoy HTLC was not refused without explicit confirmation: %v", err)
	}
	plan = &walletBlockPlan{Action: "unlock", Block: newWalletBlock(69, f03Mine)}
	if err := planUnlock(t.Context(), m, part, f03Mine, true, plan); err != nil {
		t.Fatalf("explicitly confirmed short HTLC was refused: %v", err)
	}
	if !plan.Discrepancy {
		t.Fatal("explicitly confirmed short HTLC must set Discrepancy=true")
	}

	htlcAmount = "1000000000"
	htlcToken = decoyToken
	plan = &walletBlockPlan{Action: "unlock", Block: newWalletBlock(69, f03Mine)}
	if err := planUnlock(t.Context(), m, part, f03Mine, false, plan); err == nil ||
		!strings.Contains(err.Error(), "without explicit confirmation") {
		t.Fatalf("wrong-token decoy HTLC was not refused without explicit confirmation: %v", err)
	}
	plan = &walletBlockPlan{Action: "unlock", Block: newWalletBlock(69, f03Mine)}
	if err := planUnlock(t.Context(), m, part, f03Mine, true, plan); err != nil {
		t.Fatalf("explicitly confirmed wrong-token HTLC was refused: %v", err)
	}
	htlcToken = znn.ZnnTokenStandard

	// 3. Participant with missing agreed amount and blank SelfAddress:
	// still allowed when preimage is already public, with explicit warnings and Discrepancy=true.
	partMissingTerms := mkSendSwap(RoleParticipant, false, "")
	partMissingTerms.Zenon.SelfAddress = ""
	plan = &walletBlockPlan{Action: "unlock", Block: newWalletBlock(69, f03Mine)}
	if err := planUnlock(t.Context(), m, partMissingTerms, f03Mine, false, plan); err != nil {
		t.Fatalf("participant unlock with missing terms was refused: %v", err)
	}
	if !plan.Discrepancy {
		t.Fatal("missing-terms participant unlock must set Discrepancy=true")
	}
	sawNoSelfWarn := false
	for _, w := range plan.Warnings {
		if strings.Contains(w, "no Zenon address of your own") {
			sawNoSelfWarn = true
		}
		if strings.Contains(w, "so this is a refusal") {
			t.Errorf("missing-terms warning echoed refusal wording: %q", w)
		}
	}
	if !sawNoSelfWarn {
		t.Fatalf("expected blank SelfAddress warning, got %v", plan.Warnings)
	}

	// 4. Initiator (unlock IS first publication of secret): EVERY strict gate
	// MUST hold independently (Verified, MissingZenonTerms, <2h MinRemaining,
	// leg ordering).
	// 4a. Live HTLC passes Verify, but stored Verified=false -> refused.
	htlcExp = lockFuture - 3*3600 // valid participant Zenon expiry before initiator's BTC locktime
	initUnverified := mkSendSwap(RoleInitiator, false, "10")
	plan = &walletBlockPlan{Action: "unlock", Block: newWalletBlock(69, f03Mine)}
	if err := planUnlock(t.Context(), m, initUnverified, f03Mine, false, plan); err == nil ||
		!strings.Contains(err.Error(), "has not passed verification") {
		t.Fatalf("initiator unlock with Verified=false was not refused: %v", err)
	}
	// 4b. Stored Verified=true, but MissingZenonTerms (blank amount) -> refused.
	initMissing := mkSendSwap(RoleInitiator, true, "")
	plan = &walletBlockPlan{Action: "unlock", Block: newWalletBlock(69, f03Mine)}
	if err := planUnlock(t.Context(), m, initMissing, f03Mine, false, plan); err == nil ||
		!strings.Contains(err.Error(), "not unlocking") {
		t.Fatalf("initiator unlock with missing terms was not refused: %v", err)
	}
	// 4c. Stored Verified=true, ordering valid, but <2h remaining -> refused.
	htlcExp = now + 300
	initSw := mkSendSwap(RoleInitiator, true, "10")
	plan = &walletBlockPlan{Action: "unlock", Block: newWalletBlock(69, f03Mine)}
	if err := planUnlock(t.Context(), m, initSw, f03Mine, false, plan); err == nil ||
		!strings.Contains(err.Error(), "expires in") {
		t.Fatalf("initiator unlock with 5m left was not refused on MinRemaining: %v", err)
	}
	if plan.Block.Data != "" {
		t.Fatal("initiator refusal still packed preimage into block data")
	}
	// 4d. Stored Verified=true, >2h left, but expires AFTER initiator's BTC locktime (ordering violation) -> refused.
	htlcExp = lockFuture + 3*3600
	plan = &walletBlockPlan{Action: "unlock", Block: newWalletBlock(69, f03Mine)}
	if err := planUnlock(t.Context(), m, initSw, f03Mine, false, plan); err == nil ||
		!strings.Contains(err.Error(), "later than") {
		t.Fatalf("initiator unlock breaking leg ordering was not refused: %v", err)
	}

	// 5. Participant unlock exact expiry boundary and mandatory validity checks.
	// 5a. Exact expiry boundary: ExpirationTime == now is refused; now + 1 is allowed.
	htlcExp = now
	plan = &walletBlockPlan{Action: "unlock", Block: newWalletBlock(69, f03Mine)}
	if err := planUnlock(t.Context(), m, part, f03Mine, false, plan); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("HTLC expiring at exactly now was not refused for participant: %v", err)
	}
	htlcExp = now + 1
	plan = &walletBlockPlan{Action: "unlock", Block: newWalletBlock(69, f03Mine)}
	if err := planUnlock(t.Context(), m, part, f03Mine, false, plan); err != nil {
		t.Fatalf("HTLC with 1s left was refused for participant: %v", err)
	}

	// 5b. Node returns a different HTLC ID -> refused.
	htlcExp = now + 300
	htlcRespID = wrongID
	plan = &walletBlockPlan{Action: "unlock", Block: newWalletBlock(69, f03Mine)}
	if err := planUnlock(t.Context(), m, part, f03Mine, false, plan); err == nil || !strings.Contains(err.Error(), "answered with HTLC") {
		t.Fatalf("mismatched HTLC ID from node was not refused for participant: %v", err)
	}
	htlcRespID = htlcID

	// 5c. Stored SecretHash mismatches Secret -> refused.
	badHashPart := mkSendSwap(RoleParticipant, false, "10")
	badHashPart.SecretHash = bytes.Repeat([]byte{0x99}, 32)
	plan = &walletBlockPlan{Action: "unlock", Block: newWalletBlock(69, f03Mine)}
	if err := planUnlock(t.Context(), m, badHashPart, f03Mine, false, plan); err == nil || !strings.Contains(err.Error(), "secret hash") {
		t.Fatalf("mismatched SecretHash was not refused for participant: %v", err)
	}

	// 5d. Wrong recipient, wrong hashlock, wrong hashType, too-small keyMaxSize -> all refused.
	htlcRecipient = f03Attacker
	plan = &walletBlockPlan{Action: "unlock", Block: newWalletBlock(69, f03Mine)}
	if err := planUnlock(t.Context(), m, part, f03Mine, false, plan); err == nil || !strings.Contains(err.Error(), "not your address") {
		t.Fatalf("wrong-recipient HTLC was not refused for participant: %v", err)
	}

	htlcRecipient = f03Mine
	htlcHashLock = bytes.Repeat([]byte{0xee}, 32)
	plan = &walletBlockPlan{Action: "unlock", Block: newWalletBlock(69, f03Mine)}
	if err := planUnlock(t.Context(), m, part, f03Mine, false, plan); err == nil || !strings.Contains(err.Error(), "hashlock") {
		t.Fatalf("wrong-hashlock HTLC was not refused for participant: %v", err)
	}

	htlcHashLock = hash
	htlcHashType = 0
	plan = &walletBlockPlan{Action: "unlock", Block: newWalletBlock(69, f03Mine)}
	if err := planUnlock(t.Context(), m, part, f03Mine, false, plan); err == nil || !strings.Contains(err.Error(), "hashType") {
		t.Fatalf("wrong-hashType HTLC was not refused for participant: %v", err)
	}

	htlcHashType = znn.HashTypeSHA256
	htlcKeyMaxSize = 16
	plan = &walletBlockPlan{Action: "unlock", Block: newWalletBlock(69, f03Mine)}
	if err := planUnlock(t.Context(), m, part, f03Mine, false, plan); err == nil || !strings.Contains(err.Error(), "keyMaxSize") {
		t.Fatalf("too-small keyMaxSize HTLC was not refused for participant: %v", err)
	}
}

// Regression test for the decoy-HTLC redirect attack: once the real HTLC has
// passed verification, a peer sending a dust decoy HTLC with the same hashlock
// must NOT overwrite sw.Zenon.HtlcID — even if re-verifying the real HTLC with
// under 2 hours left has cleared Verified, and even on a pre-upgrade record
// loaded without VerifiedHtlcID populated.
func TestDecoyHtlcCannotOverwritePreviouslyVerifiedHtlc(t *testing.T) {
	secret, hash, _ := NewSecret()
	const realID = "1111111111111111111111111111111111111111111111111111111111111111"
	const decoyID = "2222222222222222222222222222222222222222222222222222222222222222"
	now := time.Now().Unix()
	lockFuture := now + 24*3600
	realExp := lockFuture + 4*3600

	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     any               `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		reply := func(res any) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": res})
		}
		switch req.Method {
		case "embedded.htlc.getById":
			var id string
			if len(req.Params) > 0 {
				_ = json.Unmarshal(req.Params[0], &id)
			}
			if id == realID {
				reply(map[string]any{
					"id": realID, "timeLocked": f03Attacker, "hashLocked": f03Mine,
					"tokenStandard": znn.ZnnTokenStandard, "amount": "1000000000",
					"expirationTime": realExp, "hashType": znn.HashTypeSHA256,
					"keyMaxSize": 32, "hashLock": base64.StdEncoding.EncodeToString(hash),
				})
				return
			}
			// Decoy HTLC: same hashlock and payee, 1 base unit.
			reply(map[string]any{
				"id": decoyID, "timeLocked": f03Attacker, "hashLocked": f03Mine,
				"tokenStandard": znn.ZnnTokenStandard, "amount": "1",
				"expirationTime": realExp, "hashType": znn.HashTypeSHA256,
				"keyMaxSize": 32, "hashLock": base64.StdEncoding.EncodeToString(hash),
			})
		case "ledger.getFrontierMomentum":
			reply(map[string]any{"timestamp": now, "height": 100})
		case "embedded.token.getByZts":
			reply(map[string]any{"tokenStandard": znn.ZnnTokenStandard, "decimals": 8, "symbol": "ZNN"})
		default:
			reply(nil)
		}
	}))
	t.Cleanup(node.Close)

	store := NewStore(NewMemStorage())
	m := &Manager{Store: store, Znn: znn.New(node.URL), Network: "regtest"}
	myKey, peerKey := mustKey(t), mustKey(t)
	contract, _ := BuildContract(myKey.PKH, peerKey.PKH, lockFuture, hash)

	sw := &Swap{
		ID: "deca000000000001", Network: "regtest", Role: RoleParticipant, Leg: LegSend,
		State: StateFunded, Key: myKey, CounterpartyPKH: peerKey.PKH,
		Secret: secret, SecretHash: hash, AmountSats: 400_000,
		LockTime: lockFuture, Contract: contract,
		Zenon: ZenonLeg{
			SelfAddress: f03Mine, PeerAddress: f03Attacker,
			TokenStandard: znn.ZnnTokenStandard, AmountDisplay: "10",
		},
	}
	if err := store.Save(sw); err != nil {
		t.Fatalf("Save: %v", err)
	}

	// 1. Verify the real HTLC -> passes, records VerifiedHtlcID.
	got, _, err := m.VerifyZenon(t.Context(), sw.ID, realID)
	if err != nil || !got.Zenon.Verified || got.Zenon.VerifiedHtlcID != realID {
		t.Fatalf("real HTLC did not verify cleanly: err=%v verified=%v verifiedId=%q",
			err, got.Zenon.Verified, got.Zenon.VerifiedHtlcID)
	}

	// 2. Attacker sends decoy HTLC while real one is verified -> MUST NOT overwrite.
	got, _, err = m.VerifyZenon(t.Context(), sw.ID, decoyID)
	if err == nil {
		t.Fatal("decoy HTLC unexpectedly passed verification")
	}
	if got.Zenon.HtlcID != realID || !got.Zenon.Verified {
		t.Fatalf("decoy overwrote verified HTLC: id=%q verified=%v", got.Zenon.HtlcID, got.Zenon.Verified)
	}

	// 3. Time advances so the real HTLC has <2h left; re-verifying realID clears Verified,
	// but VerifiedHtlcID must remain realID so a subsequent decoy STILL cannot replace it.
	realExp = now + 300
	got, _, err = m.VerifyZenon(t.Context(), sw.ID, realID)
	if err == nil || got.Zenon.Verified {
		t.Fatalf("re-verifying realID with 5m left should clear Verified: err=%v verified=%v", err, got.Zenon.Verified)
	}
	if got.Zenon.VerifiedHtlcID != realID {
		t.Fatalf("VerifiedHtlcID was lost on <2h re-verify: got %q", got.Zenon.VerifiedHtlcID)
	}
	got, _, err = m.VerifyZenon(t.Context(), sw.ID, decoyID)
	if err == nil {
		t.Fatal("decoy HTLC unexpectedly passed verification after <2h re-verify")
	}
	if got.Zenon.HtlcID != realID {
		t.Fatalf("decoy overwrote real HTLC after <2h cleared Verified: got %q", got.Zenon.HtlcID)
	}

	// 4. Pre-upgrade record loaded with Verified=true and VerifiedHtlcID="" gets backfilled on Load.
	legacy := &Swap{
		ID: "deca000000000002", Network: "regtest", Role: RoleParticipant, Leg: LegSend,
		State: StateFunded, Key: myKey, CounterpartyPKH: peerKey.PKH,
		Secret: secret, SecretHash: hash, AmountSats: 400_000,
		LockTime: lockFuture, Contract: contract,
		Zenon: ZenonLeg{
			SelfAddress: f03Mine, PeerAddress: f03Attacker,
			TokenStandard: znn.ZnnTokenStandard, AmountDisplay: "10",
			HtlcID: realID, Verified: true, // VerifiedHtlcID intentionally omitted
		},
	}
	if err := store.Save(legacy); err != nil {
		t.Fatalf("Save legacy: %v", err)
	}
	loaded, err := store.Load(legacy.ID)
	if err != nil {
		t.Fatalf("Load legacy: %v", err)
	}
	if loaded.Zenon.VerifiedHtlcID != realID {
		t.Fatalf("expected VerifiedHtlcID backfill on Load, got %q", loaded.Zenon.VerifiedHtlcID)
	}
	got, _, _ = m.VerifyZenon(t.Context(), legacy.ID, decoyID)
	if got.Zenon.HtlcID != realID {
		t.Fatalf("decoy overwrote pre-upgrade verified HTLC: got %q", got.Zenon.HtlcID)
	}
}

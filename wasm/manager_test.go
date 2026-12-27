package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	"github.com/zenon/ferry-web/wasm/chain"
	"github.com/zenon/ferry-web/wasm/znn"
)

// stubBackend answers from fixtures, so the manager's chain-facing decisions can
// be exercised without a node. The point is not to re-test the Esplora client;
// it is to pin what happens when the answers are WRONG, which is the case a live
// backend cannot be asked to produce.
type stubBackend struct {
	utxos         []chain.UTXO
	onUTXOs       func()
	addrTxs       []chain.Tx
	addrTxsErr    error
	outspend      chain.Outspend
	outspendByOut map[string]chain.Outspend
	rawTx         map[string]string
	feeRate       float64
	feeRateErr    error
	broadcastErr  error
	// txStatus answers TxStatus per txid. Absent means the transaction is known
	// but unconfirmed, which is the state a freshly broadcast funding is in and
	// the one the depth tracking has to handle without inventing a height.
	txStatus map[string]chain.Status
	// broadcasts counts what reached the network. A refusal that is only a
	// refusal in the error message, after the transaction has gone out, is the
	// failure this exists to catch.
	broadcasts int
}

func (s *stubBackend) TipHeight(context.Context) (int64, error) { return 100, nil }

func (s *stubBackend) AddressUTXOs(context.Context, string) ([]chain.UTXO, error) {
	if s.onUTXOs != nil {
		s.onUTXOs()
	}
	return s.utxos, nil
}

func (s *stubBackend) AddressTxs(context.Context, string) ([]chain.Tx, error) {
	if s.addrTxsErr != nil {
		return nil, s.addrTxsErr
	}
	return s.addrTxs, nil
}

func (s *stubBackend) TxStatus(_ context.Context, txid string) (chain.Status, error) {
	return s.txStatus[txid], nil
}

func (s *stubBackend) RawTx(_ context.Context, txid string) (string, error) {
	if raw, ok := s.rawTx[txid]; ok {
		return raw, nil
	}
	return "", errors.New("no such transaction")
}

func (s *stubBackend) OutspendOf(_ context.Context, txid string, vout uint32) (*chain.Outspend, error) {
	if s.outspendByOut != nil {
		if os, ok := s.outspendByOut[fmt.Sprintf("%s:%d", txid, vout)]; ok {
			return &os, nil
		}
	}
	os := s.outspend
	return &os, nil
}

func (s *stubBackend) FeeRate(context.Context, int) (float64, error) {
	if s.feeRateErr != nil {
		return 0, s.feeRateErr
	}
	return s.feeRate, nil
}

// BlockHashAt answers deterministically from the height, which is all the
// chain-agreement checks need from a stub: two stubs at the same height agree,
// and two at different heights do not.
func (s *stubBackend) BlockHashAt(_ context.Context, height int64) (string, error) {
	return fmt.Sprintf("%064x", height), nil
}

func (s *stubBackend) Broadcast(_ context.Context, raw string) (string, error) {
	s.broadcasts++
	if s.broadcastErr != nil {
		return "", s.broadcastErr
	}
	tx, err := DecodeRawTx(raw)
	if err != nil {
		return "", err
	}
	return tx.TxHash().String(), nil
}

func (s *stubBackend) Name() string { return "stub" }

func newManager(t *testing.T, backend chain.Backend) *Manager {
	t.Helper()
	return &Manager{Store: NewStore(NewMemStorage()), Chain: backend, Network: "regtest"}
}

// Both branches of the contract pay the destination address and there is no
// other. Without one the refund cannot be pre-signed when funding appears, and
// neither Redeem nor Refund can build anything -- a swap that can be funded and
// then not spent, discovered only after the money is already in the contract.
func TestCreateRequiresADestination(t *testing.T) {
	m := newManager(t, &stubBackend{feeRate: 2})
	base := CreateParams{Role: RoleInitiator, Leg: LegSend, AmountSats: 400_000}

	if _, err := m.Create(base); err == nil {
		t.Fatal("created a swap with nowhere to pay")
	}
	blank := base
	blank.DestAddr = "   "
	if _, err := m.Create(blank); err == nil {
		t.Fatal("accepted whitespace as a destination")
	}

	ok := base
	ok.DestAddr = regtestDest
	sw, err := m.Create(ok)
	if err != nil {
		t.Fatalf("rejected a well-formed swap: %v", err)
	}
	// An agreed amount needs a token to be an amount OF: with no token standard
	// there are no decimals to convert it with and nothing to compare the HTLC's
	// own token against, so verification would have to refuse it.
	if sw.Zenon.TokenStandard != znn.ZnnTokenStandard {
		t.Errorf("token standard is %q, want the ZNN default %q",
			sw.Zenon.TokenStandard, znn.ZnnTokenStandard)
	}
}

// The bug this test is here for: a Bitcoin address pasted into a Zenon address
// field, or a Zenon address pasted into the token field, used to be accepted
// verbatim — trimmed and stored, nothing more — because nothing between the
// form and the record ever asked whether the string was the kind of thing the
// field wanted. A swap built on one sits there looking normal until the Zenon
// leg is verified against a payee that was never a real address at all.
func TestCreateValidatesZenonFields(t *testing.T) {
	const validAddr = "z1qqvwzz2xq7q5gwk6uhcddgrpxlfcyzc8rsu82s"
	const btcAddr = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"

	m := newManager(t, &stubBackend{feeRate: 2})
	base := CreateParams{
		Role: RoleInitiator, Leg: LegSend, AmountSats: 400_000, DestAddr: regtestDest,
	}

	selfBad := base
	selfBad.ZenonSelfAddress = btcAddr
	if _, err := m.Create(selfBad); err == nil {
		t.Error("accepted a Bitcoin address in the Zenon self-address field")
	}

	peerBad := base
	peerBad.ZenonPeerAddress = btcAddr
	if _, err := m.Create(peerBad); err == nil {
		t.Error("accepted a Bitcoin address in the Zenon peer-address field")
	}

	// A Zenon address is a plausible paste into the token field too — both are
	// bech32 and both start with "z" — and a length check alone would not catch
	// it if the two byte lengths happened to coincide, which is why the prefix
	// is checked and not just the size.
	tokenBad := base
	tokenBad.ZenonToken = validAddr
	if _, err := m.Create(tokenBad); err == nil {
		t.Error("accepted a Zenon ADDRESS in the Zenon TOKEN field")
	}

	tokenGarbage := base
	tokenGarbage.ZenonToken = btcAddr
	if _, err := m.Create(tokenGarbage); err == nil {
		t.Error("accepted a Bitcoin address in the Zenon token field")
	}

	// Valid values, and blank, must still both work: the fields are optional,
	// not merely tolerant of garbage.
	ok := base
	ok.ZenonSelfAddress = validAddr
	ok.ZenonPeerAddress = validAddr
	ok.ZenonToken = znn.ZnnTokenStandard
	if _, err := m.Create(ok); err != nil {
		t.Errorf("rejected well-formed Zenon fields: %v", err)
	}
	if _, err := m.Create(base); err != nil {
		t.Errorf("rejected blank Zenon fields, which are optional: %v", err)
	}
}

// The backend names a transaction as the spender of the contract output. A wrong
// answer must not decide the swap's state: doing so files a live swap away as
// settled, takes it off the active list, and stops Refresh looking for the real
// spend.
func TestRefreshIgnoresASpendThatIsNotOurs(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	refundKey, redeemKey := mustKey(t), mustKey(t)
	secret, hash, _ := NewSecret()
	contract, err := BuildContract(refundKey.PKH, redeemKey.PKH,
		time.Now().Add(48*time.Hour).Unix(), hash)
	if err != nil {
		t.Fatalf("BuildContract: %v", err)
	}
	addr, err := ContractAddress(contract, params)
	if err != nil {
		t.Fatalf("ContractAddress: %v", err)
	}

	funding := FundingOutput{
		TxID:  "5ae77294d1bd1dea7fce8b235ae89b80585424aeaa907f181282db9ed9b9fd0a",
		Vout:  0,
		Value: 400_000,
	}
	// A redeem of a DIFFERENT outpoint, carrying a valid preimage for this
	// swap's hash. It is the strongest form of the wrong answer: the preimage
	// extraction succeeds, so only the outpoint check can catch it.
	elsewhere := FundingOutput{
		TxID:  "1111111111111111111111111111111111111111111111111111111111111111",
		Vout:  0,
		Value: 400_000,
	}
	other, err := BuildRedeem(contract, elsewhere, redeemKey, secret, regtestDest, 2.0, params)
	if err != nil {
		t.Fatalf("BuildRedeem: %v", err)
	}

	m := newManager(t, &stubBackend{
		feeRate:  2,
		outspend: chain.Outspend{Spent: true, TxID: other.TxID},
		rawTx:    map[string]string{other.TxID: other.RawHex},
	})
	sw := &Swap{
		ID: "0011223344556677", Network: "regtest", Role: RoleParticipant, Leg: LegReceive,
		State: StateFunded, Key: redeemKey, SecretHash: hash, AmountSats: 400_000,
		Contract: contract, ContractAddr: addr.String(), DestAddr: regtestDest,
		Funding: &funding, LockTime: time.Now().Add(48 * time.Hour).Unix(),
	}
	if err := m.Store.Save(sw); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := m.Refresh(context.Background(), sw.ID)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if got.State == StateRedeemed || got.State == StateRefunded {
		t.Errorf("state is %q: a transaction that does not spend our output decided the swap",
			got.State)
	}
	if len(got.Secret) != 0 {
		t.Errorf("learned a secret from a transaction that does not spend our output: %s",
			hex.EncodeToString(got.Secret))
	}
	var complained bool
	for _, ev := range got.Events {
		if strings.Contains(ev.Message, "does not spend it") {
			complained = true
		}
	}
	if !complained {
		t.Error("ignored the bad answer silently; the event log should say what was refused")
	}
}

// The same path with the RIGHT transaction still has to work, or the check above
// is just breakage.
func TestRefreshLearnsTheSecretFromOurOwnOutpoint(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	refundKey, redeemKey := mustKey(t), mustKey(t)
	secret, hash, _ := NewSecret()
	contract, err := BuildContract(refundKey.PKH, redeemKey.PKH,
		time.Now().Add(48*time.Hour).Unix(), hash)
	if err != nil {
		t.Fatalf("BuildContract: %v", err)
	}
	addr, err := ContractAddress(contract, params)
	if err != nil {
		t.Fatalf("ContractAddress: %v", err)
	}

	funding := FundingOutput{
		TxID:  "5ae77294d1bd1dea7fce8b235ae89b80585424aeaa907f181282db9ed9b9fd0a",
		Vout:  0,
		Value: 400_000,
	}
	spend, err := BuildRedeem(contract, funding, redeemKey, secret, regtestDest, 2.0, params)
	if err != nil {
		t.Fatalf("BuildRedeem: %v", err)
	}

	m := newManager(t, &stubBackend{
		feeRate:  2,
		outspend: chain.Outspend{Spent: true, TxID: spend.TxID},
		rawTx:    map[string]string{spend.TxID: spend.RawHex},
	})
	sw := &Swap{
		ID: "0011223344556678", Network: "regtest", Role: RoleParticipant, Leg: LegSend,
		State: StateFunded, Key: refundKey, SecretHash: hash, AmountSats: 400_000,
		Contract: contract, ContractAddr: addr.String(), DestAddr: regtestDest,
		Funding: &funding, LockTime: time.Now().Add(48 * time.Hour).Unix(),
	}
	if err := m.Store.Save(sw); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := m.Refresh(context.Background(), sw.ID)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if got.State != StateRedeemed {
		t.Errorf("state is %q, want %q", got.State, StateRedeemed)
	}
	if hex.EncodeToString(got.Secret) != hex.EncodeToString(secret) {
		t.Errorf("secret is %x, want %x", got.Secret, secret)
	}
}

// unlockingNode serves one settled htlc.Unlock on the payee's own chain: a send
// to the HTLC contract whose data carries the preimage among the ABI padding,
// which is the shape FindPreimage recognises.
func unlockingNode(t *testing.T, payee string, preimage []byte) *znn.Client {
	t.Helper()
	data := []byte{0xd3, 0x37, 0x91, 0xd3} // the Unlock method id
	data = append(data, make([]byte, 32)...)
	data = append(data, make([]byte, 32)...)
	data = append(data, preimage...)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		result := any(nil)
		if req.Method == "ledger.getAccountBlocksByPage" {
			result = map[string]any{"count": 1, "more": false, "list": []map[string]any{{
				"hash":      strings.Repeat("ab", 32),
				"address":   payee,
				"toAddress": znn.HtlcContractAddress,
				"blockType": 2,
				"data":      base64.StdEncoding.EncodeToString(data),
			}}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}))
	t.Cleanup(srv.Close)
	return znn.New(srv.URL)
}

// The unlock is the one move in a swap that leaves nothing to ask about
// afterwards: it DELETES the entry, so a collected leg and an id that was never
// there answer identically. The side that published it has UnlockHash to go on.
// The side that CREATED the HTLC has only what it saw, and the only thing it
// ever sees is the transaction the preimage was pulled out of -- so if that is
// not written down as it goes past, that side's card can never say the leg was
// collected at all.
func TestRefreshRecordsTheCounterpartysUnlock(t *testing.T) {
	const payee = "z1qqvwzz2xq7q5gwk6uhcddgrpxlfcyzc8rsu82s"
	params := &chaincfg.RegressionNetParams
	refundKey, redeemKey := mustKey(t), mustKey(t)
	secret, hash, _ := NewSecret()
	contract, err := BuildContract(refundKey.PKH, redeemKey.PKH,
		time.Now().Add(48*time.Hour).Unix(), hash)
	if err != nil {
		t.Fatalf("BuildContract: %v", err)
	}
	addr, err := ContractAddress(contract, params)
	if err != nil {
		t.Fatalf("ContractAddress: %v", err)
	}

	m := newManager(t, &stubBackend{feeRate: 2})
	m.Znn = unlockingNode(t, payee, secret)

	// The one shape whose preimage arrives on Zenon: the participant created the
	// Zenon HTLC, so the counterparty's unlock of it is where the secret appears.
	sw := &Swap{
		ID: "0011223344556679", Network: "regtest", Role: RoleParticipant, Leg: LegReceive,
		State: StateFunded, Key: redeemKey, SecretHash: hash, AmountSats: 400_000,
		Contract: contract, ContractAddr: addr.String(), DestAddr: regtestDest,
		LockTime: time.Now().Add(48 * time.Hour).Unix(),
		Zenon:    ZenonLeg{HtlcID: strings.Repeat("9f", 32), PeerAddress: payee, Verified: true},
	}
	if err := m.Store.Save(sw); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := m.Refresh(context.Background(), sw.ID)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if hex.EncodeToString(got.Secret) != hex.EncodeToString(secret) {
		t.Fatalf("secret is %x, want %x", got.Secret, secret)
	}
	if !got.Zenon.UnlockSeen {
		t.Error("the unlock that published the preimage was not recorded, so this side has no " +
			"way to say the Zenon leg was collected")
	}
}

// ...and it is never inferred from merely holding the preimage. SetSecret takes
// one pasted in by hand, which hashes just as correctly as one read off a block
// and proves nothing whatever about any chain. A badge saying the leg was
// unlocked would then be the card's only claim that nothing checked.
func TestSetSecretDoesNotClaimAnUnlockWasSeen(t *testing.T) {
	m := newManager(t, &stubBackend{feeRate: 2})
	secret, hash, _ := NewSecret()
	sw := &Swap{
		ID: "001122334455667a", Network: "regtest", Role: RoleParticipant, Leg: LegReceive,
		State: StateFunded, SecretHash: hash, AmountSats: 400_000,
		LockTime: time.Now().Add(48 * time.Hour).Unix(),
	}
	if err := m.Store.Save(sw); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := m.SetSecret(sw.ID, hex.EncodeToString(secret))
	if err != nil {
		t.Fatalf("SetSecret: %v", err)
	}
	if got.Zenon.UnlockSeen {
		t.Error("a preimage pasted in by hand was recorded as an unlock observed on the chain")
	}
}

// A funded swap with no destination cannot pre-sign its refund. That is exactly
// the case where saying nothing leaves the user with a recovery file that
// quietly has no transaction in it, so the note is part of the behaviour.
func TestRefreshSaysWhyTheRefundWasNotPreSigned(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	refundKey, redeemKey := mustKey(t), mustKey(t)
	_, hash, _ := NewSecret()
	contract, err := BuildContract(refundKey.PKH, redeemKey.PKH,
		time.Now().Add(48*time.Hour).Unix(), hash)
	if err != nil {
		t.Fatalf("BuildContract: %v", err)
	}
	addr, err := ContractAddress(contract, params)
	if err != nil {
		t.Fatalf("ContractAddress: %v", err)
	}

	m := newManager(t, &stubBackend{
		feeRate: 2,
		utxos: []chain.UTXO{{
			TxID:  "5ae77294d1bd1dea7fce8b235ae89b80585424aeaa907f181282db9ed9b9fd0a",
			Vout:  0,
			Value: 400_000,
		}},
	})
	// DestAddr empty: Create refuses this now, but a record restored from an
	// older backup can still look like it.
	sw := &Swap{
		ID: "0011223344556679", Network: "regtest", Role: RoleInitiator, Leg: LegSend,
		State: StateAwaitingFunding, Key: refundKey, SecretHash: hash, AmountSats: 400_000,
		Contract: contract, ContractAddr: addr.String(),
		LockTime: time.Now().Add(48 * time.Hour).Unix(),
	}
	if err := m.Store.Save(sw); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := m.Refresh(context.Background(), sw.ID)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if got.RefundTx != nil {
		t.Fatal("pre-signed a refund with no destination to pay")
	}
	var warned int
	for _, ev := range got.Events {
		if ev.Message == noDestNote {
			warned++
		}
	}
	if warned != 1 {
		t.Errorf("the missing-destination warning appears %d times, want exactly 1", warned)
	}
	// Refresh runs on every poll, so the note must not accumulate.
	got, err = m.Refresh(context.Background(), sw.ID)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	warned = 0
	for _, ev := range got.Events {
		if ev.Message == noDestNote {
			warned++
		}
	}
	if warned != 1 {
		t.Errorf("after a second refresh the warning appears %d times, want 1", warned)
	}
}

// A fee rate that overflows the fee arithmetic is refused as input rather than
// relied on to fail somewhere downstream.
func TestBuildRefusesAbsurdFeeRates(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	refundKey, redeemKey := mustKey(t), mustKey(t)
	_, hash, _ := NewSecret()
	contract, err := BuildContract(refundKey.PKH, redeemKey.PKH,
		time.Now().Add(48*time.Hour).Unix(), hash)
	if err != nil {
		t.Fatalf("BuildContract: %v", err)
	}
	funding := FundingOutput{
		TxID:  "5ae77294d1bd1dea7fce8b235ae89b80585424aeaa907f181282db9ed9b9fd0a",
		Value: 400_000,
	}
	for _, rate := range []float64{0, -1, 1e30, maxFeeRate + 1} {
		if _, err := BuildRefund(contract, funding, refundKey, regtestDest, rate, params); err == nil {
			t.Errorf("signed at a fee rate of %g sat/vB", rate)
		}
	}
}

// fundedSwap is a send-leg swap whose contract is real, for the funding tests
// below. They care about the bookkeeping around a payment, not about the
// script, so the contract only has to be one the address can be derived from.
func fundedSwap(t *testing.T) *Swap {
	t.Helper()
	refundKey, redeemKey := mustKey(t), mustKey(t)
	_, hash, _ := NewSecret()
	lock := time.Now().Add(48 * time.Hour).Unix()
	contract, err := BuildContract(refundKey.PKH, redeemKey.PKH, lock, hash)
	if err != nil {
		t.Fatalf("BuildContract: %v", err)
	}
	addr, err := ContractAddress(contract, &chaincfg.RegressionNetParams)
	if err != nil {
		t.Fatalf("ContractAddress: %v", err)
	}
	return &Swap{
		ID: "aabbccddeeff0011", Network: "regtest", Role: RoleInitiator, Leg: LegSend,
		State: StateAwaitingFunding, Key: refundKey, SecretHash: hash, AmountSats: 400_000,
		Contract: contract, ContractAddr: addr.String(), DestAddr: regtestDest, LockTime: lock,
	}
}

// A payment that is on chain but not yet in a block is zero confirmations, and
// one in the tip block is one. Getting that off by one is how a card tells
// somebody their funding is settled the instant it is mined.
func TestRefreshCountsFundingConfirmations(t *testing.T) {
	sw := fundedSwap(t)
	txid := "5ae77294d1bd1dea7fce8b235ae89b80585424aeaa907f181282db9ed9b9fd0a"
	backend := &stubBackend{
		feeRate: 2,
		utxos:   []chain.UTXO{{TxID: txid, Vout: 0, Value: 400_000}},
	}
	m := newManager(t, backend)
	if err := m.Store.Save(sw); err != nil {
		t.Fatalf("Save: %v", err)
	}

	// In the mempool: seen, but nothing on top of it.
	got, err := m.Refresh(context.Background(), sw.ID)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if got.Funding == nil {
		t.Fatal("the funding was not adopted")
	}
	if got.Funding.Confirmed || got.Funding.Confirmations != 0 {
		t.Errorf("an unmined funding reads confirmed=%v depth=%d, want false and 0",
			got.Funding.Confirmed, got.Funding.Confirmations)
	}

	// Mined into the tip. The stub's tip is 100, so that is one confirmation.
	backend.txStatus = map[string]chain.Status{
		txid: {Confirmed: true, BlockHeight: 100},
	}
	got, err = m.Refresh(context.Background(), sw.ID)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if !got.Funding.Confirmed || got.Funding.Confirmations != 1 {
		t.Errorf("a funding in the tip block reads confirmed=%v depth=%d, want true and 1",
			got.Funding.Confirmed, got.Funding.Confirmations)
	}

	// Deeper than this app counts. The number is pinned rather than left to run.
	backend.txStatus[txid] = chain.Status{Confirmed: true, BlockHeight: 10}
	got, err = m.Refresh(context.Background(), sw.ID)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if got.Funding.Confirmations != confirmationsTracked {
		t.Errorf("a funding 91 blocks deep reads %d, want it pinned at %d",
			got.Funding.Confirmations, confirmationsTracked)
	}
}

// A reorg that takes the funding's block away has to take its depth with it.
// Leaving a stale count behind is the one failure that matters here: it says
// "settled" about a payment that has stopped existing.
func TestRefreshForgetsDepthWhenAFundingIsUnmined(t *testing.T) {
	sw := fundedSwap(t)
	txid := "5ae77294d1bd1dea7fce8b235ae89b80585424aeaa907f181282db9ed9b9fd0a"
	sw.State = StateFunded
	sw.Funding = &FundingOutput{
		TxID: txid, Vout: 0, Value: 400_000,
		Confirmed: true, BlockHeight: 98, Confirmations: 3,
	}
	m := newManager(t, &stubBackend{feeRate: 2})
	if err := m.Store.Save(sw); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := m.Refresh(context.Background(), sw.ID)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if got.Funding.Confirmed || got.Funding.Confirmations != 0 {
		t.Errorf("after the block went away the funding still reads confirmed=%v depth=%d",
			got.Funding.Confirmed, got.Funding.Confirmations)
	}
}

// The broadcast note is what stops a contract being paid twice while the first
// payment is still on its way to a mempool. It must record only what it was
// told, and must not be mistakable for funding.
func TestRecordFundingBroadcast(t *testing.T) {
	sw := fundedSwap(t)
	m := newManager(t, &stubBackend{feeRate: 2})
	if err := m.Store.Save(sw); err != nil {
		t.Fatalf("Save: %v", err)
	}
	txid := "5ae77294d1bd1dea7fce8b235ae89b80585424aeaa907f181282db9ed9b9fd0a"

	if _, err := m.RecordFundingBroadcast(sw.ID, "not-a-txid"); err == nil {
		t.Error("accepted something that is not a transaction id")
	}

	got, err := m.RecordFundingBroadcast(sw.ID, txid)
	if err != nil {
		t.Fatalf("RecordFundingBroadcast: %v", err)
	}
	if got.FundingBroadcast == nil || got.FundingBroadcast.TxID != txid {
		t.Fatalf("the broadcast was not recorded: %+v", got.FundingBroadcast)
	}
	if got.Funding != nil || got.State == StateFunded {
		t.Error("a broadcast marked the contract funded; only Refresh may decide that")
	}

	// Reported twice for the same send, which is what a retried call looks like.
	before := len(got.Events)
	got, err = m.RecordFundingBroadcast(sw.ID, txid)
	if err != nil {
		t.Fatalf("RecordFundingBroadcast twice: %v", err)
	}
	if len(got.Events) != before {
		t.Error("the same broadcast reported twice wrote a second event")
	}

	// The receiving side does not fund anything, so it cannot have broadcast one.
	recv := fundedSwap(t)
	recv.ID = "1122334455667788"
	recv.Leg = LegReceive
	if err := m.Store.Save(recv); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if _, err := m.RecordFundingBroadcast(recv.ID, txid); err == nil {
		t.Error("the receiving side was allowed to record a funding broadcast")
	}
}

// A verdict that repeats the last one is not a new event.
//
// Verification used to happen only when somebody pressed a button, so writing a
// line every time it ran was the same as writing one per answer. It is not any
// more: a leg awaiting confirmation is re-read on a timer, and an id arriving
// over a session is verified on arrival however many times the counterparty
// sends it. Each of those appending another identical line would leave a swap
// that waited overnight with an event log made almost entirely of one sentence,
// stored in a browser, and no easier to read for any of it.
func TestVerifyZenonLogsAVerdictOnceUntilItChanges(t *testing.T) {
	// A node holding an entry that is not this swap's: the hashlock is somebody
	// else's, so verification refuses it. The refusal is the point — it is the
	// branch a user would re-run most, hoping for a different answer.
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		if req.Method != "embedded.htlc.getById" {
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": nil})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": req.ID,
			"result": map[string]any{
				"id":             strings.Repeat("9f", 32),
				"hashLocked":     "z1qqvwzz2xq7q5gwk6uhcddgrpxlfcyzc8rsu82s",
				"tokenStandard":  "zts1znnxxxxxxxxxxxxx9z4ulx",
				"amount":         "1000000000",
				"expirationTime": time.Now().Add(24 * time.Hour).Unix(),
				"hashType":       1,
				"keyMaxSize":     32,
				"hashLock":       base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xAB}, 32)),
			},
		})
	}))
	t.Cleanup(node.Close)

	m := newManager(t, &stubBackend{feeRate: 2})
	m.Znn = znn.New(node.URL)

	_, hash, _ := NewSecret()
	sw := &Swap{
		ID: "00112233445566aa", Network: "regtest", Role: RoleInitiator, Leg: LegSend,
		State: StateAwaitingFunding, SecretHash: hash, AmountSats: 400_000,
		LockTime: time.Now().Add(48 * time.Hour).Unix(),
	}
	if err := m.Store.Save(sw); err != nil {
		t.Fatalf("Save: %v", err)
	}

	htlcID := strings.Repeat("9f", 32)
	count := func() int {
		stored, err := m.Store.Load(sw.ID)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		n := 0
		for _, ev := range stored.Events {
			if strings.Contains(ev.Message, "FAILED verification") {
				n++
			}
		}
		return n
	}

	for range 3 {
		if _, _, verr := m.VerifyZenon(context.Background(), sw.ID, htlcID); verr == nil {
			t.Fatal("an HTLC locked to somebody else's hash was accepted")
		}
	}
	if got := count(); got != 1 {
		t.Errorf("three identical refusals wrote %d log lines, want 1", got)
	}
}

// The payout address is read off the entry while the entry still exists.
//
// It is worth nothing at verification time -- the check compares hashLocked
// against the AGREED recipient, and this is the observed one, which is exactly
// the value that must never stand in for it. It is worth a great deal a moment
// later. An unlock deletes the entry, so once the preimage is public there is
// nothing left to read the payout address off; recording it while the entry can
// still be read is what lets the search for that unlock filter candidates
// instead of walking every call the HTLC contract has received.
//
// The swap here has no PeerAddress at all, which is the shape that used to
// refuse to search: nothing requires it to be filled in, and the party who
// needs the preimage is by then not on speaking terms with the party who has it.
func TestVerifyZenonRecordsTheObservedPayee(t *testing.T) {
	const paid = "z1qqvwzz2xq7q5gwk6uhcddgrpxlfcyzc8rsu82s"
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		if req.Method != "embedded.htlc.getById" {
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": nil})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": req.ID,
			"result": map[string]any{
				"id":             strings.Repeat("9f", 32),
				"hashLocked":     paid,
				"tokenStandard":  "zts1znnxxxxxxxxxxxxx9z4ulx",
				"amount":         "1000000000",
				"expirationTime": time.Now().Add(24 * time.Hour).Unix(),
				"hashType":       1,
				"keyMaxSize":     32,
				"hashLock":       base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xAB}, 32)),
			},
		})
	}))
	t.Cleanup(node.Close)

	m := newManager(t, &stubBackend{feeRate: 2})
	m.Znn = znn.New(node.URL)

	_, hash, _ := NewSecret()
	sw := &Swap{
		ID: "00112233445566dd", Network: "regtest", Role: RoleParticipant, Leg: LegReceive,
		State: StateAwaitingFunding, SecretHash: hash, AmountSats: 400_000,
		LockTime: time.Now().Add(24 * time.Hour).Unix(),
	}
	if err := m.Store.Save(sw); err != nil {
		t.Fatalf("Save: %v", err)
	}

	// It fails verification — the hashlock is not this swap's — and that is
	// beside the point. The entry was READ, and what it says is recorded either
	// way, because a rejection has to be able to name both halves of a mismatch.
	got, _, _ := m.VerifyZenon(context.Background(), sw.ID, strings.Repeat("9f", 32))
	if got == nil {
		t.Fatal("VerifyZenon returned no swap")
	}
	if got.Zenon.ObservedHashLocked != paid {
		t.Errorf("the observed payout address was not recorded: got %q, want %q",
			got.Zenon.ObservedHashLocked, paid)
	}
	// The agreed recipient is still blank. Adopting the observed one as the
	// expectation is what would make a rejected HTLC re-verify clean.
	if got.Zenon.PeerAddress != "" {
		t.Errorf("the observed address was adopted as the agreed one: %q", got.Zenon.PeerAddress)
	}
	// And it is what the preimage search will use, having nothing better.
	if got.unlockPayee() != paid {
		t.Errorf("unlockPayee() = %q, want %q", got.unlockPayee(), paid)
	}
}

// Where the Bitcoin lands is not negotiable once a swap names it.
//
// Bitcoin itself cannot enforce this: BuildContract ends in CHECKSIG against a
// pubkey hash, so whoever holds the redeem key may pay their spend anywhere.
// That makes payoutAddress the only thing standing between a committed swap and
// a spend retargeted by whatever called in -- a button, a background action, or
// a console -- which is why the rule is here rather than in the form.
func TestPayoutAddressCannotBeRedirected(t *testing.T) {
	const elsewhere = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"

	committed := &Swap{DestAddr: regtestDest}

	got, err := payoutAddress(committed, "")
	if err != nil || got != regtestDest {
		t.Errorf("asking for nothing should pay the swap's own address: got %q, %v", got, err)
	}

	got, err = payoutAddress(committed, "  "+regtestDest+"  ")
	if err != nil || got != regtestDest {
		t.Errorf("asking for the same address should be accepted: got %q, %v", got, err)
	}

	_, err = payoutAddress(committed, elsewhere)
	if err == nil {
		t.Fatal("a different destination was accepted on a swap that already names one")
	}
	// Both addresses in the message: which one it refused is the whole question
	// somebody reading this error is asking.
	if !strings.Contains(err.Error(), regtestDest) || !strings.Contains(err.Error(), elsewhere) {
		t.Errorf("the refusal should name both addresses, got: %v", err)
	}

	// A record restored from an older backup carries no address, and nothing can
	// build a spend without one. That first address is adopted, not refused.
	empty := &Swap{}
	got, err = payoutAddress(empty, regtestDest)
	if err != nil || got != regtestDest {
		t.Errorf("a record with no address should adopt the one supplied: got %q, %v", got, err)
	}
	if _, err = payoutAddress(empty, ""); err == nil {
		t.Error("a record with no address and none supplied should be refused")
	}
}

// A redeem publishes the secret, and the initiator's secret has been nowhere
// else. Against a contract holding less than was agreed, that hands the
// counterparty the full Zenon leg for a Bitcoin payment they chose to leave
// short -- so it is refused, and refused in the engine, where Auto Mode and the
// button both end up. The participant's secret is already public, so their
// redeem of the same short contract is simply collecting what is there.
func TestRedeemWillNotRevealTheSecretForAShortFunding(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	refundKey, redeemKey := mustKey(t), mustKey(t)
	secret, hash, _ := NewSecret()
	lock := time.Now().Add(48 * time.Hour).Unix()
	contract, err := BuildContract(refundKey.PKH, redeemKey.PKH, lock, hash)
	if err != nil {
		t.Fatalf("BuildContract: %v", err)
	}
	addr, err := ContractAddress(contract, params)
	if err != nil {
		t.Fatalf("ContractAddress: %v", err)
	}
	pkScript, _ := contractPkScript(contract, params)
	fullHex, txid := fundingTxPaying(t, pkScript, 400_000)
	receiving := func(id string, role Role, value int64) *Swap {
		return &Swap{
			ID: id, Network: "regtest", Role: role, Leg: LegReceive, State: StateFunded,
			Key: redeemKey, Secret: secret, SecretHash: hash, AmountSats: 400_000,
			Contract: contract, ContractAddr: addr.String(), DestAddr: regtestDest,
			LockTime: lock,
			// Bound: the binding is F05's concern and is tested there.
			Funding: &FundingOutput{TxID: txid, Vout: 0, Value: value, Confirmed: true,
				BlockHeight: 100, Confirmations: 1, PkScriptHex: hex.EncodeToString(pkScript)},
		}
	}
	backend := &stubBackend{
		feeRate: 2,
		utxos:   []chain.UTXO{{TxID: txid, Vout: 0, Value: 400_000, Status: chain.Status{Confirmed: true, BlockHeight: 100}}},
		rawTx:   map[string]string{txid: fullHex},
	}
	m := newManager(t, backend)
	save := func(sw *Swap) {
		t.Helper()
		if err := m.Store.Save(sw); err != nil {
			t.Fatalf("Save: %v", err)
		}
	}

	// The initiator, short: refused, and the refusal leaves the swap as it was.
	short := receiving("aabbccddeeff0011", RoleInitiator, 100_000)
	save(short)
	if !view(short).RedeemHeldForShortFunding {
		t.Error("the card is not told the redeem is withheld")
	}
	if _, err := m.Redeem(context.Background(), short.ID, ""); err == nil {
		t.Fatal("a short contract was redeemed with the initiator's secret")
	} else if !strings.Contains(err.Error(), "publish your secret") {
		t.Errorf("the refusal does not say what it is protecting: %v", err)
	}
	if backend.broadcasts != 0 {
		t.Errorf("the refusal broadcast %d transaction(s); the secret is out", backend.broadcasts)
	}
	got, err := m.Store.Load(short.ID)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.State != StateFunded || got.RedeemTx != nil {
		t.Errorf("the refusal changed the swap: state %q, redeemTx %v", got.State, got.RedeemTx)
	}

	// The initiator, paid in full: nothing to hold.
	full := receiving("aabbccddeeff0022", RoleInitiator, 400_000)
	save(full)
	if view(full).RedeemHeldForShortFunding {
		t.Error("a fully funded contract reads as withheld")
	}
	if got, err := m.Redeem(context.Background(), full.ID, ""); err != nil {
		t.Errorf("a fully funded contract could not be redeemed: %v", err)
	} else if got.State != StateRedeemed {
		t.Errorf("state after redeem is %q, want %q", got.State, StateRedeemed)
	}

	// The participant, short: their secret came off the counterparty's Zenon
	// unlock and is public. Whatever the contract holds is theirs to take.
	part := receiving("aabbccddeeff0033", RoleParticipant, 100_000)
	save(part)
	if view(part).RedeemHeldForShortFunding {
		t.Error("the participant's redeem of a short contract reads as withheld")
	}
	if got, err := m.Redeem(context.Background(), part.ID, ""); err != nil {
		t.Errorf("the participant could not collect a short contract: %v", err)
	} else if got.State != StateRedeemed {
		t.Errorf("state after redeem is %q, want %q", got.State, StateRedeemed)
	}
}

// The same hold, reached the way a live swap reaches it: Refresh adopts a short
// output off the chain, Redeem is refused, then a single output covering the
// amount appears, Refresh switches to it, and the redeem goes through. Two
// short outputs that only cover the amount together must NOT clear it -- the
// redeem spends one output, so their sum is not what the contract would pay.
func TestShortFundingHoldClearsOnlyForACoveringOutput(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	refundKey, redeemKey := mustKey(t), mustKey(t)
	secret, hash, _ := NewSecret()
	lock := time.Now().Add(48 * time.Hour).Unix()
	contract, err := BuildContract(refundKey.PKH, redeemKey.PKH, lock, hash)
	if err != nil {
		t.Fatalf("BuildContract: %v", err)
	}
	addr, err := ContractAddress(contract, params)
	if err != nil {
		t.Fatalf("ContractAddress: %v", err)
	}
	// Real transactions the stub can serve, so each adopted output binds to
	// the contract (F05) and the redeem is judged on the amount alone.
	pkScript, _ := contractPkScript(contract, params)
	shortHex, shortTx := fundingTxPaying(t, pkScript, 150_000)
	secondHex, secondShortTx := fundingTxPaying(t, pkScript, 300_000)
	fullHex, fullTx := fundingTxPaying(t, pkScript, 400_000)
	mined := chain.Status{Confirmed: true, BlockHeight: 100}
	backend := &stubBackend{
		feeRate:  2,
		utxos:    []chain.UTXO{{TxID: shortTx, Vout: 0, Value: 150_000, Status: mined}},
		txStatus: map[string]chain.Status{shortTx: mined, secondShortTx: mined, fullTx: mined},
		rawTx:    map[string]string{shortTx: shortHex, secondShortTx: secondHex, fullTx: fullHex},
	}
	m := newManager(t, backend)
	sw := &Swap{
		ID: "aabbccddeeff0044", Network: "regtest", Role: RoleInitiator, Leg: LegReceive,
		State: StateAwaitingFunding, Key: redeemKey, Secret: secret, SecretHash: hash,
		AmountSats: 400_000, Contract: contract, ContractAddr: addr.String(),
		DestAddr: regtestDest, LockTime: lock,
	}
	if err := m.Store.Save(sw); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := m.Refresh(context.Background(), sw.ID)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if got.Funding == nil || got.Funding.Value != 150_000 {
		t.Fatalf("the short output was not adopted: %+v", got.Funding)
	}
	if !got.RedeemHeldForShortFunding() {
		t.Fatal("a confirmed short funding does not hold the redeem")
	}
	if _, err := m.Redeem(context.Background(), sw.ID, ""); err == nil {
		t.Fatal("redeemed against a short funding adopted from the chain")
	}

	// A second short output. Together they cover the amount; neither does alone,
	// and only one is ever spent.
	backend.utxos = append(backend.utxos,
		chain.UTXO{TxID: secondShortTx, Vout: 0, Value: 300_000, Status: mined})
	got, err = m.Refresh(context.Background(), sw.ID)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if got.Funding.Value != 300_000 {
		t.Errorf("the larger short output was not preferred: %+v", got.Funding)
	}
	if !got.RedeemHeldForShortFunding() {
		t.Fatal("two short outputs were treated as covering the amount together")
	}
	if _, err := m.Redeem(context.Background(), sw.ID, ""); err == nil {
		t.Fatal("redeemed against two short outputs")
	}
	if backend.broadcasts != 0 {
		t.Fatalf("%d transaction(s) were broadcast while the redeem was held", backend.broadcasts)
	}

	// A single covering output. This is what the hold waits for.
	backend.utxos = append(backend.utxos,
		chain.UTXO{TxID: fullTx, Vout: 0, Value: 400_000, Status: mined})
	got, err = m.Refresh(context.Background(), sw.ID)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if got.Funding.TxID != fullTx {
		t.Fatalf("Refresh did not switch to the covering output: %+v", got.Funding)
	}
	if got.RedeemHeldForShortFunding() {
		t.Fatal("a covering output still holds the redeem")
	}
	got, err = m.Redeem(context.Background(), sw.ID, "")
	if err != nil {
		t.Fatalf("Redeem after a covering output: %v", err)
	}
	if got.State != StateRedeemed || backend.broadcasts != 1 {
		t.Errorf("state %q with %d broadcast(s), want redeemed with exactly one",
			got.State, backend.broadcasts)
	}
}

// fundingTxPaying is a one-output transaction paying `pkScript` `value` sat,
// as a node would serve it: its hex and its id.
func fundingTxPaying(t *testing.T, pkScript []byte, value int64) (rawHex, txid string) {
	t.Helper()
	tx := wire.NewMsgTx(txVersion)
	prev, _ := chainhash.NewHashFromStr("1111111111111111111111111111111111111111111111111111111111111111")
	tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: *prev, Index: 0}, nil, nil))
	tx.AddTxOut(wire.NewTxOut(value, pkScript))
	var buf bytes.Buffer
	if err := tx.Serialize(&buf); err != nil {
		t.Fatalf("serialize: %v", err)
	}
	return hex.EncodeToString(buf.Bytes()), tx.TxHash().String()
}

// Once anything is staked on the contract, its bytes are the swap's identity.
// A byte-identical resend -- a session retransmission, a re-sync, a second
// paste -- is answered with the swap as it is; different bytes are refused
// however well they audit, and leave contract, funding, refund and Zenon leg
// exactly as they were. Before a commitment, a re-audit still replaces.
func TestAuditFreezesTheContractOnceCommitted(t *testing.T) {
	m := newManager(t, &stubBackend{feeRate: 2})
	_, hash, _ := NewSecret()
	sw, err := m.Create(CreateParams{Role: RoleParticipant, Leg: LegReceive, AmountSats: 400_000,
		DestAddr: regtestDest, SecretHashHex: hex.EncodeToString(hash)})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	lock := time.Now().Add(48 * time.Hour).Unix()
	first, _ := BuildContract(mustKey(t).PKH, sw.Key.PKH, lock, hash)
	second, _ := BuildContract(mustKey(t).PKH, sw.Key.PKH, lock+3600, hash) // as good, and different

	// Before anything is staked, the second replaces the first.
	if _, err := m.AuditContract(sw.ID, hex.EncodeToString(first)); err != nil {
		t.Fatalf("first audit: %v", err)
	}
	got, err := m.AuditContract(sw.ID, hex.EncodeToString(second))
	if err != nil {
		t.Fatalf("a re-audit before commitment was refused: %v", err)
	}
	if !bytes.Equal(got.Contract, second) {
		t.Fatal("a re-audit before commitment did not replace the contract")
	}
	// Back to the first, then stake something on it.
	if _, err := m.AuditContract(sw.ID, hex.EncodeToString(first)); err != nil {
		t.Fatalf("audit: %v", err)
	}
	got, _ = m.Store.Load(sw.ID)
	got.Funding = &FundingOutput{TxID: "5ae77294d1bd1dea7fce8b235ae89b80585424aeaa907f181282db9ed9b9fd0a", Value: 400_000, Confirmed: true}
	got.Zenon.HtlcID = "9f"
	// Complete terms and chain binding, or the verdict is withdrawn on load
	// and the "nothing changed" comparison below has something to compare against.
	got.Zenon.PeerAddress = "z1qqvwzz2xq7q5gwk6uhcddgrpxlfcyzc8rsu82s"
	got.Zenon.AmountDisplay = "10"
	got.Zenon.Verified = true
	got.Zenon.VerifiedChainID = 69
	if err := m.Store.Save(got); err != nil {
		t.Fatalf("Save: %v", err)
	}
	before, _ := m.Store.Load(sw.ID)
	events := len(before.Events)

	// The same bytes: nothing new, nothing changed, nothing logged.
	same, err := m.AuditContract(sw.ID, hex.EncodeToString(first))
	if err != nil {
		t.Fatalf("an identical resend was refused: %v", err)
	}
	if !bytes.Equal(same.Contract, first) || len(same.Events) != events {
		t.Errorf("an identical resend changed the record: events %d -> %d", events, len(same.Events))
	}

	// Different bytes: refused, and the record is as it was.
	_, err = m.AuditContract(sw.ID, hex.EncodeToString(second))
	if err == nil {
		t.Fatal("a different contract replaced a funded one")
	}
	if !strings.Contains(err.Error(), "cannot change now") || !strings.Contains(err.Error(), "funding has been seen") {
		t.Errorf("the refusal does not say why: %v", err)
	}
	after, _ := m.Store.Load(sw.ID)
	if !bytes.Equal(after.Contract, first) || after.Funding == nil || after.Zenon.HtlcID != "9f" ||
		!after.Zenon.Verified || after.ContractAddr != before.ContractAddr || after.LockTime != before.LockTime {
		t.Errorf("a refused contract changed the record: %+v", after)
	}

	// Every kind of commitment freezes it, not only funding.
	for name, stake := range map[string]func(s *Swap){
		"a payment sent":       func(s *Swap) { s.FundingBroadcast = &FundingBroadcast{TxID: "ab"} },
		"a Zenon HTLC":         func(s *Swap) { s.Zenon.HtlcID = "9f" },
		"a pre-signed refund":  func(s *Swap) { s.RefundTx = &SpendResult{TxID: "cd"} },
		"a state past funding": func(s *Swap) { s.State = StateFunded },
	} {
		_, h, _ := NewSecret()
		fresh, err := m.Create(CreateParams{Role: RoleParticipant, Leg: LegReceive, AmountSats: 400_000,
			DestAddr: regtestDest, SecretHashHex: hex.EncodeToString(h)})
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		c1, _ := BuildContract(mustKey(t).PKH, fresh.Key.PKH, lock, h)
		c2, _ := BuildContract(mustKey(t).PKH, fresh.Key.PKH, lock, h)
		if _, err := m.AuditContract(fresh.ID, hex.EncodeToString(c1)); err != nil {
			t.Fatalf("%s: audit: %v", name, err)
		}
		staked, _ := m.Store.Load(fresh.ID)
		stake(staked)
		if err := m.Store.Save(staked); err != nil {
			t.Fatalf("Save: %v", err)
		}
		if _, err := m.AuditContract(fresh.ID, hex.EncodeToString(c2)); err == nil {
			t.Errorf("%s: a different contract was accepted", name)
		}
	}
}

// The funding side's mirror: the counterparty's pubkey hash builds the
// contract, so a different hash after funding would rebuild it under a
// funding that pays the old one.
func TestCounterpartyPKHFreezesOnceFunded(t *testing.T) {
	m := newManager(t, &stubBackend{feeRate: 2})
	sw, err := m.Create(CreateParams{Role: RoleInitiator, Leg: LegSend, AmountSats: 400_000, DestAddr: regtestDest})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	a, b := mustKey(t), mustKey(t)
	built, err := m.SetCounterpartyPKH(sw.ID, a.PKHHex())
	if err != nil {
		t.Fatalf("SetCounterpartyPKH: %v", err)
	}
	// Before funding, a different hash rebuilds.
	if _, err := m.SetCounterpartyPKH(sw.ID, b.PKHHex()); err != nil {
		t.Fatalf("a rebuild before funding was refused: %v", err)
	}
	if _, err := m.SetCounterpartyPKH(sw.ID, a.PKHHex()); err != nil {
		t.Fatalf("SetCounterpartyPKH: %v", err)
	}
	got, _ := m.Store.Load(sw.ID)
	got.FundingBroadcast = &FundingBroadcast{TxID: "ab"}
	if err := m.Store.Save(got); err != nil {
		t.Fatalf("Save: %v", err)
	}
	same, err := m.SetCounterpartyPKH(sw.ID, a.PKHHex())
	if err != nil || !bytes.Equal(same.Contract, built.Contract) {
		t.Errorf("an identical resend was refused or changed the contract: %v", err)
	}
	if _, err := m.SetCounterpartyPKH(sw.ID, b.PKHHex()); err == nil ||
		!strings.Contains(err.Error(), "cannot change now") {
		t.Errorf("a different hash rebuilt a contract that has been paid: %v", err)
	}
	after, _ := m.Store.Load(sw.ID)
	if !bytes.Equal(after.Contract, built.Contract) {
		t.Error("the refused hash changed the contract")
	}
}

// F-95c8737078 & F-6ded02a044:
//   - Once a LegSend contract has been built and shown, a peer session message
//     (SetCounterpartyPKHFromPeer / handleCounterparty with fromPeer=true) MUST
//     NOT silently replace it with a different pubkey hash (only an identical
//     resend is accepted).
//   - Calling RecordFundingIntent (persisted before opening the Bitcoin wallet
//     prompt) freezes ContractCommitted() so neither peer nor manual PKH
//     updates can replace the contract while the wallet prompt is open.
func TestPeerCannotReplaceBuiltContractAndFundingIntentFreezesIt(t *testing.T) {
	store := NewStore(NewMemStorage())
	m := &Manager{Store: store, Chain: &stubBackend{feeRate: 2}, Network: "regtest"}
	api := &API{Store: store}
	sw, err := m.Create(CreateParams{Role: RoleInitiator, Leg: LegSend, AmountSats: 400_000, DestAddr: regtestDest})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	a, b := mustKey(t), mustKey(t)

	// 1. First peer PKH builds the contract.
	built, err := m.SetCounterpartyPKHFromPeer(sw.ID, a.PKHHex())
	if err != nil || len(built.Contract) == 0 {
		t.Fatalf("first SetCounterpartyPKHFromPeer: sw=%+v err=%v", built, err)
	}
	// Identical resend from peer is still accepted as a no-op.
	if same, err := m.SetCounterpartyPKHFromPeer(sw.ID, a.PKHHex()); err != nil || !bytes.Equal(same.Contract, built.Contract) {
		t.Fatalf("identical peer PKH resend failed: err=%v", err)
	}
	// Different PKH from peer over handleCounterparty(fromPeer=true) MUST BE REFUSED
	// even before any FundingBroadcast or Funding exists (user may have paid from an external wallet).
	peerBody, _ := json.Marshal(map[string]any{"id": sw.ID, "pkhHex": b.PKHHex(), "fromPeer": true})
	if _, err := handleCounterparty(t.Context(), api, peerBody); err == nil || !strings.Contains(err.Error(), "refused peer pubkey hash") {
		t.Fatalf("handleCounterparty(fromPeer=true) replaced built contract: %v", err)
	}
	afterPeer, _ := store.Load(sw.ID)
	if !bytes.Equal(afterPeer.Contract, built.Contract) {
		t.Fatal("refused peer PKH modified contract")
	}

	// 2. Recording funding intent (before opening UniSat prompt) marks ContractCommitted
	// and refuses even a manual SetCounterpartyPKH.
	intentBody, _ := json.Marshal(map[string]any{"id": sw.ID})
	if _, err := handleFundingIntent(t.Context(), api, intentBody); err != nil {
		t.Fatalf("handleFundingIntent: %v", err)
	}
	withIntent, _ := store.Load(sw.ID)
	if committed, why := withIntent.ContractCommitted(); !committed || !strings.Contains(why, "wallet") {
		t.Fatalf("FundingIntent did not commit contract: committed=%v why=%q", committed, why)
	}
	if !view(withIntent).FundingIntent {
		t.Fatal("view().FundingIntent was false after RecordFundingIntent")
	}
	if _, err := m.SetCounterpartyPKH(sw.ID, b.PKHHex()); err == nil || !strings.Contains(err.Error(), "cannot change now") {
		t.Fatalf("manual SetCounterpartyPKH replaced contract after FundingIntent: %v", err)
	}
	// Funding intent on receive leg is refused.
	recvSw, err := m.Create(CreateParams{Role: RoleInitiator, Leg: LegReceive, AmountSats: 400_000, DestAddr: regtestDest})
	if err != nil {
		t.Fatalf("Create receive: %v", err)
	}
	if _, err := m.RecordFundingIntent(recvSw.ID); err == nil {
		t.Fatal("RecordFundingIntent succeeded on LegReceive")
	}
}

// A funding is bound to the script the chain says it pays. A contract swapped
// out from under it -- however it got there -- is caught before a signature is
// made; a record from before the binding gets it filled in from the chain, and
// a chain that cannot be read is a refusal, not a pass.
func TestFundingIsBoundToTheScriptItPays(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	refund, redeem := mustKey(t), mustKey(t)
	secret, hash, _ := NewSecret()
	lock := time.Now().Add(48 * time.Hour).Unix()
	contract, _ := BuildContract(refund.PKH, redeem.PKH, lock, hash)
	addr, _ := ContractAddress(contract, params)
	pkScript, _ := contractPkScript(contract, params)
	rawHex, txid := fundingTxPaying(t, pkScript, 400_000)

	backend := &stubBackend{
		feeRate: 2,
		utxos:   []chain.UTXO{{TxID: txid, Vout: 0, Value: 400_000, Status: chain.Status{Confirmed: true, BlockHeight: 100}}},
		rawTx:   map[string]string{txid: rawHex},
	}
	m := newManager(t, backend)
	sw := &Swap{
		ID: "aabbccddeeff0088", Network: "regtest", Role: RoleParticipant, Leg: LegReceive,
		State: StateAwaitingFunding, Key: redeem, Secret: secret, SecretHash: hash, AmountSats: 400_000,
		Contract: contract, ContractAddr: addr.String(), DestAddr: regtestDest, LockTime: lock,
	}
	if err := m.Store.Save(sw); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := m.Refresh(context.Background(), sw.ID)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if got.Funding == nil || !strings.EqualFold(got.Funding.PkScriptHex, hex.EncodeToString(pkScript)) {
		t.Fatalf("the funding was not bound to its script on adoption: %+v", got.Funding)
	}

	// The attack, by the only route left: the record's contract is replaced
	// (as a session could once do) while the funding stays. The redeem is
	// refused before signing, by the binding.
	other, _ := BuildContract(mustKey(t).PKH, redeem.PKH, lock, hash)
	otherAddr, _ := ContractAddress(other, params)
	got.Contract, got.ContractAddr = other, otherAddr.String()
	if err := m.Store.Save(got); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if _, err := m.Redeem(context.Background(), sw.ID, ""); err == nil ||
		!strings.Contains(err.Error(), "not this") {
		t.Errorf("a redeem of a funding that pays another script was built: %v", err)
	}
	if backend.broadcasts != 0 {
		t.Error("something was broadcast")
	}
	// The same through the signer alone, as the Recover page reaches it.
	if _, err := BuildRedeem(other, *got.Funding, redeem, secret, regtestDest, 2.0, params); err == nil {
		t.Error("the signer built a spend of a funding bound to another script")
	}

	// A record from before the binding: the script is read from the chain
	// before signing, and with the right contract the redeem goes through.
	got.Contract, got.ContractAddr = contract, addr.String()
	got.Funding.PkScriptHex = ""
	if err := m.Store.Save(got); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if _, err := m.Redeem(context.Background(), sw.ID, ""); err != nil {
		t.Fatalf("a bound, correct redeem was refused: %v", err)
	}
	bound, _ := m.Store.Load(sw.ID)
	if !strings.EqualFold(bound.Funding.PkScriptHex, hex.EncodeToString(pkScript)) {
		t.Error("the binding was not filled in before signing")
	}

	// And with the chain unreadable, an unbound record is refused, not signed.
	unbound := &Swap{
		ID: "aabbccddeeff0099", Network: "regtest", Role: RoleParticipant, Leg: LegReceive,
		State: StateFunded, Key: redeem, Secret: secret, SecretHash: hash, AmountSats: 400_000,
		Contract: contract, ContractAddr: addr.String(), DestAddr: regtestDest, LockTime: lock,
		Funding: &FundingOutput{TxID: "2222222222222222222222222222222222222222222222222222222222222222", Value: 400_000, Confirmed: true},
	}
	if err := m.Store.Save(unbound); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if _, err := m.Redeem(context.Background(), unbound.ID, ""); err == nil ||
		!strings.Contains(err.Error(), "fetch funding transaction") {
		t.Errorf("an unbound funding was spent without reading the chain: %v", err)
	}
}

// countingStorage counts writes, so a test can prove that a resend of what the
// record already holds writes nothing.
type countingStorage struct {
	*MemStorage
	sets int
}

func (c *countingStorage) Set(key, value string) error {
	c.sets++
	return c.MemStorage.Set(key, value)
}

// racingStorage runs a hook the first time a key is read, which is how a test
// makes "something else saved between my load and my save" happen on demand.
type racingStorage struct {
	*MemStorage
	onGet func()
	fired bool
}

func (r *racingStorage) Get(key string) (string, bool) {
	v, ok := r.MemStorage.Get(key)
	if !r.fired && r.onGet != nil {
		r.fired = true
		r.onGet()
	}
	return v, ok
}

// A save is a compare-and-set on the record's version. Two copies loaded, one
// saved: the other is stale, and saving it is refused rather than allowed to
// overwrite what the first decided.
func TestSaveRefusesAStaleCopy(t *testing.T) {
	st := NewStore(NewMemStorage())
	sw := &Swap{ID: "aabbccddeeff00aa", Network: "regtest", Role: RoleInitiator, Leg: LegSend, Key: mustKey(t)}
	if err := st.Save(sw); err != nil {
		t.Fatalf("Save: %v", err)
	}
	a, _ := st.Load(sw.ID)
	b, _ := st.Load(sw.ID)
	a.State = StateFunded
	if err := st.Save(a); err != nil {
		t.Fatalf("saving the first copy: %v", err)
	}
	b.State = StateDraft
	err := st.Save(b)
	if !errors.Is(err, ErrStaleWrite) {
		t.Fatalf("saving a stale copy: got %v, want ErrStaleWrite", err)
	}
	got, _ := st.Load(sw.ID)
	if got.State != StateFunded {
		t.Errorf("the stale copy overwrote the fresh one: state %q", got.State)
	}
	// Reloading and deciding again is the way through.
	c, _ := st.Load(sw.ID)
	if err := st.Save(c); err != nil {
		t.Errorf("a reloaded copy was refused: %v", err)
	}
}

// The race the review described, made deterministic: an audit loads the swap
// before a refresh records its funding, and saves after. The freeze it checked
// against was the unfunded record; the save must lose, and the funding and the
// original contract must stand.
func TestAuditCannotRaceAStake(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	_, hash, _ := NewSecret()
	backing := NewMemStorage()
	m := &Manager{Store: NewStore(backing), Chain: &stubBackend{feeRate: 2}, Network: "regtest"}
	sw, err := m.Create(CreateParams{Role: RoleParticipant, Leg: LegReceive, AmountSats: 400_000,
		DestAddr: regtestDest, SecretHashHex: hex.EncodeToString(hash)})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	lock := time.Now().Add(48 * time.Hour).Unix()
	first, _ := BuildContract(mustKey(t).PKH, sw.Key.PKH, lock, hash)
	second, _ := BuildContract(mustKey(t).PKH, sw.Key.PKH, lock, hash)
	if _, err := m.AuditContract(sw.ID, hex.EncodeToString(first)); err != nil {
		t.Fatalf("audit: %v", err)
	}
	firstAddr, _ := ContractAddress(first, params)
	pkScript, _ := contractPkScript(first, params)
	rawHex, txid := fundingTxPaying(t, pkScript, 400_000)

	// The audit's own store reads through a storage that, on the first read,
	// lets a refresh through another store on the same backing record the
	// funding -- exactly a goroutine interleaving, without the goroutines.
	racing := &racingStorage{MemStorage: backing}
	racing.onGet = func() {
		other := &Manager{Store: NewStore(backing), Network: "regtest", Chain: &stubBackend{
			feeRate: 2,
			utxos:   []chain.UTXO{{TxID: txid, Vout: 0, Value: 400_000, Status: chain.Status{Confirmed: true, BlockHeight: 100}}},
			rawTx:   map[string]string{txid: rawHex},
		}}
		if _, err := other.Refresh(context.Background(), sw.ID); err != nil {
			t.Fatalf("the interleaved refresh failed: %v", err)
		}
	}
	auditor := &Manager{Store: NewStore(racing), Network: "regtest"}
	_, err = auditor.AuditContract(sw.ID, hex.EncodeToString(second))
	if err == nil {
		t.Fatal("an audit that loaded before the funding saved over it")
	}
	if !errors.Is(err, ErrStaleWrite) {
		t.Errorf("refused, but not as a stale write: %v", err)
	}
	got, _ := m.Store.Load(sw.ID)
	if !bytes.Equal(got.Contract, first) || got.ContractAddr != firstAddr.String() {
		t.Errorf("the losing audit replaced the contract: %x", got.Contract)
	}
	if got.Funding == nil || got.Funding.TxID != txid {
		t.Errorf("the funding the refresh recorded was lost: %+v", got.Funding)
	}
	// And now that the record is funded, the same audit is refused by the
	// freeze itself, on a fresh load.
	if _, err := m.AuditContract(sw.ID, hex.EncodeToString(second)); err == nil ||
		!strings.Contains(err.Error(), "cannot change now") {
		t.Errorf("after the race, the freeze did not hold: %v", err)
	}
}

// A resend of what the record already holds is answered, not written.
func TestIdenticalResendsWriteNothing(t *testing.T) {
	counting := &countingStorage{MemStorage: NewMemStorage()}
	m := &Manager{Store: NewStore(counting), Network: "regtest"}
	_, hash, _ := NewSecret()
	recv, err := m.Create(CreateParams{Role: RoleParticipant, Leg: LegReceive, AmountSats: 400_000,
		DestAddr: regtestDest, SecretHashHex: hex.EncodeToString(hash)})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	contract, _ := BuildContract(mustKey(t).PKH, recv.Key.PKH, time.Now().Add(48*time.Hour).Unix(), hash)
	if _, err := m.AuditContract(recv.ID, hex.EncodeToString(contract)); err != nil {
		t.Fatalf("audit: %v", err)
	}
	send, err := m.Create(CreateParams{Role: RoleInitiator, Leg: LegSend, AmountSats: 400_000, DestAddr: regtestDest})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	pkh := mustKey(t).PKHHex()
	if _, err := m.SetCounterpartyPKH(send.ID, pkh); err != nil {
		t.Fatalf("SetCounterpartyPKH: %v", err)
	}
	before := counting.sets
	if _, err := m.AuditContract(recv.ID, hex.EncodeToString(contract)); err != nil {
		t.Errorf("identical contract refused: %v", err)
	}
	if _, err := m.SetCounterpartyPKH(send.ID, pkh); err != nil {
		t.Errorf("identical pkh refused: %v", err)
	}
	if counting.sets != before {
		t.Errorf("identical resends wrote %d time(s)", counting.sets-before)
	}
}

// The binding is required before the refund is pre-signed, before a
// pre-signed refund is broadcast, and when a larger output replaces the
// funding. A chain that cannot say what the output pays holds all three.
func TestRefundsAreBuiltAndBroadcastOnlyOverBoundFunding(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	refund, redeem := mustKey(t), mustKey(t)
	_, hash, _ := NewSecret()
	lock := time.Now().Add(-time.Hour).Unix() + 48*3600 // 47h out: not yet refundable
	contract, _ := BuildContract(refund.PKH, redeem.PKH, lock, hash)
	addr, _ := ContractAddress(contract, params)
	pkScript, _ := contractPkScript(contract, params)
	rawHex, txid := fundingTxPaying(t, pkScript, 400_000)
	mined := chain.Status{Confirmed: true, BlockHeight: 100}

	// 1. Refresh adopts a SHORT funding whose transaction cannot be read: no
	//    pre-signed refund, one log line over two polls, the binding left for
	//    later. Short, so the scan keeps looking and a covering output can
	//    replace it below -- once the agreed amount is covered, it stops.
	shortHex, shortTxid := fundingTxPaying(t, pkScript, 100_000)
	backend := &stubBackend{feeRate: 2, utxos: []chain.UTXO{{TxID: shortTxid, Vout: 0, Value: 100_000, Status: mined}}}
	m := newManager(t, backend)
	sw := &Swap{
		ID: "aabbccddeeff00bb", Network: "regtest", Role: RoleInitiator, Leg: LegSend,
		State: StateAwaitingFunding, Key: refund, SecretHash: hash, AmountSats: 400_000,
		Contract: contract, ContractAddr: addr.String(), DestAddr: regtestDest, LockTime: lock,
	}
	if err := m.Store.Save(sw); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := m.Refresh(context.Background(), sw.ID)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if got.Funding == nil {
		t.Fatal("funding not adopted")
	}
	if got.RefundTx != nil {
		t.Error("a refund was pre-signed over a funding that could not be bound")
	}
	if got.Funding.PkScriptHex != "" {
		t.Error("a binding was recorded from nowhere")
	}
	got, _ = m.Refresh(context.Background(), sw.ID)
	notes := 0
	for _, ev := range got.Events {
		if strings.Contains(ev.Message, "nothing is built or offered") {
			notes++
		}
	}
	if notes != 1 {
		t.Errorf("the holding note was logged %d times over two refreshes, want once", notes)
	}

	// 2. The transaction becomes readable: bound, and pre-signed.
	backend.rawTx = map[string]string{shortTxid: shortHex}
	got, err = m.Refresh(context.Background(), sw.ID)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if got.RefundTx == nil || !strings.EqualFold(got.Funding.PkScriptHex, hex.EncodeToString(pkScript)) {
		t.Fatalf("once readable, the funding was not bound and pre-signed: %+v", got.Funding)
	}

	// 3. A covering output appears. Unreadable: switched to, the old refund
	//    dropped, and nothing re-signed until it is bound. Readable: bound and
	//    pre-signed again.
	backend.utxos = append(backend.utxos, chain.UTXO{TxID: txid, Vout: 0, Value: 400_000, Status: mined})
	got, err = m.Refresh(context.Background(), sw.ID)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if got.Funding.TxID != txid || got.RefundTx != nil || got.Funding.PkScriptHex != "" {
		t.Errorf("an unreadable covering output was not switched to unbound and un-signed: %+v, refund %v",
			got.Funding, got.RefundTx != nil)
	}
	backend.rawTx[txid] = rawHex
	got, _ = m.Refresh(context.Background(), sw.ID)
	if got.RefundTx == nil || !strings.EqualFold(got.Funding.PkScriptHex, hex.EncodeToString(pkScript)) {
		t.Errorf("a readable covering output was not bound and pre-signed: %+v", got.Funding)
	}

	// 4. A pre-signed refund from before the binding, over a record whose
	//    contract no longer matches what the output pays: not broadcast.
	past := time.Now().Add(-time.Hour).Unix()
	if past < LockTimeThreshold {
		t.Skip("clock before the locktime threshold")
	}
	// The chain says the output pays a different script: a real transaction,
	// under its own id, paying another contract.
	otherScript, _ := contractPkScript(func() []byte { c, _ := BuildContract(mustKey(t).PKH, redeem.PKH, lock, hash); return c }(), params)
	otherHex, otherTxid := fundingTxPaying(t, otherScript, 400_000)
	backend.rawTx[otherTxid] = otherHex
	stale := &Swap{
		ID: "aabbccddeeff00cc", Network: "regtest", Role: RoleInitiator, Leg: LegSend,
		State: StateFunded, Key: refund, SecretHash: hash, AmountSats: 400_000,
		Contract: contract, ContractAddr: addr.String(), DestAddr: regtestDest, LockTime: past,
		Funding:  &FundingOutput{TxID: otherTxid, Vout: 0, Value: 400_000, Confirmed: true},
		RefundTx: &SpendResult{TxID: "dd", RawHex: "00"},
	}
	if err := m.Store.Save(stale); err != nil {
		t.Fatalf("Save: %v", err)
	}
	broadcasts := backend.broadcasts
	if _, err := m.Refund(context.Background(), stale.ID, ""); err == nil ||
		!strings.Contains(err.Error(), "not this swap") {
		t.Errorf("a pre-signed refund over a mismatched funding was broadcast or refused for another reason: %v", err)
	}
	if backend.broadcasts != broadcasts {
		t.Error("something was broadcast")
	}
	// And unreadable: refused, not broadcast.
	delete(backend.rawTx, otherTxid)
	stale2, _ := m.Store.Load(stale.ID)
	stale2.Funding.PkScriptHex = ""
	if err := m.Store.Save(stale2); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if _, err := m.Refund(context.Background(), stale.ID, ""); err == nil ||
		!strings.Contains(err.Error(), "fetch funding transaction") {
		t.Errorf("a pre-signed refund over an unreadable funding was broadcast: %v", err)
	}
	if backend.broadcasts != broadcasts {
		t.Error("something was broadcast")
	}
}

// A recovery file from before the binding cannot be checked offline. It is
// built only on the user's say-so, with a warning; a file that carries the
// binding is checked, and a mismatch is refused regardless.
func TestRebuildNeedsConsentForAnUnboundFile(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	refund, redeem := mustKey(t), mustKey(t)
	_, hash, _ := NewSecret()
	lock := time.Now().Add(48 * time.Hour).Unix()
	contract, _ := BuildContract(refund.PKH, redeem.PKH, lock, hash)
	addr, _ := ContractAddress(contract, params)
	pkScript, _ := contractPkScript(contract, params)
	wif, err := btcutil.NewWIF(refund.PrivKey(), params, true)
	if err != nil {
		t.Fatalf("WIF: %v", err)
	}
	file := func(pkScriptHex string) string {
		f := map[string]any{
			"swapId": "aabbccddeeff00dd", "network": "regtest",
			"contractHex": hex.EncodeToString(contract), "contractAddr": addr.String(),
			"lockTime": lock, "privateKeyWIF": wif.String(), "destAddr": regtestDest,
			"funding": map[string]any{"txid": "5ae77294d1bd1dea7fce8b235ae89b80585424aeaa907f181282db9ed9b9fd0a",
				"vout": 0, "value": 400000, "pkScriptHex": pkScriptHex},
		}
		raw, _ := json.Marshal(f)
		return string(raw)
	}
	if _, err := Rebuild(RebuildRequest{File: file("")}); err == nil ||
		!strings.Contains(err.Error(), "does not record what the funding output pays") {
		t.Errorf("an unbound file was built without consent: %v", err)
	}
	res, err := Rebuild(RebuildRequest{File: file(""), AllowUnboundFunding: true})
	if err != nil {
		t.Fatalf("an unbound refund was refused with consent: %v", err)
	}
	if res.Action != "refund" || res.Warning == "" || res.RawHex == "" {
		t.Errorf("built with consent but not as a warned refund: %+v", res)
	}
	// The redeem key, with the preimage: a redeem carries the preimage, and
	// an invalid one shows it to whatever it is submitted to. No consent path.
	secret, _, _ := NewSecret()
	redeemHash := SHA256(secret)
	redeemContract, _ := BuildContract(refund.PKH, redeem.PKH, lock, redeemHash)
	redeemAddr, _ := ContractAddress(redeemContract, params)
	redeemWIF, _ := btcutil.NewWIF(redeem.PrivKey(), params, true)
	redeemFile := func(pkScriptHex string) string {
		f := map[string]any{
			"swapId": "aabbccddeeff00de", "network": "regtest",
			"contractHex": hex.EncodeToString(redeemContract), "contractAddr": redeemAddr.String(),
			"lockTime": lock, "privateKeyWIF": redeemWIF.String(), "destAddr": regtestDest,
			"secretHex": hex.EncodeToString(secret),
			"funding": map[string]any{"txid": "5ae77294d1bd1dea7fce8b235ae89b80585424aeaa907f181282db9ed9b9fd0a",
				"vout": 0, "value": 400000, "confirmed": true, "pkScriptHex": pkScriptHex},
		}
		raw, _ := json.Marshal(f)
		return string(raw)
	}
	for _, consent := range []bool{false, true} {
		if _, err := Rebuild(RebuildRequest{File: redeemFile(""), AllowUnboundFunding: consent}); err == nil ||
			!strings.Contains(err.Error(), "carries the preimage") {
			t.Errorf("consent=%v: an unbound redeem was built: %v", consent, err)
		}
	}
	redeemScript, _ := contractPkScript(redeemContract, params)
	if res, err := Rebuild(RebuildRequest{File: redeemFile(hex.EncodeToString(redeemScript))}); err != nil || res.Action != "redeem" {
		t.Errorf("a bound redeem was refused: %v", err)
	}
	res, err = Rebuild(RebuildRequest{File: file(hex.EncodeToString(pkScript))})
	if err != nil || res.Warning != "" {
		t.Errorf("a bound, matching file: err %v warning %q", err, res.Warning)
	}
	otherScript, _ := contractPkScript(func() []byte { c, _ := BuildContract(mustKey(t).PKH, redeem.PKH, lock, hash); return c }(), params)
	if _, err := Rebuild(RebuildRequest{File: file(hex.EncodeToString(otherScript)), AllowUnboundFunding: true}); err == nil ||
		!strings.Contains(err.Error(), "not this") {
		t.Errorf("a file whose funding pays another script was built: %v", err)
	}
}

// The store's other decisions are made under its lock too: an import adds a
// record only if none exists at the moment of writing, and a delete removes
// only what is still safe to remove at the moment of removal. A write that
// fails leaves the caller's version where it was.
func TestStoreDecidesUnderItsLock(t *testing.T) {
	backing := NewMemStorage()
	st := NewStore(backing)
	sw := &Swap{ID: "aabbccddeeff00ee", Network: "regtest", Role: RoleInitiator, Leg: LegSend, Key: mustKey(t)}
	added, err := st.SaveIfAbsent(sw)
	if err != nil || !added {
		t.Fatalf("first SaveIfAbsent: added=%v err=%v", added, err)
	}
	// A record created in between: the second import of the same id must
	// not overwrite it, whatever version the imported copy carries.
	stored, _ := st.Load(sw.ID)
	stored.State = StateFunded
	if err := st.Save(stored); err != nil {
		t.Fatalf("Save: %v", err)
	}
	dup := &Swap{ID: sw.ID, Network: "regtest", Role: RoleInitiator, Leg: LegSend, Key: sw.Key, Version: stored.Version}
	added, err = st.SaveIfAbsent(dup)
	if err != nil || added {
		t.Errorf("an existing record was overwritten by an import: added=%v err=%v", added, err)
	}
	if got, _ := st.Load(sw.ID); got.State != StateFunded {
		t.Errorf("the existing record was replaced: state %q", got.State)
	}

	// Delete: the decision runs on the record as it is when it is removed.
	refused := st.DeleteIf(sw.ID, func(s *Swap) error {
		if s.State == StateFunded {
			return errors.New("funded: keep it")
		}
		return nil
	})
	if refused == nil {
		t.Error("a record the check refused was deleted")
	}
	if _, err := st.Load(sw.ID); err != nil {
		t.Error("the record is gone after a refused delete")
	}
	if err := st.DeleteIf(sw.ID, func(*Swap) error { return nil }); err != nil {
		t.Errorf("an allowed delete failed: %v", err)
	}
	if _, err := st.Load(sw.ID); err == nil {
		t.Error("the record survived an allowed delete")
	}

	// A failed write does not advance the caller's version.
	failing := NewStore(&failingSetStorage{MemStorage: backing})
	v := &Swap{ID: "aabbccddeeff00ff", Network: "regtest", Role: RoleInitiator, Leg: LegSend, Key: mustKey(t), Version: 4}
	if err := failing.Save(v); err == nil {
		t.Fatal("a failing storage saved")
	}
	if v.Version != 4 {
		t.Errorf("a failed write advanced the version to %d", v.Version)
	}
}

type failingSetStorage struct{ *MemStorage }

func (f *failingSetStorage) Set(string, string) error { return errors.New("quota") }

// What happened on the chain is recorded even when the record changed while
// the broadcast was in flight: the outcome is applied to the record as it now
// is, the concurrent change is kept, and nothing is broadcast twice.
func TestAnOutcomeSurvivesAStaleSave(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	refund, redeem := mustKey(t), mustKey(t)
	secret, hash, _ := NewSecret()
	lock := time.Now().Add(48 * time.Hour).Unix()
	contract, _ := BuildContract(refund.PKH, redeem.PKH, lock, hash)
	addr, _ := ContractAddress(contract, params)
	pkScript, _ := contractPkScript(contract, params)
	rawHex, txid := fundingTxPaying(t, pkScript, 400_000)
	backing := NewMemStorage()
	backend := &stubBackend{feeRate: 2, rawTx: map[string]string{txid: rawHex}}
	sw := &Swap{
		ID: "aabbccddeeff0110", Network: "regtest", Role: RoleParticipant, Leg: LegReceive,
		State: StateFunded, Key: redeem, Secret: secret, SecretHash: hash, AmountSats: 400_000,
		Contract: contract, ContractAddr: addr.String(), DestAddr: regtestDest, LockTime: lock,
		Funding: &FundingOutput{TxID: txid, Vout: 0, Value: 400_000, Confirmed: true, PkScriptHex: hex.EncodeToString(pkScript)},
	}
	if err := NewStore(backing).Save(sw); err != nil {
		t.Fatalf("Save: %v", err)
	}
	// Between Redeem's load and its save, another call archives the swap.
	racing := &racingStorage{MemStorage: backing}
	racing.onGet = func() {
		other := NewStore(backing)
		s, _ := other.Load(sw.ID)
		s.Archived = true
		if err := other.Save(s); err != nil {
			t.Fatalf("interleaved save: %v", err)
		}
	}
	m := &Manager{Store: NewStore(racing), Chain: backend, Network: "regtest"}
	got, err := m.Redeem(context.Background(), sw.ID, "")
	if err != nil {
		t.Fatalf("Redeem after a concurrent change: %v", err)
	}
	if got.State != StateRedeemed || got.RedeemTx == nil {
		t.Errorf("the outcome was not recorded: state %q", got.State)
	}
	if !got.Archived {
		t.Error("the concurrent change was lost")
	}
	if backend.broadcasts != 1 {
		t.Errorf("%d broadcasts, want exactly one", backend.broadcasts)
	}
	stored, _ := m.Store.Load(sw.ID)
	if stored.State != StateRedeemed || !stored.Archived {
		t.Errorf("the stored record disagrees: %+v", stored)
	}
}

// A backend answering with a transaction other than the one asked for cannot
// bind a funding to a script the real output does not have.
func TestBindingRequiresTheTransactionAskedFor(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	refund, redeem := mustKey(t), mustKey(t)
	_, hash, _ := NewSecret()
	contract, _ := BuildContract(refund.PKH, redeem.PKH, time.Now().Add(48*time.Hour).Unix(), hash)
	addr, _ := ContractAddress(contract, params)
	pkScript, _ := contractPkScript(contract, params)
	rawHex, _ := fundingTxPaying(t, pkScript, 400_000)
	const claimed = "5ae77294d1bd1dea7fce8b235ae89b80585424aeaa907f181282db9ed9b9fd0a"
	backend := &stubBackend{feeRate: 2, rawTx: map[string]string{claimed: rawHex}}
	sw := &Swap{Network: "regtest", Contract: contract, ContractAddr: addr.String(),
		Funding: &FundingOutput{TxID: claimed, Vout: 0, Value: 400_000}}
	err := bindFunding(context.Background(), backend, sw, params)
	if err == nil || !strings.Contains(err.Error(), "when asked for") {
		t.Errorf("a substituted transaction bound the funding: %v", err)
	}
	if sw.Funding.PkScriptHex != "" {
		t.Error("a binding was recorded from a substituted transaction")
	}
}

// The receiving leg too: a funding that cannot be bound is seen but not acted
// on, and the binding is tried again on every poll until it is.
func TestReceiveLegFundingIsNotActionableUntilBound(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	refund, redeem := mustKey(t), mustKey(t)
	secret, hash, _ := NewSecret()
	lock := time.Now().Add(48 * time.Hour).Unix()
	contract, _ := BuildContract(refund.PKH, redeem.PKH, lock, hash)
	addr, _ := ContractAddress(contract, params)
	pkScript, _ := contractPkScript(contract, params)
	rawHex, txid := fundingTxPaying(t, pkScript, 400_000)
	backend := &stubBackend{feeRate: 2, utxos: []chain.UTXO{{TxID: txid, Vout: 0, Value: 400_000, Status: chain.Status{Confirmed: true, BlockHeight: 100}}}}
	m := newManager(t, backend)
	sw := &Swap{
		ID: "aabbccddeeff0120", Network: "regtest", Role: RoleParticipant, Leg: LegReceive,
		State: StateAwaitingFunding, Key: redeem, Secret: secret, SecretHash: hash, AmountSats: 400_000,
		Contract: contract, ContractAddr: addr.String(), DestAddr: regtestDest, LockTime: lock,
	}
	if err := m.Store.Save(sw); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := m.Refresh(context.Background(), sw.ID)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if got.Funding == nil {
		t.Fatal("funding not seen")
	}
	if view(got).FundingBound {
		t.Error("an unbound funding reads as bound")
	}
	if _, err := m.Redeem(context.Background(), sw.ID, ""); err == nil {
		t.Error("an unbound funding was redeemed")
	}
	got, _ = m.Refresh(context.Background(), sw.ID)
	notes := 0
	for _, ev := range got.Events {
		if strings.Contains(ev.Message, "nothing is built or offered") {
			notes++
		}
	}
	if notes != 1 {
		t.Errorf("the holding note was logged %d times, want once", notes)
	}
	backend.rawTx = map[string]string{txid: rawHex}
	got, err = m.Refresh(context.Background(), sw.ID)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if !view(got).FundingBound {
		t.Error("the receiving leg's funding was not bound on a later poll")
	}
}

// An outcome is recorded only on the swap it happened to: a reloaded record
// naming another funding or contract is refused, and a deleted one is not
// brought back. The transaction id travels in the error either way.
func TestAnOutcomeIsNotAttachedToAnotherIdentity(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	refund, redeem := mustKey(t), mustKey(t)
	secret, hash, _ := NewSecret()
	lock := time.Now().Add(48 * time.Hour).Unix()
	contract, _ := BuildContract(refund.PKH, redeem.PKH, lock, hash)
	addr, _ := ContractAddress(contract, params)
	pkScript, _ := contractPkScript(contract, params)
	rawHex, txid := fundingTxPaying(t, pkScript, 400_000)
	otherHex, otherTxid := fundingTxPaying(t, pkScript, 500_000)
	mk := func(id string) (*MemStorage, *stubBackend) {
		backing := NewMemStorage()
		backend := &stubBackend{feeRate: 2, rawTx: map[string]string{txid: rawHex, otherTxid: otherHex}}
		sw := &Swap{
			ID: id, Network: "regtest", Role: RoleParticipant, Leg: LegReceive,
			State: StateFunded, Key: redeem, Secret: secret, SecretHash: hash, AmountSats: 400_000,
			Contract: contract, ContractAddr: addr.String(), DestAddr: regtestDest, LockTime: lock,
			Funding: &FundingOutput{TxID: txid, Vout: 0, Value: 400_000, Confirmed: true, PkScriptHex: hex.EncodeToString(pkScript)},
		}
		if err := NewStore(backing).Save(sw); err != nil {
			t.Fatalf("Save: %v", err)
		}
		return backing, backend
	}

	// The funding switched under the broadcast.
	backing, backend := mk("aabbccddeeff0130")
	racing := &racingStorage{MemStorage: backing}
	racing.onGet = func() {
		st := NewStore(backing)
		s, _ := st.Load("aabbccddeeff0130")
		s.Funding = &FundingOutput{TxID: otherTxid, Vout: 0, Value: 500_000, Confirmed: true, PkScriptHex: hex.EncodeToString(pkScript)}
		if err := st.Save(s); err != nil {
			t.Fatalf("interleaved save: %v", err)
		}
	}
	m := &Manager{Store: NewStore(racing), Chain: backend, Network: "regtest"}
	_, err := m.Redeem(context.Background(), "aabbccddeeff0130", "")
	if err == nil || !strings.Contains(err.Error(), "different funding or contract") {
		t.Errorf("an outcome was attached to a swap naming another funding: %v", err)
	}
	if err != nil && !strings.Contains(err.Error(), "was broadcast") {
		t.Errorf("the error does not carry what happened on the chain: %v", err)
	}
	if backend.broadcasts != 1 {
		t.Errorf("%d broadcasts, want one", backend.broadcasts)
	}
	stored, _ := NewStore(backing).Load("aabbccddeeff0130")
	if stored.State == StateRedeemed || stored.Funding.TxID != otherTxid {
		t.Errorf("the reloaded record was changed: %+v", stored)
	}

	// Deleted under the broadcast.
	backing, backend = mk("aabbccddeeff0131")
	racing = &racingStorage{MemStorage: backing}
	racing.onGet = func() {
		if err := NewStore(backing).Delete("aabbccddeeff0131"); err != nil {
			t.Fatalf("interleaved delete: %v", err)
		}
	}
	m = &Manager{Store: NewStore(racing), Chain: backend, Network: "regtest"}
	_, err = m.Redeem(context.Background(), "aabbccddeeff0131", "")
	if err == nil || !strings.Contains(err.Error(), "gone from the store") {
		t.Errorf("a deleted swap was brought back by an outcome: %v", err)
	}
	if _, err := NewStore(backing).Load("aabbccddeeff0131"); err == nil {
		t.Error("the deleted record was resurrected")
	}
}

// A backup restores a record whose stored value no longer parses; "already
// here" is for records that are really here.
func TestImportRestoresACorruptRecord(t *testing.T) {
	backing := NewMemStorage()
	st := NewStore(backing)
	sw := &Swap{ID: "aabbccddeeff0140", Network: "regtest", Role: RoleInitiator, Leg: LegSend, Key: mustKey(t)}
	if err := st.Save(sw); err != nil {
		t.Fatalf("Save: %v", err)
	}
	backup, err := st.Export()
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	k, _ := st.key(sw.ID)
	if err := backing.Set(k, "{not json"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if _, err := st.Load(sw.ID); err == nil {
		t.Fatal("the corrupt record loaded")
	}
	added, skipped, rejected, err := st.Import(backup)
	if err != nil || added != 1 || skipped != 0 || rejected != 0 {
		t.Errorf("import over a corrupt record: added=%d skipped=%d rejected=%d err=%v", added, skipped, rejected, err)
	}
	if got, err := st.Load(sw.ID); err != nil || got.ID != sw.ID {
		t.Errorf("the record was not restored: %v", err)
	}
	// And a record that IS here is left alone.
	added, skipped, _, _ = st.Import(backup)
	if added != 0 || skipped != 1 {
		t.Errorf("a healthy record was overwritten: added=%d skipped=%d", added, skipped)
	}
}

// The error a stale write comes back as is named, so a caller acts on the
// kind rather than the words.
func TestStaleWriteIsNamedOnTheWire(t *testing.T) {
	raw := errorJSON(fmt.Errorf("wrapped: %w", ErrStaleWrite))
	var doc map[string]string
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if doc["code"] != "stale" {
		t.Errorf("a stale write is not named: %s", raw)
	}
	raw = errorJSON(errors.New("something else"))
	plain := map[string]string{}
	_ = json.Unmarshal(raw, &plain)
	if _, named := plain["code"]; named {
		t.Errorf("an ordinary error carries a code: %s", raw)
	}
}

// A funding whose transaction pays a different contract is not bound, is
// never recorded as bound, is said so once, and cannot have ZNN locked
// against it -- the shape a replaced contract leaves behind.
func TestAMismatchedFundingIsNeverBound(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	refund, redeem := mustKey(t), mustKey(t)
	_, hash, _ := NewSecret()
	lock := time.Now().Add(48 * time.Hour).Unix()
	contract, _ := BuildContract(refund.PKH, redeem.PKH, lock, hash)
	addr, _ := ContractAddress(contract, params)
	// The chain: a real transaction, under its own id, paying ANOTHER contract.
	other, _ := BuildContract(mustKey(t).PKH, redeem.PKH, lock, hash)
	otherScript, _ := contractPkScript(other, params)
	otherHex, otherTxid := fundingTxPaying(t, otherScript, 400_000)
	backend := &stubBackend{
		feeRate: 2,
		utxos:   []chain.UTXO{{TxID: otherTxid, Vout: 0, Value: 400_000, Status: chain.Status{Confirmed: true, BlockHeight: 100}}},
		rawTx:   map[string]string{otherTxid: otherHex},
	}
	m := newManager(t, backend)
	sw := &Swap{
		ID: "aabbccddeeff0150", Network: "regtest", Role: RoleParticipant, Leg: LegReceive,
		State: StateAwaitingFunding, Key: redeem, SecretHash: hash, AmountSats: 400_000,
		Contract: contract, ContractAddr: addr.String(), DestAddr: regtestDest, LockTime: lock,
		Zenon: ZenonLeg{PeerAddress: "z1qqvwzz2xq7q5gwk6uhcddgrpxlfcyzc8rsu82s", AmountDisplay: "10"},
	}
	if err := m.Store.Save(sw); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := m.Refresh(context.Background(), sw.ID)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if got.Funding == nil {
		t.Fatal("funding not seen")
	}
	if got.Funding.PkScriptHex != "" {
		t.Errorf("a mismatching script was recorded on the funding: %s", got.Funding.PkScriptHex)
	}
	if got.FundingBound() || view(got).FundingBound {
		t.Error("a mismatching funding reads as bound")
	}
	got, _ = m.Refresh(context.Background(), sw.ID)
	notes, misread := 0, 0
	for _, ev := range got.Events {
		if strings.Contains(ev.Message, "NOT this swap's contract") {
			notes++
		}
		if strings.Contains(ev.Message, "could not read the funding transaction") {
			misread++
		}
	}
	if notes != 1 {
		t.Errorf("the mismatch was logged %d times over two polls, want once", notes)
	}
	if misread != 0 {
		t.Errorf("a mismatch was also logged as a transaction that could not be read, %d time(s)", misread)
	}
	// planCreate: nothing locked against it, before any node is asked.
	plan := &walletBlockPlan{Block: newWalletBlock(69, "z1qq6eg8n43g032hanpsfp02qcdmv7zfj3y2lt5d")}
	err = planCreate(context.Background(), m, got, "z1qq6eg8n43g032hanpsfp02qcdmv7zfj3y2lt5d", nil, plan)
	if err == nil || !strings.Contains(err.Error(), "not been confirmed to pay this contract") {
		t.Errorf("a create was planned against a mismatched funding: %v", err)
	}
	// And the same refusal while the funding is merely unread.
	unread := &Swap{
		ID: "aabbccddeeff0151", Network: "regtest", Role: RoleParticipant, Leg: LegReceive,
		State: StateFunded, Key: redeem, SecretHash: hash, AmountSats: 400_000,
		Contract: contract, ContractAddr: addr.String(), DestAddr: regtestDest, LockTime: lock,
		Funding: &FundingOutput{TxID: "5ae77294d1bd1dea7fce8b235ae89b80585424aeaa907f181282db9ed9b9fd0a", Value: 400_000, Confirmed: true},
		Zenon:   ZenonLeg{PeerAddress: "z1qqvwzz2xq7q5gwk6uhcddgrpxlfcyzc8rsu82s", AmountDisplay: "10"},
	}
	plan = &walletBlockPlan{Block: newWalletBlock(69, "z1qq6eg8n43g032hanpsfp02qcdmv7zfj3y2lt5d")}
	if err := planCreate(context.Background(), m, unread, "z1qq6eg8n43g032hanpsfp02qcdmv7zfj3y2lt5d", nil, plan); err == nil ||
		!strings.Contains(err.Error(), "not been confirmed to pay this contract") {
		t.Errorf("a create was planned against an unread funding: %v", err)
	}
	// A bound record is judged against the contract it holds NOW: a script
	// recorded for one contract does not bind another.
	bound := &Swap{Network: "regtest", Contract: contract,
		Funding: &FundingOutput{TxID: otherTxid, Value: 400_000, PkScriptHex: hex.EncodeToString(otherScript)}}
	if bound.FundingBound() {
		t.Error("a script recorded for another contract reads as bound to this one")
	}
}

// The outcome identity check, one field at a time: the output index alone,
// and the contract alone.
func TestAnOutcomeChecksEachPartOfTheIdentity(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	refund, redeem := mustKey(t), mustKey(t)
	secret, hash, _ := NewSecret()
	lock := time.Now().Add(48 * time.Hour).Unix()
	contract, _ := BuildContract(refund.PKH, redeem.PKH, lock, hash)
	addr, _ := ContractAddress(contract, params)
	pkScript, _ := contractPkScript(contract, params)
	rawHex, txid := fundingTxPaying(t, pkScript, 400_000)
	for name, change := range map[string]func(s *Swap){
		"the output index": func(s *Swap) { s.Funding.Vout = 1 },
		"the contract": func(s *Swap) {
			s.Contract, _ = BuildContract(mustKey(t).PKH, redeem.PKH, lock, hash)
		},
	} {
		backing := NewMemStorage()
		backend := &stubBackend{feeRate: 2, rawTx: map[string]string{txid: rawHex}}
		sw := &Swap{
			ID: "aabbccddeeff0160", Network: "regtest", Role: RoleParticipant, Leg: LegReceive,
			State: StateFunded, Key: redeem, Secret: secret, SecretHash: hash, AmountSats: 400_000,
			Contract: contract, ContractAddr: addr.String(), DestAddr: regtestDest, LockTime: lock,
			Funding: &FundingOutput{TxID: txid, Vout: 0, Value: 400_000, Confirmed: true, PkScriptHex: hex.EncodeToString(pkScript)},
		}
		if err := NewStore(backing).Save(sw); err != nil {
			t.Fatalf("Save: %v", err)
		}
		racing := &racingStorage{MemStorage: backing}
		racing.onGet = func() {
			st := NewStore(backing)
			s, _ := st.Load(sw.ID)
			change(s)
			if err := st.Save(s); err != nil {
				t.Fatalf("interleaved save: %v", err)
			}
		}
		m := &Manager{Store: NewStore(racing), Chain: backend, Network: "regtest"}
		_, err := m.Redeem(context.Background(), sw.ID, "")
		if err == nil || !strings.Contains(err.Error(), "different funding or contract") {
			t.Errorf("%s changed: the outcome was attached anyway: %v", name, err)
		}
		stored, _ := NewStore(backing).Load(sw.ID)
		if stored.State == StateRedeemed {
			t.Errorf("%s changed: the record was marked redeemed", name)
		}
	}
}

// A secret-revealing redeem (initiator on the receiving leg) must be held in
// both the swap view and Manager.Redeem when the funding is unconfirmed, has
// too few confirmations, was reorged/replaced on the live chain, or is within
// RedeemSafetyMargin of (or past) the Bitcoin locktime. A participant on the
// same leg (whose secret is already public on Zenon) is never held.
func TestSecretRevealingRedeemGates(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	refundKey, redeemKey := mustKey(t), mustKey(t)
	secret, hash, _ := NewSecret()

	mkSwap := func(id string, role Role, lock int64, state State, funding *FundingOutput) (*Swap, []byte) {
		contract, err := BuildContract(refundKey.PKH, redeemKey.PKH, lock, hash)
		if err != nil {
			t.Fatalf("BuildContract: %v", err)
		}
		addr, _ := ContractAddress(contract, params)
		pkScript, _ := contractPkScript(contract, params)
		f := *funding
		f.PkScriptHex = hex.EncodeToString(pkScript)
		sw := &Swap{
			ID: id, Network: "regtest", Role: role, Leg: LegReceive, State: state,
			Key: redeemKey, Secret: secret, SecretHash: hash, AmountSats: 400_000,
			Contract: contract, ContractAddr: addr.String(), DestAddr: regtestDest,
			LockTime: lock, Funding: &f,
		}
		return sw, pkScript
	}

	now := time.Now()
	lockSafe := now.Add(48 * time.Hour).Unix()
	lockNear := now.Add(30 * time.Minute).Unix()
	lockPast := now.Add(-10 * time.Minute).Unix()

	// 1. Initiator with unconfirmed funding -> withheld ("unconfirmed"), 0 broadcasts.
	swUnconf, pk1 := mkSwap("aa11000000000001", RoleInitiator, lockSafe, StateFunded,
		&FundingOutput{TxID: "", Vout: 0, Value: 400_000, Confirmed: false})
	raw1, txid1 := fundingTxPaying(t, pk1, 400_000)
	swUnconf.Funding.TxID = txid1
	b1 := &stubBackend{
		feeRate: 2,
		utxos:   []chain.UTXO{{TxID: txid1, Vout: 0, Value: 400_000, Status: chain.Status{Confirmed: false}}},
		rawTx:   map[string]string{txid1: raw1},
	}
	m1 := newManager(t, b1)
	_ = m1.Store.Save(swUnconf)
	if v := view(swUnconf); v.RedeemBlockerReason != "unconfirmed" || v.RedeemBlocker == "" {
		t.Fatalf("unconfirmed view blocker = (%q, %q), want unconfirmed", v.RedeemBlockerReason, v.RedeemBlocker)
	}
	if _, err := m1.Redeem(t.Context(), swUnconf.ID, ""); err == nil {
		t.Fatal("Manager.Redeem allowed secret-revealing redeem on unconfirmed funding")
	}
	if b1.broadcasts != 0 {
		t.Fatalf("unconfirmed refusal broadcast %d tx", b1.broadcasts)
	}

	// 2. Initiator with record claiming confirmed, but live chain says back in
	// mempool or spent/replaced -> checkFundingOnChainFor refuses, 0 broadcasts.
	swStale, pk2 := mkSwap("aa11000000000002", RoleInitiator, lockSafe, StateFunded,
		&FundingOutput{Vout: 0, Value: 400_000, Confirmed: true, BlockHeight: 100, Confirmations: 1})
	raw2, txid2 := fundingTxPaying(t, pk2, 400_000)
	swStale.Funding.TxID = txid2
	b2 := &stubBackend{
		feeRate: 2,
		utxos:   []chain.UTXO{{TxID: txid2, Vout: 0, Value: 400_000, Status: chain.Status{Confirmed: false}}},
		rawTx:   map[string]string{txid2: raw2},
	}
	m2 := newManager(t, b2)
	_ = m2.Store.Save(swStale)
	if _, err := m2.Redeem(t.Context(), swStale.ID, ""); err == nil || !strings.Contains(err.Error(), "mempool") {
		t.Fatalf("Manager.Redeem did not catch live mempool reorg: %v", err)
	}
	b2.utxos = nil // funding replaced / spent
	if _, err := m2.Redeem(t.Context(), swStale.ID, ""); err == nil || !strings.Contains(err.Error(), "no longer unspent") {
		t.Fatalf("Manager.Redeem did not catch replaced/spent funding: %v", err)
	}
	if b2.broadcasts != 0 {
		t.Fatalf("stale-funding refusal broadcast %d tx", b2.broadcasts)
	}

	// 3. Initiator with confirmed full funding within RedeemSafetyMargin -> withheld ("near_expiry").
	swNear, pk3 := mkSwap("aa11000000000003", RoleInitiator, lockNear, StateFunded,
		&FundingOutput{Vout: 0, Value: 400_000, Confirmed: true, BlockHeight: 100, Confirmations: 1})
	raw3, txid3 := fundingTxPaying(t, pk3, 400_000)
	swNear.Funding.TxID = txid3
	b3 := &stubBackend{
		feeRate: 2,
		utxos:   []chain.UTXO{{TxID: txid3, Vout: 0, Value: 400_000, Status: chain.Status{Confirmed: true, BlockHeight: 100}}},
		rawTx:   map[string]string{txid3: raw3},
	}
	m3 := newManager(t, b3)
	_ = m3.Store.Save(swNear)
	if v := view(swNear); v.RedeemBlockerReason != "near_expiry" {
		t.Fatalf("near-expiry view reason = %q, want near_expiry", v.RedeemBlockerReason)
	}
	if _, err := m3.Redeem(t.Context(), swNear.ID, ""); err == nil || !strings.Contains(err.Error(), "safety margin") {
		t.Fatalf("Manager.Redeem allowed near-expiry secret-revealing redeem: %v", err)
	}
	if b3.broadcasts != 0 {
		t.Fatalf("near-expiry refusal broadcast %d tx", b3.broadcasts)
	}

	// 4. Initiator past locktime (both StateFunded and StateExpired) -> withheld ("expired").
	for i, st := range []State{StateFunded, StateExpired} {
		swExp, pk4 := mkSwap(fmt.Sprintf("aa1100000000001%d", i), RoleInitiator, lockPast, st,
			&FundingOutput{Vout: 0, Value: 400_000, Confirmed: true, BlockHeight: 100, Confirmations: 1})
		raw4, txid4 := fundingTxPaying(t, pk4, 400_000)
		swExp.Funding.TxID = txid4
		b4 := &stubBackend{
			feeRate: 2,
			utxos:   []chain.UTXO{{TxID: txid4, Vout: 0, Value: 400_000, Status: chain.Status{Confirmed: true, BlockHeight: 100}}},
			rawTx:   map[string]string{txid4: raw4},
		}
		m4 := newManager(t, b4)
		_ = m4.Store.Save(swExp)
		if v := view(swExp); v.RedeemBlockerReason != "expired" {
			t.Fatalf("state=%s past-locktime view reason = %q, want expired", st, v.RedeemBlockerReason)
		}
		if _, err := m4.Redeem(t.Context(), swExp.ID, ""); err == nil || !strings.Contains(err.Error(), "timelock") {
			t.Fatalf("state=%s Manager.Redeem allowed post-locktime secret-revealing redeem: %v", st, err)
		}
		if b4.broadcasts != 0 {
			t.Fatalf("state=%s expired refusal broadcast %d tx", st, b4.broadcasts)
		}
	}

	// 5. Participant receiving BTC: unconfirmed and post-locktime redeems are
	// NOT held because the secret is already public on Zenon.
	swPart, pk5 := mkSwap("aa11000000000005", RoleParticipant, lockPast, StateExpired,
		&FundingOutput{Vout: 0, Value: 150_000, Confirmed: false})
	raw5, txid5 := fundingTxPaying(t, pk5, 150_000)
	swPart.Funding.TxID = txid5
	b5 := &stubBackend{
		feeRate: 2,
		rawTx:   map[string]string{txid5: raw5},
	}
	m5 := newManager(t, b5)
	_ = m5.Store.Save(swPart)
	if v := view(swPart); v.RedeemBlockerReason != "" || v.RedeemBlocker != "" {
		t.Fatalf("participant view was unexpectedly blocked: (%q, %q)", v.RedeemBlockerReason, v.RedeemBlocker)
	}
	if got, err := m5.Redeem(t.Context(), swPart.ID, ""); err != nil || got.State != StateRedeemed || b5.broadcasts != 1 {
		t.Fatalf("participant redeem failed: got=%+v err=%v broadcasts=%d", got, err, b5.broadcasts)
	}

	// 6. Confirmations=0 (even with Confirmed=true) -> blocked ("confirmations").
	swZeroConf, pk6 := mkSwap("aa11000000000006", RoleInitiator, lockSafe, StateFunded,
		&FundingOutput{Vout: 0, Value: 400_000, Confirmed: true, BlockHeight: 100, Confirmations: 0})
	raw6, txid6 := fundingTxPaying(t, pk6, 400_000)
	swZeroConf.Funding.TxID = txid6
	b6 := &stubBackend{
		feeRate: 2,
		utxos:   []chain.UTXO{{TxID: txid6, Vout: 0, Value: 400_000, Status: chain.Status{Confirmed: true, BlockHeight: 100}}},
		rawTx:   map[string]string{txid6: raw6},
	}
	m6 := newManager(t, b6)
	_ = m6.Store.Save(swZeroConf)
	if v := view(swZeroConf); v.RedeemBlockerReason != "confirmations" {
		t.Fatalf("0-confirmation view reason = %q, want confirmations", v.RedeemBlockerReason)
	}
	if _, err := m6.Redeem(t.Context(), swZeroConf.ID, ""); err == nil || !strings.Contains(err.Error(), "confirmation") {
		t.Fatalf("Manager.Redeem allowed Confirmed=true with 0 confirmations: %v", err)
	}

	// 7. Exact RedeemSafetyMargin boundary: 59m remaining is blocked; 61m is allowed.
	sw59, pk59 := mkSwap("aa11000000000007", RoleInitiator, now.Add(59*time.Minute).Unix(), StateFunded,
		&FundingOutput{Vout: 0, Value: 400_000, Confirmed: true, BlockHeight: 100, Confirmations: 1})
	raw59, txid59 := fundingTxPaying(t, pk59, 400_000)
	sw59.Funding.TxID = txid59
	if r, _ := sw59.RedeemBlockerAt(now); r != "near_expiry" {
		t.Fatalf("59m remaining reason = %q, want near_expiry", r)
	}
	sw61, pk61 := mkSwap("aa11000000000008", RoleInitiator, now.Add(61*time.Minute).Unix(), StateFunded,
		&FundingOutput{Vout: 0, Value: 400_000, Confirmed: true, BlockHeight: 100, Confirmations: 1})
	raw61, txid61 := fundingTxPaying(t, pk61, 400_000)
	sw61.Funding.TxID = txid61
	if r, d := sw61.RedeemBlockerAt(now); r != "" {
		t.Fatalf("61m remaining unexpectedly blocked: (%q, %q)", r, d)
	}
	b61 := &stubBackend{
		feeRate: 2,
		utxos:   []chain.UTXO{{TxID: txid61, Vout: 0, Value: 400_000, Status: chain.Status{Confirmed: true, BlockHeight: 100}}},
		rawTx:   map[string]string{txid61: raw61},
	}
	m61 := newManager(t, b61)
	_ = m61.Store.Save(sw61)
	if _, err := m61.Redeem(t.Context(), sw61.ID, ""); err != nil {
		t.Fatalf("61m remaining redeem was refused: %v", err)
	}
	_ = raw59

	// 8. A stale StateExpired recorded by a previously fast browser clock must
	// NOT block redeeming when the real lockTime is still well in the future.
	swClockRecovered, pkClk := mkSwap("aa11000000000009", RoleInitiator, now.Add(40*time.Hour).Unix(), StateExpired,
		&FundingOutput{Vout: 0, Value: 400_000, Confirmed: true, BlockHeight: 100, Confirmations: 1})
	rawClk, txidClk := fundingTxPaying(t, pkClk, 400_000)
	swClockRecovered.Funding.TxID = txidClk
	if r, d := swClockRecovered.RedeemBlockerAt(now); r != "" {
		t.Fatalf("StateExpired with future lockTime (+40h) permanently blocked redeem: (%q, %q)", r, d)
	}
	bClk := &stubBackend{
		feeRate: 2,
		utxos:   []chain.UTXO{{TxID: txidClk, Vout: 0, Value: 400_000, Status: chain.Status{Confirmed: true, BlockHeight: 100}}},
		rawTx:   map[string]string{txidClk: rawClk},
	}
	mClk := newManager(t, bClk)
	_ = mClk.Store.Save(swClockRecovered)
	if _, err := mClk.Redeem(t.Context(), swClockRecovered.ID, ""); err != nil {
		t.Fatalf("Manager.Redeem refused future-lockTime swap with stale StateExpired: %v", err)
	}

	// 9. Missing / zero / distant fee estimate refuses secret-revealing redeem
	// on mainnet (tested through the REAL chain.Client as well as stubBackend),
	// while a participant redeem still falls back to 2 sat/vB and test networks
	// allow ErrNoFeeEstimate fallback.
	swNoFee, pkNoFee := mkSwap("aa1100000000000a", RoleInitiator, lockSafe, StateFunded,
		&FundingOutput{Vout: 0, Value: 400_000, Confirmed: true, BlockHeight: 100, Confirmations: 1})
	rawNoFee, txidNoFee := fundingTxPaying(t, pkNoFee, 400_000)
	swNoFee.Funding.TxID = txidNoFee
	bNoFee := &stubBackend{
		feeRateErr: errors.New("fee endpoint down"),
		utxos:      []chain.UTXO{{TxID: txidNoFee, Vout: 0, Value: 400_000, Status: chain.Status{Confirmed: true, BlockHeight: 100}}},
		rawTx:      map[string]string{txidNoFee: rawNoFee},
	}
	mNoFee := newManager(t, bNoFee)
	_ = mNoFee.Store.Save(swNoFee)
	if _, err := mNoFee.Redeem(t.Context(), swNoFee.ID, ""); err == nil || !strings.Contains(err.Error(), "fee estimate") {
		t.Fatalf("Manager.Redeem fell back to 2 sat/vB on fee error for secret-revealing redeem: %v", err)
	}
	// Zero fee rate without error must also be refused for secret-revealing redeem.
	bNoFee.feeRateErr = nil
	bNoFee.feeRate = 0
	if _, err := mNoFee.Redeem(t.Context(), swNoFee.ID, ""); err == nil || !strings.Contains(err.Error(), "fee estimate") {
		t.Fatalf("Manager.Redeem accepted 0 sat/vB for secret-revealing redeem: %v", err)
	}
	if bNoFee.broadcasts != 0 {
		t.Fatalf("fee-estimate refusal broadcast %d tx", bNoFee.broadcasts)
	}
	// Participant redeem with fee error MUST STILL SUCCEED using 2 sat/vB fallback.
	swPartFee, pkPF := mkSwap("aa1100000000000c", RoleParticipant, lockSafe, StateFunded,
		&FundingOutput{Vout: 0, Value: 400_000, Confirmed: true, BlockHeight: 100, Confirmations: 1})
	rawPF, txidPF := fundingTxPaying(t, pkPF, 400_000)
	swPartFee.Funding.TxID = txidPF
	bPF := &stubBackend{feeRateErr: errors.New("fee endpoint down"), rawTx: map[string]string{txidPF: rawPF}}
	mPF := newManager(t, bPF)
	_ = mPF.Store.Save(swPartFee)
	if got, err := mPF.Redeem(t.Context(), swPartFee.ID, ""); err != nil || got.State != StateRedeemed || bPF.broadcasts != 1 {
		t.Fatalf("participant redeem failed on fee error: got=%+v err=%v broadcasts=%d", got, err, bPF.broadcasts)
	}

	// Real chain.Client.FeeRate tests:
	//  - {} returns ErrNoFeeEstimate (refused on mainnet secret-revealing redeem,
	//    allowed with 2.0 sat/vB floor on regtest)
	//  - {"1008": 1.1} (distant 1-week target) returns ErrNoFeeEstimate for target=3
	//  - {"1": 80, "2": 60} picks faster target 2 -> 60 sat/vB!
	feeResp := `{}`
	mainDest := "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
	mainContract, _ := BuildContract(refundKey.PKH, redeemKey.PKH, lockSafe, hash)
	mainAddr, _ := ContractAddress(mainContract, &chaincfg.MainNetParams)
	mainPK, _ := contractPkScript(mainContract, &chaincfg.MainNetParams)
	mainRaw, mainTxID := fundingTxPaying(t, mainPK, 400_000)
	esploraBroadcasts := 0
	esploraSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/fee-estimates":
			fmt.Fprint(w, feeResp)
		case strings.HasSuffix(r.URL.Path, "/utxo"):
			fmt.Fprintf(w, `[{"txid":%q,"vout":0,"value":400000,"status":{"confirmed":true,"block_height":100}}]`, mainTxID)
		case r.URL.Path == "/blocks/tip/height":
			fmt.Fprint(w, "101")
		case r.URL.Path == "/tx/"+mainTxID+"/hex":
			fmt.Fprint(w, mainRaw)
		case r.URL.Path == "/tx" && r.Method == http.MethodPost:
			esploraBroadcasts++
			fmt.Fprint(w, strings.Repeat("ab", 32))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(esploraSrv.Close)
	realClient := chain.New(esploraSrv.URL)
	if _, err := realClient.FeeRate(t.Context(), 3); !errors.Is(err, chain.ErrNoFeeEstimate) {
		t.Fatalf("empty /fee-estimates returned err=%v, want ErrNoFeeEstimate", err)
	}
	feeResp = `{"1008":1.1}`
	if _, err := realClient.FeeRate(t.Context(), 3); !errors.Is(err, chain.ErrNoFeeEstimate) {
		t.Fatalf("distant 1008-block estimate returned err=%v, want ErrNoFeeEstimate", err)
	}
	feeResp = `{"1":80,"2":60}`
	if rate, err := realClient.FeeRate(t.Context(), 3); err != nil || rate != 60 {
		t.Fatalf("faster-target estimate returned (%v, %v), want (60, nil)", rate, err)
	}
	// Through Manager.Redeem on mainnet with real chain.Client: {} and {"1008":1.1}
	// must refuse with 0 broadcasts!
	mMain := &Manager{Store: NewStore(NewMemStorage()), Chain: realClient, Network: "mainnet"}
	swMain := &Swap{
		ID: "aa1100000000000d", Network: "mainnet", Role: RoleInitiator, Leg: LegReceive,
		State: StateFunded, Key: redeemKey, Secret: secret, SecretHash: hash, AmountSats: 400_000,
		Contract: mainContract, ContractAddr: mainAddr.String(), DestAddr: mainDest,
		LockTime: lockSafe,
		Funding: &FundingOutput{
			TxID: mainTxID, Vout: 0, Value: 400_000, Confirmed: true,
			BlockHeight: 100, Confirmations: 2, PkScriptHex: hex.EncodeToString(mainPK),
		},
	}
	_ = mMain.Store.Save(swMain)
	for _, body := range []string{`{}`, `{"1008":1.1}`} {
		feeResp = body
		if _, err := mMain.Redeem(t.Context(), swMain.ID, ""); err == nil || !errors.Is(err, chain.ErrNoFeeEstimate) {
			t.Fatalf("mainnet Redeem with /fee-estimates=%s returned %v, want ErrNoFeeEstimate refusal", body, err)
		}
	}
	if esploraBroadcasts != 0 {
		t.Fatalf("mainnet fee-estimate refusals broadcast %d tx", esploraBroadcasts)
	}
	// With {"1":80,"2":60}, mainnet Redeem uses 60 sat/vB and succeeds.
	feeResp = `{"1":80,"2":60}`
	if got, err := mMain.Redeem(t.Context(), swMain.ID, ""); err != nil || got.State != StateRedeemed || esploraBroadcasts != 1 {
		t.Fatalf("mainnet Redeem with valid faster target: got=%+v err=%v broadcasts=%d", got, err, esploraBroadcasts)
	}

	// Empty Network is treated as mainnet (refuses ErrNoFeeEstimate), while
	// explicit test network (regtest) allows ErrNoFeeEstimate 2.0 sat/vB floor.
	feeResp = `{}`
	swEmptyNet := &Swap{
		ID: "aa1100000000000e", Network: "", Role: RoleInitiator, Leg: LegReceive,
		State: StateFunded, Key: redeemKey, Secret: secret, SecretHash: hash, AmountSats: 400_000,
		Contract: mainContract, ContractAddr: mainAddr.String(), DestAddr: mainDest,
		LockTime: lockSafe,
		Funding: &FundingOutput{
			TxID: mainTxID, Vout: 0, Value: 400_000, Confirmed: true,
			BlockHeight: 100, Confirmations: 2, PkScriptHex: hex.EncodeToString(mainPK),
		},
	}
	_ = mMain.Store.Save(swEmptyNet)
	if _, err := mMain.Redeem(t.Context(), swEmptyNet.ID, ""); err == nil || !errors.Is(err, chain.ErrNoFeeEstimate) {
		t.Fatalf("empty-network Redeem with empty /fee-estimates = %v, want ErrNoFeeEstimate refusal", err)
	}
	swRegFee, pkRegFee := mkSwap("aa1100000000000f", RoleInitiator, lockSafe, StateFunded,
		&FundingOutput{Vout: 0, Value: 400_000, Confirmed: true, BlockHeight: 100, Confirmations: 2})
	rawRegFee, txidRegFee := fundingTxPaying(t, pkRegFee, 400_000)
	swRegFee.Funding.TxID = txidRegFee
	bRegFee := &stubBackend{
		feeRateErr: chain.ErrNoFeeEstimate,
		utxos:      []chain.UTXO{{TxID: txidRegFee, Vout: 0, Value: 400_000, Status: chain.Status{Confirmed: true, BlockHeight: 100}}},
		rawTx:      map[string]string{txidRegFee: rawRegFee},
	}
	mRegFee := newManager(t, bRegFee)
	_ = mRegFee.Store.Save(swRegFee)
	if got, err := mRegFee.Redeem(t.Context(), swRegFee.ID, ""); err != nil || got.State != StateRedeemed || bRegFee.broadcasts != 1 {
		t.Fatalf("regtest Redeem with ErrNoFeeEstimate failed: got=%+v err=%v broadcasts=%d", got, err, bRegFee.broadcasts)
	}

	// 9b. Second RedeemBlockerAt check AFTER chain round-trip: clock crosses
	// into RedeemSafetyMargin while AddressUTXOs is in flight -> refused with
	// 0 broadcasts.
	curTime := now
	swRace, pkRace := mkSwap("aa11000000000010", RoleInitiator, now.Add(RedeemSafetyMargin+5*time.Minute).Unix(), StateFunded,
		&FundingOutput{Vout: 0, Value: 400_000, Confirmed: true, BlockHeight: 100, Confirmations: 2})
	rawRace, txidRace := fundingTxPaying(t, pkRace, 400_000)
	swRace.Funding.TxID = txidRace
	bRace := &stubBackend{
		feeRate: 2,
		utxos:   []chain.UTXO{{TxID: txidRace, Vout: 0, Value: 400_000, Status: chain.Status{Confirmed: true, BlockHeight: 100}}},
		rawTx:   map[string]string{txidRace: rawRace},
		onUTXOs: func() { curTime = curTime.Add(10 * time.Minute) },
	}
	mRace := newManager(t, bRace)
	mRace.now = func() time.Time { return curTime }
	_ = mRace.Store.Save(swRace)
	if _, err := mRace.Redeem(t.Context(), swRace.ID, ""); err == nil || !strings.Contains(err.Error(), "safety margin") {
		t.Fatalf("Redeem missed safety-margin expiry occurring during chain round-trip: %v", err)
	}
	if bRace.broadcasts != 0 {
		t.Fatalf("post-round-trip safety-margin refusal broadcast %d tx", bRace.broadcasts)
	}

	// 9c. Failed broadcast records latest attempt on RedeemTx (updating on
	// retry at higher fee), leaves State=StateFunded, exports redeemAttemptTxid
	// (NOT redeemTxid) in handleRecovery, and offline Rebuild STILL requires
	// consent when timelock risk applies.
	swFail, pkFail := mkSwap("aa11000000000011", RoleInitiator, lockSafe, StateFunded,
		&FundingOutput{Vout: 0, Value: 400_000, Confirmed: true, BlockHeight: 100, Confirmations: 2})
	rawFail, txidFail := fundingTxPaying(t, pkFail, 400_000)
	swFail.Funding.TxID = txidFail
	bFail := &stubBackend{
		feeRate:      5,
		broadcastErr: errors.New("broadcast rejected (400)"),
		utxos:        []chain.UTXO{{TxID: txidFail, Vout: 0, Value: 400_000, Status: chain.Status{Confirmed: true, BlockHeight: 100}}},
		rawTx:        map[string]string{txidFail: rawFail},
	}
	mFail := newManager(t, bFail)
	_ = mFail.Store.Save(swFail)
	if _, err := mFail.Redeem(t.Context(), swFail.ID, ""); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("first failed broadcast returned %v, want 400 error", err)
	}
	after1, _ := mFail.Store.Load(swFail.ID)
	if after1.State != StateFunded || after1.RedeemTx == nil {
		t.Fatalf("failed broadcast left state=%q redeemTx=%+v", after1.State, after1.RedeemTx)
	}
	firstAttemptID := after1.RedeemTx.TxID
	// Retry at a higher fee rate: must overwrite RedeemTx with the newer attempt.
	bFail.feeRate = 50
	if _, err := mFail.Redeem(t.Context(), swFail.ID, ""); err == nil {
		t.Fatal("second failed broadcast unexpectedly succeeded")
	}
	after2, _ := mFail.Store.Load(swFail.ID)
	if after2.State != StateFunded || after2.RedeemTx == nil || after2.RedeemTx.TxID == firstAttemptID {
		t.Fatalf("retry did not update RedeemTx to latest attempt: first=%q second=%+v", firstAttemptID, after2.RedeemTx)
	}
	// Move locktime into the last hour and verify handleRecovery + Rebuild keep
	// all risk checks (must NOT treat failed attempt as proven secret publication).
	failContractPast, _ := BuildContract(refundKey.PKH, redeemKey.PKH, lockPast, hash)
	failAddrPast, _ := ContractAddress(failContractPast, params)
	failPKPast, _ := contractPkScript(failContractPast, params)
	after2.Contract = failContractPast
	after2.ContractAddr = failAddrPast.String()
	after2.LockTime = lockPast
	after2.Funding.PkScriptHex = hex.EncodeToString(failPKPast)
	if err := mFail.Store.Save(after2); err != nil {
		t.Fatalf("Save after2: %v", err)
	}
	failAPI := &API{Store: mFail.Store}
	failBody, _ := json.Marshal(map[string]any{"id": swFail.ID})
	failRecRaw, err := handleRecovery(t.Context(), failAPI, failBody)
	if err != nil {
		t.Fatalf("handleRecovery failed-attempt: %v", err)
	}
	failRec := failRecRaw.(map[string]any)
	if _, hasConfirmed := failRec["redeemTxid"]; hasConfirmed {
		t.Fatalf("failed broadcast exported redeemTxid (switches off Rebuild risk checks): %+v", failRec)
	}
	if failRec["redeemAttemptTxid"] != after2.RedeemTx.TxID {
		t.Fatalf("failed broadcast did not export redeemAttemptTxid=%q: %+v", after2.RedeemTx.TxID, failRec)
	}
	failRecJSON, _ := json.Marshal(failRec)
	if _, err := Rebuild(RebuildRequest{File: string(failRecJSON), FeeRate: 25}); err == nil ||
		!strings.Contains(err.Error(), "redeem withheld") || !strings.Contains(err.Error(), after2.RedeemTx.TxID) {
		t.Fatalf("Rebuild on failed-attempt file bypassed risk check or omitted attempt txid: %v", err)
	}

	// 10. Refresh timelock-reached log message branches on RedeemRevealsSecret().
	swRefInit, pkRI := mkSwap("aa1100000000000b", RoleInitiator, lockPast, StateFunded,
		&FundingOutput{Vout: 0, Value: 400_000, Confirmed: true, BlockHeight: 100, Confirmations: 1})
	rawRI, txidRI := fundingTxPaying(t, pkRI, 400_000)
	swRefInit.Funding.TxID = txidRI
	bRI := &stubBackend{feeRate: 2, rawTx: map[string]string{txidRI: rawRI}}
	mRI := newManager(t, bRI)
	_ = mRI.Store.Save(swRefInit)
	gotRI, err := mRI.Refresh(t.Context(), swRefInit.ID)
	if err != nil {
		t.Fatalf("Refresh initiator expired: %v", err)
	}
	var sawDoNotRedeem bool
	for _, ev := range gotRI.Events {
		if strings.Contains(ev.Message, "Do not redeem") {
			sawDoNotRedeem = true
		}
		if strings.Contains(ev.Message, "do it immediately") {
			t.Fatalf("Refresh told initiator to redeem immediately after locktime: %q", ev.Message)
		}
	}
	if !sawDoNotRedeem {
		t.Fatalf("Refresh did not advise initiator not to redeem after locktime: %+v", gotRI.Events)
	}
}

// Recovery README text is tailored by leg (receive-leg files must never advise
// waiting for locktime to broadcast a refund), and offline Rebuild refuses a
// post-locktime (or near-locktime initiator) redeem without explicit consent.
func TestRecoveryReadmeByLegAndPostLocktimeRebuild(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	refundKey, redeemKey := mustKey(t), mustKey(t)
	secret, hash, _ := NewSecret()

	api := &API{Store: NewStore(NewMemStorage())}
	lockPast := time.Now().Add(-15 * time.Minute).Unix()
	lockNear := time.Now().Add(20 * time.Minute).Unix()

	// Helper to save a swap and call handleRecovery.
	getRec := func(id string, role Role, leg Leg, lock int64) map[string]any {
		t.Helper()
		key := redeemKey
		if leg == LegSend {
			key = refundKey
		}
		contract, _ := BuildContract(refundKey.PKH, redeemKey.PKH, lock, hash)
		addr, _ := ContractAddress(contract, params)
		pkScript, _ := contractPkScript(contract, params)
		sw := &Swap{
			ID: id, Network: "regtest", Role: role, Leg: leg, State: StateFunded,
			Key: key, SecretHash: hash, AmountSats: 400_000,
			Contract: contract, ContractAddr: addr.String(), DestAddr: regtestDest, LockTime: lock,
			Funding: &FundingOutput{
				TxID: "5ae77294d1bd1dea7fce8b235ae89b80585424aeaa907f181282db9ed9b9fd0a",
				Vout: 0, Value: 400_000, Confirmed: true, PkScriptHex: hex.EncodeToString(pkScript),
			},
		}
		if role == RoleInitiator {
			sw.Secret = secret
		}
		if err := api.Store.Save(sw); err != nil {
			t.Fatalf("Save: %v", err)
		}
		body, _ := json.Marshal(map[string]any{"id": id})
		res, err := handleRecovery(t.Context(), api, body)
		if err != nil {
			t.Fatalf("handleRecovery: %v", err)
		}
		return res.(map[string]any)
	}

	// Send-leg README mentions presignedRefundHex.
	sendRec := getRec("aa22000000000001", RoleParticipant, LegSend, lockPast)
	sendReadme := strings.Join(sendRec["README"].([]string), "\n")
	if !strings.Contains(sendReadme, "presignedRefundHex") {
		t.Fatalf("LegSend README missing refund instructions: %s", sendReadme)
	}

	// Initiator receive-leg README must NOT mention presignedRefundHex and MUST
	// warn against redeeming after lockTimeUTC while Zenon HTLC can be unlocked.
	initPastRec := getRec("aa22000000000002", RoleInitiator, LegReceive, lockPast)
	initReadme := strings.Join(initPastRec["README"].([]string), "\n")
	if strings.Contains(initReadme, "presignedRefundHex") {
		t.Fatalf("LegReceive initiator README mentions presignedRefundHex: %s", initReadme)
	}
	if !strings.Contains(initReadme, "REDEEMING PUBLISHES YOUR SECRET") || !strings.Contains(initReadme, "reclaim your ZNN") {
		t.Fatalf("LegReceive initiator README missing secret-publish / Zenon reclaim warning: %s", initReadme)
	}

	// Participant receive-leg README must NOT mention presignedRefundHex.
	partRec := getRec("aa22000000000003", RoleParticipant, LegReceive, lockNear)
	partReadme := strings.Join(partRec["README"].([]string), "\n")
	if strings.Contains(partReadme, "presignedRefundHex") {
		t.Fatalf("LegReceive participant README mentions presignedRefundHex: %s", partReadme)
	}

	// Offline Rebuild on post-locktime initiator file: refused without consent,
	// refused on blank fee rate even with consent, allowed with explicit rate + warning.
	initPastJSON, _ := json.Marshal(initPastRec)
	if _, err := Rebuild(RebuildRequest{File: string(initPastJSON)}); err == nil ||
		!strings.Contains(err.Error(), "timelock") || !strings.Contains(err.Error(), "already broadcast") ||
		!strings.Contains(err.Error(), "checked an explorer") {
		t.Fatalf("post-locktime Rebuild without consent = %v, want timelock + all 3 override reasons", err)
	}
	if _, err := Rebuild(RebuildRequest{File: string(initPastJSON), AllowRiskyRedeem: true}); err == nil ||
		!strings.Contains(err.Error(), "explicit fee rate") {
		t.Fatalf("risky Rebuild with blank fee rate = %v, want explicit fee rate refusal", err)
	}
	res, err := Rebuild(RebuildRequest{File: string(initPastJSON), FeeRate: 15, AllowRiskyRedeem: true})
	if err != nil {
		t.Fatalf("post-locktime Rebuild with consent failed: %v", err)
	}
	if res.Action != "redeem" || !strings.Contains(res.Warning, "RISKY REDEEM") || !strings.Contains(res.Warning, "Zenon") {
		t.Fatalf("post-locktime Rebuild result missing expected warning: %+v", res)
	}

	// Offline Rebuild on near-locktime initiator file: refused without consent,
	// allowed with explicit rate + warning when confirmed.
	initNearRec := getRec("aa22000000000004", RoleInitiator, LegReceive, lockNear)
	initNearJSON, _ := json.Marshal(initNearRec)
	if _, err := Rebuild(RebuildRequest{File: string(initNearJSON)}); err == nil ||
		!strings.Contains(err.Error(), "safety margin") {
		t.Fatalf("near-locktime initiator Rebuild without consent = %v, want safety margin refusal", err)
	}
	resNear, err := Rebuild(RebuildRequest{File: string(initNearJSON), FeeRate: 15, AllowRiskyRedeem: true})
	if err != nil || !strings.Contains(resNear.Warning, "RISKY REDEEM") {
		t.Fatalf("near-locktime initiator Rebuild with consent: res=%+v err=%v", resNear, err)
	}

	// Legacy recovery file with NO role field but secretHex embedded in the file:
	// fallback must still treat it as revealsOwnSecret and refuse near-locktime!
	noRoleRec := make(map[string]any, len(initNearRec))
	for k, v := range initNearRec {
		noRoleRec[k] = v
	}
	delete(noRoleRec, "role")
	noRoleJSON, _ := json.Marshal(noRoleRec)
	if _, err := Rebuild(RebuildRequest{File: string(noRoleJSON)}); err == nil || !strings.Contains(err.Error(), "safety margin") {
		t.Fatalf("roleless initiator recovery file bypassed near-locktime refusal: %v", err)
	}

	// Offline Rebuild on near-locktime (pre-locktime) participant file with
	// supplied preimage AND unconfirmed funding: still allowed without consent
	// or warning because the participant's secret is already public.
	partUnconfRec := make(map[string]any, len(partRec))
	for k, v := range partRec {
		partUnconfRec[k] = v
	}
	partUnconfFunding := *(partRec["funding"].(*FundingOutput))
	partUnconfFunding.Confirmed = false
	partUnconfRec["funding"] = &partUnconfFunding
	partNearJSON, _ := json.Marshal(partUnconfRec)
	resPart, err := Rebuild(RebuildRequest{File: string(partNearJSON), SecretHex: hex.EncodeToString(secret)})
	if err != nil || resPart.Action != "redeem" || resPart.Warning != "" {
		t.Fatalf("near-locktime unconfirmed participant Rebuild: res=%+v err=%v", resPart, err)
	}

	// Offline Rebuild on POST-LOCKTIME participant file: refused without consent
	// (refund race!), allowed with explicit rate + warning when AllowRiskyRedeem is true.
	partPastRec := getRec("aa22000000000005", RoleParticipant, LegReceive, lockPast)
	partPastJSON, _ := json.Marshal(partPastRec)
	if _, err := Rebuild(RebuildRequest{File: string(partPastJSON), SecretHex: hex.EncodeToString(secret)}); err == nil ||
		!strings.Contains(err.Error(), "timelock") {
		t.Fatalf("post-locktime participant Rebuild without consent = %v, want timelock refusal", err)
	}
	resPartPast, err := Rebuild(RebuildRequest{File: string(partPastJSON), SecretHex: hex.EncodeToString(secret), FeeRate: 15, AllowRiskyRedeem: true})
	if err != nil || resPartPast.Action != "redeem" || !strings.Contains(resPartPast.Warning, "RISKY REDEEM") {
		t.Fatalf("post-locktime participant Rebuild with consent: res=%+v err=%v", resPartPast, err)
	}

	// Offline Rebuild on initiator file with unconfirmed funding OR short funding:
	// refused without consent, allowed with explicit rate + warning when AllowRiskyRedeem is true.
	lockSafe := time.Now().Add(48 * time.Hour).Unix()
	initSafeRec := getRec("aa22000000000006", RoleInitiator, LegReceive, lockSafe)
	unconfRec := make(map[string]any, len(initSafeRec))
	for k, v := range initSafeRec {
		unconfRec[k] = v
	}
	unconfFunding := *(initSafeRec["funding"].(*FundingOutput))
	unconfFunding.Confirmed = false
	unconfRec["funding"] = &unconfFunding
	unconfJSON, _ := json.Marshal(unconfRec)
	if _, err := Rebuild(RebuildRequest{File: string(unconfJSON)}); err == nil ||
		!strings.Contains(err.Error(), "unconfirmed") {
		t.Fatalf("unconfirmed initiator Rebuild without consent = %v, want unconfirmed refusal", err)
	}
	if resU, err := Rebuild(RebuildRequest{File: string(unconfJSON), FeeRate: 15, AllowRiskyRedeem: true}); err != nil || !strings.Contains(resU.Warning, "unconfirmed") {
		t.Fatalf("unconfirmed initiator Rebuild with consent: res=%+v err=%v", resU, err)
	}

	shortRec := make(map[string]any, len(initSafeRec))
	for k, v := range initSafeRec {
		shortRec[k] = v
	}
	shortFunding := *(initSafeRec["funding"].(*FundingOutput))
	shortFunding.Value = 150_000
	shortRec["funding"] = &shortFunding
	shortJSON, _ := json.Marshal(shortRec)
	if _, err := Rebuild(RebuildRequest{File: string(shortJSON)}); err == nil ||
		!strings.Contains(err.Error(), "short funding") {
		t.Fatalf("short-funded initiator Rebuild without consent = %v, want short funding refusal", err)
	}
	if resS, err := Rebuild(RebuildRequest{File: string(shortJSON), FeeRate: 15, AllowRiskyRedeem: true}); err != nil || !strings.Contains(resS.Warning, "short funding") {
		t.Fatalf("short-funded initiator Rebuild with consent: res=%+v err=%v", resS, err)
	}

	// Fee-bumping a stuck redeem: save a real swap with StateRedeemed + RedeemTx
	// set so handleRecovery ITSELF populates redeemTxid; Rebuild requires an
	// explicit fee rate and then builds immediately with FEE-BUMP REPLACEMENT REDEEM warning.
	bumpSw, _ := api.Store.Load("aa22000000000002")
	bumpSw.State = StateRedeemed
	bumpSw.RedeemTx = &SpendResult{TxID: strings.Repeat("aa", 32), Fee: 600, VSize: 300, Value: 399_400}
	if err := api.Store.Save(bumpSw); err != nil {
		t.Fatalf("Save bumpSw: %v", err)
	}
	bumpBody, _ := json.Marshal(map[string]any{"id": bumpSw.ID})
	bumpRecRaw, err := handleRecovery(t.Context(), api, bumpBody)
	if err != nil {
		t.Fatalf("handleRecovery bumpSw: %v", err)
	}
	bumpRecMap := bumpRecRaw.(map[string]any)
	if bumpRecMap["redeemTxid"] != strings.Repeat("aa", 32) {
		t.Fatalf("handleRecovery did not emit redeemTxid: %+v", bumpRecMap)
	}
	bumpJSON, _ := json.Marshal(bumpRecMap)
	if _, err := Rebuild(RebuildRequest{File: string(bumpJSON)}); err == nil || !strings.Contains(err.Error(), "explicit higher fee rate") {
		t.Fatalf("fee-bump Rebuild with blank fee rate = %v, want explicit higher fee rate refusal", err)
	}
	resBump, err := Rebuild(RebuildRequest{File: string(bumpJSON), FeeRate: 25})
	if err != nil || resBump.Action != "redeem" || !strings.Contains(resBump.Warning, "FEE-BUMP REPLACEMENT REDEEM") {
		t.Fatalf("already-broadcast fee-bump Rebuild: res=%+v err=%v", resBump, err)
	}
}

// X-c1ade0aea2: A funding output that the initiator redeems BEFORE the victim's
// first Refresh is omitted from AddressUTXOs. Refresh must discover it via
// AddressTxs (and via FundingBroadcast fallback when AddressTxs fails), adopt
// the output, run OutspendOf + absorbSpend, and extract the secret.
func TestRefreshDiscoversAlreadySpentFundingAndExtractsSecret(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	refundKey, redeemKey := mustKey(t), mustKey(t)
	secret, hash, _ := NewSecret()
	lock := time.Now().Add(24 * time.Hour).Unix()
	contract, _ := BuildContract(refundKey.PKH, redeemKey.PKH, lock, hash)
	addr, _ := ContractAddress(contract, params)
	pkScript, _ := contractPkScript(contract, params)
	fundHex, fundTxID := fundingTxPaying(t, pkScript, 400_000)

	funding := FundingOutput{
		TxID: fundTxID, Vout: 0, Value: 400_000,
		Confirmed: true, PkScriptHex: hex.EncodeToString(pkScript),
	}
	redeemSpend, err := BuildRedeem(contract, funding, redeemKey, secret, regtestDest, 5.0, params)
	if err != nil {
		t.Fatalf("BuildRedeem: %v", err)
	}

	// 1. Discovered via AddressTxs (AddressUTXOs is empty because already spent!).
	b1 := &stubBackend{
		feeRate: 2,
		utxos:   nil, // already spent!
		addrTxs: []chain.Tx{{
			TxID:   fundTxID,
			Status: chain.Status{Confirmed: true, BlockHeight: 99},
			Vout:   []chain.Vout{{ScriptPubKey: hex.EncodeToString(pkScript), ScriptPubKeyAddress: addr.String(), Value: 400_000}},
		}},
		outspend: chain.Outspend{Spent: true, TxID: redeemSpend.TxID, Status: chain.Status{Confirmed: true, BlockHeight: 100}},
		rawTx:    map[string]string{fundTxID: fundHex, redeemSpend.TxID: redeemSpend.RawHex},
		txStatus: map[string]chain.Status{
			fundTxID:         {Confirmed: true, BlockHeight: 99},
			redeemSpend.TxID: {Confirmed: true, BlockHeight: 100},
		},
	}
	m1 := newManager(t, b1)
	sw1 := &Swap{
		ID: "f801000000000001", Network: "regtest", Role: RoleParticipant, Leg: LegSend,
		State: StateAwaitingFunding, Key: refundKey, CounterpartyPKH: redeemKey.PKH,
		SecretHash: hash, AmountSats: 400_000, Contract: contract, ContractAddr: addr.String(),
		DestAddr: regtestDest, LockTime: lock,
	}
	_ = m1.Store.Save(sw1)
	got1, err := m1.Refresh(t.Context(), sw1.ID)
	if err != nil {
		t.Fatalf("Refresh via AddressTxs: %v", err)
	}
	if got1.State != StateRedeemed || !bytes.Equal(got1.Secret, secret) {
		t.Fatalf("already-spent funding via AddressTxs missed secret: state=%q secret=%x", got1.State, got1.Secret)
	}
	if got1.SpendPending {
		t.Fatal("confirmed spend left SpendPending=true")
	}

	// 2. Discovered via FundingBroadcast fallback when AddressTxs fails.
	b2 := &stubBackend{
		feeRate:    2,
		utxos:      nil,
		addrTxsErr: errors.New("address txs unavailable"),
		outspend:   chain.Outspend{Spent: true, TxID: redeemSpend.TxID, Status: chain.Status{Confirmed: false}},
		rawTx:      map[string]string{fundTxID: fundHex, redeemSpend.TxID: redeemSpend.RawHex},
	}
	m2 := newManager(t, b2)
	sw2 := &Swap{
		ID: "f801000000000002", Network: "regtest", Role: RoleParticipant, Leg: LegSend,
		State: StateAwaitingFunding, Key: refundKey, CounterpartyPKH: redeemKey.PKH,
		SecretHash: hash, AmountSats: 400_000, Contract: contract, ContractAddr: addr.String(),
		DestAddr: regtestDest, LockTime: lock,
		FundingBroadcast: &FundingBroadcast{TxID: fundTxID, At: time.Now().UTC()},
	}
	_ = m2.Store.Save(sw2)
	got2, err := m2.Refresh(t.Context(), sw2.ID)
	if err != nil {
		t.Fatalf("Refresh via FundingBroadcast fallback: %v", err)
	}
	if got2.State != StateRedeemed || !bytes.Equal(got2.Secret, secret) || !got2.SpendPending {
		t.Fatalf("FundingBroadcast fallback: state=%q secret=%x pending=%v",
			got2.State, got2.Secret, got2.SpendPending)
	}

	// 3. Real Esplora client AddressTxs decoding and invalid-txid refusal.
	var respBody string
	esploraSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/address/"+addr.String()+"/txs" {
			fmt.Fprint(w, respBody)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(esploraSrv.Close)
	client := chain.New(esploraSrv.URL)
	respBody = fmt.Sprintf(`[{"txid":%q,"status":{"confirmed":true,"block_height":99},"vout":[{"scriptpubkey":%q,"scriptpubkey_address":%q,"value":400000}]}]`,
		fundTxID, hex.EncodeToString(pkScript), addr.String())
	txs, err := client.AddressTxs(t.Context(), addr.String())
	if err != nil || len(txs) != 1 || len(txs[0].Vout) != 1 || txs[0].Vout[0].Value != 400_000 {
		t.Fatalf("Esplora AddressTxs valid = (%+v, %v)", txs, err)
	}
	respBody = `[{"txid":"not-a-txid","vout":[]}]`
	if _, err := client.AddressTxs(t.Context(), addr.String()); err == nil {
		t.Fatal("Esplora AddressTxs accepted malformed txid")
	}
}

// F-2470b8388b, X-3ecdf73bfc, X-b90c8f6b4b, X-4bc34569f3:
// Broadcast spends stay pending (not settled, key still protected, fee-bumpable,
// and actively polled by Refresh) until confirmed. Covers:
//   - Refund rebuilds at current fast 3-block fee rate when higher than pre-signed;
//   - Unconfirmed Refund replaced by counterparty Redeem -> Refresh extracts secret
//     and transitions to StateRedeemed;
//   - Unconfirmed Redeem can be bumped via RBF (auto or explicit rate), reverts
//     if dropped from mempool, flips to StateRefunded if counterparty refund mines,
//     and settles only once confirmed.
func TestSpendLifecycleConfirmationReplacementAndFeeBump(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	refundKey, redeemKey := mustKey(t), mustKey(t)
	secret, hash, _ := NewSecret()
	lockPast := time.Now().Add(-2 * time.Hour).Unix()
	contract, _ := BuildContract(refundKey.PKH, redeemKey.PKH, lockPast, hash)
	addr, _ := ContractAddress(contract, params)
	pkScript, _ := contractPkScript(contract, params)
	fundHex, fundTxID := fundingTxPaying(t, pkScript, 400_000)

	funding := &FundingOutput{
		TxID: fundTxID, Vout: 0, Value: 400_000,
		Confirmed: true, BlockHeight: 99, Confirmations: 2,
		PkScriptHex: hex.EncodeToString(pkScript),
	}
	// Pre-signed refund signed at 2 sat/vB when funding arrived.
	presignedRefund, err := BuildRefund(contract, *funding, refundKey, regtestDest, 2.0, params)
	if err != nil {
		t.Fatalf("BuildRefund presigned: %v", err)
	}
	// Counterparty's higher-fee redeem that replaces the unconfirmed refund.
	peerRedeem, err := BuildRedeem(contract, *funding, redeemKey, secret, regtestDest, 40.0, params)
	if err != nil {
		t.Fatalf("BuildRedeem peer: %v", err)
	}

	// 1. Refund rebuilds at current 25 sat/vB instead of broadcasting stale 2 sat/vB presigned.
	bRef := &stubBackend{
		feeRate: 25,
		rawTx:   map[string]string{fundTxID: fundHex, peerRedeem.TxID: peerRedeem.RawHex},
		txStatus: map[string]chain.Status{
			fundTxID: {Confirmed: true, BlockHeight: 99},
		},
	}
	mRef := newManager(t, bRef)
	swSend := &Swap{
		ID: "f802000000000001", Network: "regtest", Role: RoleParticipant, Leg: LegSend,
		State: StateExpired, Key: refundKey, CounterpartyPKH: redeemKey.PKH,
		SecretHash: hash, AmountSats: 400_000, Contract: contract, ContractAddr: addr.String(),
		DestAddr: regtestDest, LockTime: lockPast, Funding: funding, RefundTx: presignedRefund,
	}
	_ = mRef.Store.Save(swSend)
	refunded, err := mRef.Refund(t.Context(), swSend.ID, "")
	if err != nil {
		t.Fatalf("Refund: %v", err)
	}
	if refunded.RefundTx.TxID == presignedRefund.TxID || refunded.RefundTx.Fee <= presignedRefund.Fee*5 {
		t.Fatalf("Refund reused stale low-fee presigned tx: fee=%d (presigned=%d)", refunded.RefundTx.Fee, presignedRefund.Fee)
	}
	if !refunded.SpendPending || refunded.Settled() || refunded.DeletionRisk() == "" || !view(refunded).Refundable {
		t.Fatalf("unconfirmed refund marked terminal: pending=%v settled=%v risk=%q refundable=%v",
			refunded.SpendPending, refunded.Settled(), refunded.DeletionRisk(), view(refunded).Refundable)
	}

	// Bumping the unconfirmed refund refuses a lower rate and succeeds at a higher rate.
	if _, err := mRef.RefundAt(t.Context(), swSend.ID, "", 10); err == nil {
		t.Fatal("RefundAt accepted lower fee rate than previous unconfirmed refund")
	}
	bumpedRef, err := mRef.RefundAt(t.Context(), swSend.ID, "", 0) // auto bump >= prev+1
	if err != nil || bumpedRef.RefundTx.Fee <= refunded.RefundTx.Fee {
		t.Fatalf("auto RefundAt bump failed: got=%+v err=%v", bumpedRef, err)
	}

	// Counterparty replaces our unconfirmed refund with a higher-fee REDEEM:
	// Refresh MUST still poll OutspendOf, extract the secret, and flip State to StateRedeemed!
	bRef.outspend = chain.Outspend{Spent: true, TxID: peerRedeem.TxID, Status: chain.Status{Confirmed: true, BlockHeight: 100}}
	bRef.txStatus[peerRedeem.TxID] = chain.Status{Confirmed: true, BlockHeight: 100}
	afterReplace, err := mRef.Refresh(t.Context(), swSend.ID)
	if err != nil {
		t.Fatalf("Refresh after counterparty redeem replaced refund: %v", err)
	}
	if afterReplace.State != StateRedeemed || !bytes.Equal(afterReplace.Secret, secret) || afterReplace.SpendPending {
		t.Fatalf("Refresh missed counterparty redeem replacing unconfirmed refund: state=%q secret=%x pending=%v",
			afterReplace.State, afterReplace.Secret, afterReplace.SpendPending)
	}

	// 2. Initiator Redeem stays pending until confirmed, can bump fee, reverts on
	// eviction, and settles once confirmed.
	bRed := &stubBackend{
		feeRate:  5,
		utxos:    []chain.UTXO{{TxID: fundTxID, Vout: 0, Value: 400_000, Status: chain.Status{Confirmed: true, BlockHeight: 99}}},
		rawTx:    map[string]string{fundTxID: fundHex},
		txStatus: map[string]chain.Status{fundTxID: {Confirmed: true, BlockHeight: 99}},
	}
	mRed := newManager(t, bRed)
	fundingConf := *funding
	fundingConf.Confirmations = 2
	swRecv := &Swap{
		ID: "f802000000000002", Network: "regtest", Role: RoleInitiator, Leg: LegReceive,
		State: StateFunded, Key: redeemKey, CounterpartyPKH: refundKey.PKH,
		Secret: secret, SecretHash: hash, AmountSats: 400_000, Contract: contract,
		ContractAddr: addr.String(), DestAddr: regtestDest, LockTime: time.Now().Add(12 * time.Hour).Unix(),
		Funding: &fundingConf,
	}
	_ = mRed.Store.Save(swRecv)
	red1, err := mRed.Redeem(t.Context(), swRecv.ID, "")
	if err != nil {
		t.Fatalf("Redeem: %v", err)
	}
	if !red1.SpendPending || red1.Settled() || red1.DeletionRisk() == "" {
		t.Fatalf("unconfirmed redeem marked terminal: pending=%v settled=%v risk=%q",
			red1.SpendPending, red1.Settled(), red1.DeletionRisk())
	}
	if _, err := mRed.RedeemAt(t.Context(), swRecv.ID, "", 5); err == nil {
		t.Fatal("RedeemAt accepted equal fee rate on bump")
	}
	red2, err := mRed.RedeemAt(t.Context(), swRecv.ID, "", 20)
	if err != nil || red2.RedeemTx.Fee <= red1.RedeemTx.Fee {
		t.Fatalf("explicit RedeemAt bump failed: got=%+v err=%v", red2, err)
	}
	// Eviction: OutspendOf says Spent=false -> returns to working state StateFunded!
	bRed.outspend = chain.Outspend{Spent: false}
	evicted, err := mRed.Refresh(t.Context(), swRecv.ID)
	if err != nil {
		t.Fatalf("Refresh on evicted redeem: %v", err)
	}
	if evicted.State != StateFunded || evicted.SpendPending || evicted.SpendTxID != "" {
		t.Fatalf("evicted redeem stayed stuck: state=%q pending=%v spendTxid=%q",
			evicted.State, evicted.SpendPending, evicted.SpendTxID)
	}
	// Re-broadcast and confirm -> SpendPending clears, Settled()=true, DeletionRisk()="".
	red3, err := mRed.RedeemAt(t.Context(), swRecv.ID, "", 30)
	if err != nil {
		t.Fatalf("re-broadcast Redeem: %v", err)
	}
	bRed.outspend = chain.Outspend{Spent: true, TxID: red3.RedeemTx.TxID, Status: chain.Status{Confirmed: true, BlockHeight: 100}}
	bRed.txStatus[red3.RedeemTx.TxID] = chain.Status{Confirmed: true, BlockHeight: 100}
	confirmed, err := mRed.Refresh(t.Context(), swRecv.ID)
	if err != nil {
		t.Fatalf("Refresh confirmed redeem: %v", err)
	}
	if confirmed.SpendPending || !confirmed.Settled() || confirmed.DeletionRisk() != "" {
		t.Fatalf("confirmed redeem did not settle: pending=%v settled=%v risk=%q",
			confirmed.SpendPending, confirmed.Settled(), confirmed.DeletionRisk())
	}
	if _, err := mRed.Redeem(t.Context(), swRecv.ID, ""); err == nil {
		t.Fatal("Redeem allowed broadcasting after spend already confirmed")
	}
}

// F-60bcaec76f: Unconfirmed funding is never permanent. Refresh prefers
// confirmed outputs and FundingBroadcast over larger unconfirmed decoys, and
// rescans when an adopted unconfirmed output is replaced or dropped.
func TestRefreshRescansReplacedUnconfirmedFundingAndPrefersConfirmedOrOwnBroadcast(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	refundKey, redeemKey := mustKey(t), mustKey(t)
	_, hash, _ := NewSecret()
	lock := time.Now().Add(24 * time.Hour).Unix()
	contract, _ := BuildContract(refundKey.PKH, redeemKey.PKH, lock, hash)
	addr, _ := ContractAddress(contract, params)
	pkScript, _ := contractPkScript(contract, params)

	realHex, realTxID := fundingTxPaying(t, pkScript, 400_000)
	decoyHex, decoyTxID := fundingTxPaying(t, pkScript, 405_000)

	// 1. Both unconfirmed, decoy is larger, but FundingBroadcast names realTxID ->
	// pickFunding MUST choose realTxID!
	b := &stubBackend{
		feeRate: 2,
		utxos: []chain.UTXO{
			{TxID: decoyTxID, Vout: 0, Value: 405_000, Status: chain.Status{Confirmed: false}},
			{TxID: realTxID, Vout: 0, Value: 400_000, Status: chain.Status{Confirmed: false}},
		},
		rawTx: map[string]string{realTxID: realHex, decoyTxID: decoyHex},
	}
	m := newManager(t, b)
	swOwn := &Swap{
		ID: "f803000000000001", Network: "regtest", Role: RoleParticipant, Leg: LegSend,
		State: StateAwaitingFunding, Key: refundKey, CounterpartyPKH: redeemKey.PKH,
		SecretHash: hash, AmountSats: 400_000, Contract: contract, ContractAddr: addr.String(),
		DestAddr: regtestDest, LockTime: lock,
		FundingBroadcast: &FundingBroadcast{TxID: realTxID, At: time.Now().UTC()},
	}
	_ = m.Store.Save(swOwn)
	gotOwn, err := m.Refresh(t.Context(), swOwn.ID)
	if err != nil {
		t.Fatalf("Refresh swOwn: %v", err)
	}
	if gotOwn.Funding == nil || gotOwn.Funding.TxID != realTxID {
		t.Fatalf("FundingBroadcast was displaced by larger unconfirmed decoy: %+v", gotOwn.Funding)
	}

	// 2. External payment (no FundingBroadcast): decoy arrives first (unconfirmed),
	// then decoy is RBF-dropped and realTxID arrives -> Refresh clears dead decoy
	// & its RefundTx and adopts realTxID!
	bExt := &stubBackend{
		feeRate: 2,
		utxos:   []chain.UTXO{{TxID: decoyTxID, Vout: 0, Value: 405_000, Status: chain.Status{Confirmed: false}}},
		rawTx:   map[string]string{realTxID: realHex, decoyTxID: decoyHex},
	}
	mExt := newManager(t, bExt)
	swExt := &Swap{
		ID: "f803000000000002", Network: "regtest", Role: RoleParticipant, Leg: LegSend,
		State: StateAwaitingFunding, Key: refundKey, CounterpartyPKH: redeemKey.PKH,
		SecretHash: hash, AmountSats: 400_000, Contract: contract, ContractAddr: addr.String(),
		DestAddr: regtestDest, LockTime: lock,
	}
	_ = mExt.Store.Save(swExt)
	got1, _ := mExt.Refresh(t.Context(), swExt.ID)
	if got1.Funding == nil || got1.Funding.TxID != decoyTxID || got1.RefundTx == nil {
		t.Fatalf("initial decoy adoption failed: funding=%+v refund=%+v", got1.Funding, got1.RefundTx)
	}
	oldRefundID := got1.RefundTx.TxID

	// Decoy disappears from UTXOs (evicted) and realTxID appears confirmed -> must switch!
	bExt.utxos = []chain.UTXO{{TxID: realTxID, Vout: 0, Value: 400_000, Status: chain.Status{Confirmed: true, BlockHeight: 100}}}
	bExt.txStatus = map[string]chain.Status{realTxID: {Confirmed: true, BlockHeight: 100}}
	got2, err := mExt.Refresh(t.Context(), swExt.ID)
	if err != nil {
		t.Fatalf("Refresh after decoy evicted: %v", err)
	}
	if got2.Funding == nil || got2.Funding.TxID != realTxID || !got2.Funding.Confirmed {
		t.Fatalf("Refresh stayed pinned to dead decoy outpoint: %+v", got2.Funding)
	}
	if got2.RefundTx == nil || got2.RefundTx.TxID == oldRefundID {
		t.Fatalf("Refresh did not re-sign refund for replacement funding: old=%q new=%+v", oldRefundID, got2.RefundTx)
	}
}

// X-14bd818f28: An invented spending transaction from a hostile Esplora server
// (either wrong txid or an invalid scriptSig referencing our funding outpoint)
// must NOT mark a live swap as StateRefunded; a genuine signed refund passes
// script execution and is accepted.
func TestAbsorbSpendValidatesTxHashAndContractScript(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	refundKey, redeemKey := mustKey(t), mustKey(t)
	_, hash, _ := NewSecret()
	lockPast := time.Now().Add(-2 * time.Hour).Unix()
	contract, _ := BuildContract(refundKey.PKH, redeemKey.PKH, lockPast, hash)
	addr, _ := ContractAddress(contract, params)
	pkScript, _ := contractPkScript(contract, params)
	fundHex, fundTxID := fundingTxPaying(t, pkScript, 400_000)

	funding := &FundingOutput{
		TxID: fundTxID, Vout: 0, Value: 400_000,
		Confirmed: true, BlockHeight: 99, Confirmations: 2,
		PkScriptHex: hex.EncodeToString(pkScript),
	}

	// Build a forged transaction that references our exact funding outpoint
	// with garbage signatureScript (does NOT satisfy contractPkScript!).
	fundHash, _ := chainhash.NewHashFromStr(fundTxID)
	forged := wire.NewMsgTx(txVersion)
	forged.LockTime = uint32(lockPast)
	forged.AddTxIn(&wire.TxIn{
		PreviousOutPoint: wire.OutPoint{Hash: *fundHash, Index: 0},
		SignatureScript:  []byte{0x01, 0x02, 0x03},
		Sequence:         0,
	})
	destScript, _ := addressScript(regtestDest, params)
	forged.AddTxOut(wire.NewTxOut(399_000, destScript))
	var forgedBuf bytes.Buffer
	_ = forged.Serialize(&forgedBuf)
	forgedHex := hex.EncodeToString(forgedBuf.Bytes())
	forgedTxID := forged.TxHash().String()

	// Also build a real signed refund to verify genuine refunds still pass!
	realRefund, err := BuildRefund(contract, *funding, refundKey, regtestDest, 2.0, params)
	if err != nil {
		t.Fatalf("BuildRefund: %v", err)
	}

	b := &stubBackend{
		feeRate: 2,
		rawTx: map[string]string{
			fundTxID:                 fundHex,
			forgedTxID:               forgedHex,
			strings.Repeat("ab", 32): realRefund.RawHex, // hash != named txid!
			realRefund.TxID:          realRefund.RawHex,
		},
		txStatus: map[string]chain.Status{
			fundTxID:        {Confirmed: true, BlockHeight: 99},
			realRefund.TxID: {Confirmed: true, BlockHeight: 100},
		},
	}
	m := newManager(t, b)
	sw := &Swap{
		ID: "f804000000000001", Network: "regtest", Role: RoleParticipant, Leg: LegReceive,
		State: StateFunded, Key: redeemKey, CounterpartyPKH: refundKey.PKH,
		SecretHash: hash, AmountSats: 400_000, Contract: contract, ContractAddr: addr.String(),
		DestAddr: regtestDest, LockTime: lockPast, Funding: funding,
	}
	_ = m.Store.Save(sw)

	// 1. Forged tx with matching txid and matching outpoint, but invalid script -> REFUSED!
	b.outspend = chain.Outspend{Spent: true, TxID: forgedTxID, Status: chain.Status{Confirmed: true, BlockHeight: 100}}
	got1, err := m.Refresh(t.Context(), sw.ID)
	if err != nil {
		t.Fatalf("Refresh forged: %v", err)
	}
	if got1.State == StateRefunded || got1.State == StateRedeemed {
		t.Fatalf("invented invalid-script tx marked live swap %q!", got1.State)
	}

	// 2. Real refund tx served under a DIFFERENT txid -> REFUSED on hash mismatch!
	b.outspend = chain.Outspend{Spent: true, TxID: strings.Repeat("ab", 32), Status: chain.Status{Confirmed: true, BlockHeight: 100}}
	got2, err := m.Refresh(t.Context(), sw.ID)
	if err != nil {
		t.Fatalf("Refresh wrong-txid: %v", err)
	}
	if got2.State == StateRefunded || got2.State == StateRedeemed {
		t.Fatalf("mismatched-txid tx marked live swap %q!", got2.State)
	}

	// 3. Genuine signed refund under its true txid -> ACCEPTED!
	b.outspend = chain.Outspend{Spent: true, TxID: realRefund.TxID, Status: chain.Status{Confirmed: true, BlockHeight: 100}}
	got3, err := m.Refresh(t.Context(), sw.ID)
	if err != nil {
		t.Fatalf("Refresh genuine refund: %v", err)
	}
	if got3.State != StateRefunded || got3.SpendPending {
		t.Fatalf("genuine confirmed refund not accepted: state=%q pending=%v", got3.State, got3.SpendPending)
	}
}

// bip125Backend simulates Bitcoin Core's BIP125 rule 3/4 (+1 sat/vB incremental
// relay fee) and injectable OutspendOf / TxStatus errors.
type bip125Backend struct {
	*stubBackend
	outErr, statErr error
	mem             map[string][2]int64 // outpoint -> {fee, vsize}
	inValue         int64
}

func (b *bip125Backend) OutspendOf(c context.Context, x string, v uint32) (*chain.Outspend, error) {
	if b.outErr != nil {
		return nil, b.outErr
	}
	return b.stubBackend.OutspendOf(c, x, v)
}

func (b *bip125Backend) TxStatus(c context.Context, x string) (chain.Status, error) {
	if b.statErr != nil {
		return chain.Status{}, b.statErr
	}
	return b.stubBackend.TxStatus(c, x)
}

func (b *bip125Backend) Broadcast(_ context.Context, raw string) (string, error) {
	tx, err := DecodeRawTx(raw)
	if err != nil {
		return "", err
	}
	vs := int64(mempoolVSize(tx))
	fee := b.inValue - tx.TxOut[0].Value
	k := tx.TxIn[0].PreviousOutPoint.String()
	if old, ok := b.mem[k]; ok {
		if fee-old[0] < vs {
			return "", fmt.Errorf("insufficient fee, rejecting replacement: %d more sat over %d vB", fee-old[0], vs)
		}
	}
	if b.mem == nil {
		b.mem = map[string][2]int64{}
	}
	b.mem[k] = [2]int64{fee, vs}
	return tx.TxHash().String(), nil
}

type lyingBroadcastBackend struct {
	*stubBackend
	fakeTxID string
}

func (b *lyingBroadcastBackend) Broadcast(context.Context, string) (string, error) {
	return b.fakeTxID, nil
}

// Regression tests for PR 8 round-2 security fixes:
//  1. A dust or covering decoy UTXO (unconfirmed or confirmed) cannot mask an
//     already-spent real funding output and hide the counterparty's preimage.
func TestDecoyCannotMaskSpentFunding(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	run := func(name string, decoyVal int64, decoyConf, broadcast, adopted bool) {
		t.Run(name, func(t *testing.T) {
			refundKey, redeemKey := mustKey(t), mustKey(t)
			secret, hash, _ := NewSecret()
			lock := time.Now().Add(24 * time.Hour).Unix()
			contract, _ := BuildContract(refundKey.PKH, redeemKey.PKH, lock, hash)
			addr, _ := ContractAddress(contract, params)
			pk, _ := contractPkScript(contract, params)
			fh, ft := fundingTxPaying(t, pk, 400_000)
			dh, dt := fundingTxPaying(t, pk, decoyVal)
			red, err := BuildRedeem(contract, FundingOutput{TxID: ft, Value: 400_000}, redeemKey, secret, regtestDest, 5, params)
			if err != nil {
				t.Fatal(err)
			}
			dst := chain.Status{Confirmed: decoyConf}
			if decoyConf {
				dst.BlockHeight = 100
			}
			outFor := func(v int64) chain.Vout {
				return chain.Vout{ScriptPubKey: hex.EncodeToString(pk), ScriptPubKeyAddress: addr.String(), Value: v}
			}
			b := &stubBackend{
				feeRate: 2,
				utxos:   []chain.UTXO{{TxID: dt, Value: decoyVal, Status: dst}},
				addrTxs: []chain.Tx{
					{TxID: red.TxID},
					{TxID: dt, Status: dst, Vout: []chain.Vout{outFor(decoyVal)}},
					{TxID: ft, Vout: []chain.Vout{outFor(400_000)}},
				},
				outspendByOut: map[string]chain.Outspend{ft + ":0": {Spent: true, TxID: red.TxID}},
				rawTx:         map[string]string{ft: fh, dt: dh, red.TxID: red.RawHex},
				txStatus:      map[string]chain.Status{dt: dst},
			}
			m := newManager(t, b)
			sw := &Swap{
				ID: "ee00000000000001", Network: "regtest", Role: RoleParticipant, Leg: LegSend,
				State: StateAwaitingFunding, Key: refundKey, CounterpartyPKH: redeemKey.PKH,
				SecretHash: hash, AmountSats: 400_000, Contract: contract, ContractAddr: addr.String(),
				DestAddr: regtestDest, LockTime: lock,
			}
			if broadcast {
				sw.FundingBroadcast = &FundingBroadcast{TxID: ft, At: time.Now()}
			}
			if adopted {
				sw.State = StateFunded
				sw.Funding = &FundingOutput{TxID: ft, Value: 400_000, PkScriptHex: hex.EncodeToString(pk)}
			}
			_ = m.Store.Save(sw)
			got, err := m.Refresh(t.Context(), sw.ID)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got.Secret, secret) {
				t.Fatalf("secret missed: state=%s watching=%s", got.State, got.Funding.TxID)
			}
		})
	}
	run("dust_confirmed_with_FundingBroadcast", 546, true, true, false)
	run("dust_unconfirmed_external_wallet", 546, false, false, false)
	run("covering_unconfirmed_with_FundingBroadcast", 400_001, false, true, false)
	run("covering_confirmed_decoy_after_spend", 400_001, true, false, false)
	run("adopted_spent_then_larger_unconfirmed_decoy", 400_001, false, false, true)
	run("control_adopted_then_dust", 546, true, false, true)
}

// 2. A consensus-valid non-standard mined redeem (extra push violating policy
// CLEANSTACK) must still extract the secret and mark the swap redeemed.
func TestConsensusValidNonStandardRedeemExtractsSecret(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	refundKey, redeemKey := mustKey(t), mustKey(t)
	secret, hash, _ := NewSecret()
	lock := time.Now().Add(24 * time.Hour).Unix()
	contract, _ := BuildContract(refundKey.PKH, redeemKey.PKH, lock, hash)
	addr, _ := ContractAddress(contract, params)
	pk, _ := contractPkScript(contract, params)
	fh, ft := fundingTxPaying(t, pk, 400_000)
	red, err := BuildRedeem(contract, FundingOutput{TxID: ft, Value: 400_000}, redeemKey, secret, regtestDest, 5, params)
	if err != nil {
		t.Fatal(err)
	}
	tx, _ := DecodeRawTx(red.RawHex)
	tx.TxIn[0].SignatureScript = append([]byte{txscript.OP_1}, tx.TxIn[0].SignatureScript...)
	var buf bytes.Buffer
	_ = tx.Serialize(&buf)
	id := tx.TxHash().String()
	conf := chain.Status{Confirmed: true, BlockHeight: 100}
	b := &stubBackend{
		feeRate:  2,
		outspend: chain.Outspend{Spent: true, TxID: id, Status: conf},
		rawTx:    map[string]string{ft: fh, id: hex.EncodeToString(buf.Bytes())},
		txStatus: map[string]chain.Status{ft: conf, id: conf},
	}
	m := newManager(t, b)
	sw := &Swap{
		ID: "ee00000000000002", Network: "regtest", Role: RoleParticipant, Leg: LegSend,
		State: StateFunded, Key: refundKey, CounterpartyPKH: redeemKey.PKH,
		SecretHash: hash, AmountSats: 400_000, Contract: contract, ContractAddr: addr.String(),
		DestAddr: regtestDest, LockTime: lock,
		Funding: &FundingOutput{TxID: ft, Value: 400_000, Confirmed: true, PkScriptHex: hex.EncodeToString(pk)},
	}
	_ = m.Store.Save(sw)
	got, err := m.Refresh(t.Context(), sw.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Secret, secret) || got.State != StateRedeemed || got.SpendPending {
		t.Fatalf("non-standard mined redeem missed: state=%s pending=%v hasSecret=%v",
			got.State, got.SpendPending, len(got.Secret) > 0)
	}
}

// 3. Transient lookup errors (429/503) must NEVER clear unconfirmed funding or
// the pre-signed refund; explicit HTTP 404 on both confirms eviction and clears.
func TestTransientErrorsDoNotClearUnconfirmedFunding(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	refundKey, redeemKey := mustKey(t), mustKey(t)
	_, hash, _ := NewSecret()
	lock := time.Now().Add(24 * time.Hour).Unix()
	contract, _ := BuildContract(refundKey.PKH, redeemKey.PKH, lock, hash)
	addr, _ := ContractAddress(contract, params)
	pk, _ := contractPkScript(contract, params)
	fh, ft := fundingTxPaying(t, pk, 400_000)

	b := &bip125Backend{
		stubBackend: &stubBackend{feeRate: 2, addrTxsErr: errors.New("429"), rawTx: map[string]string{ft: fh}},
		outErr:      &chain.HTTPError{Path: "/tx/x/outspend/0", Status: 429, StatusText: "Too Many Requests"},
		statErr:     &chain.HTTPError{Path: "/tx/x/status", Status: 429, StatusText: "Too Many Requests"},
	}
	m := newManager(t, b)
	sw := &Swap{
		ID: "ee00000000000003", Network: "regtest", Role: RoleParticipant, Leg: LegSend,
		State: StateFunded, Key: refundKey, CounterpartyPKH: redeemKey.PKH,
		SecretHash: hash, AmountSats: 400_000, Contract: contract, ContractAddr: addr.String(),
		DestAddr: regtestDest, LockTime: lock,
		Funding:  &FundingOutput{TxID: ft, Value: 400_000, PkScriptHex: hex.EncodeToString(pk)},
		RefundTx: &SpendResult{RawHex: "00", TxID: "x", VSize: 1},
	}
	_ = m.Store.Save(sw)

	got, err := m.Refresh(t.Context(), sw.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Funding == nil || got.RefundTx == nil {
		t.Fatalf("429 error cleared funding/refund: state=%s funding=%v refund=%v", got.State, got.Funding, got.RefundTx)
	}

	// Now simulate real Esplora 404 Not Found on both endpoints -> confirmed eviction.
	b.outErr = &chain.HTTPError{Path: "/tx/x/outspend/0", Status: 404, StatusText: "Not Found"}
	b.statErr = &chain.HTTPError{Path: "/tx/x/status", Status: 404, StatusText: "Not Found"}
	got2, err := m.Refresh(t.Context(), sw.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got2.Funding != nil || got2.State != StateAwaitingFunding {
		t.Fatalf("404 eviction did not clear funding: state=%s funding=%v", got2.State, got2.Funding)
	}
}

// 4. Automatic RBF fee bumps satisfy BIP125 rule 4 (+1 sat/vB incremental fee)
// across both integer and fractional initial rates on both legs.
func TestAutoFeeBumpMeetsBIP125AcrossFractionalRates(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	for _, rate := range []float64{5, 5.5, 5.93, 12.4} {
		for _, leg := range []Leg{LegReceive, LegSend} {
			t.Run(fmt.Sprintf("%v_%s", rate, leg), func(t *testing.T) {
				refundKey, redeemKey := mustKey(t), mustKey(t)
				secret, hash, _ := NewSecret()
				lock := time.Now().Add(24 * time.Hour).Unix()
				if leg == LegSend {
					lock = time.Now().Add(-2 * time.Hour).Unix()
				}
				contract, _ := BuildContract(refundKey.PKH, redeemKey.PKH, lock, hash)
				addr, _ := ContractAddress(contract, params)
				pk, _ := contractPkScript(contract, params)
				fh, ft := fundingTxPaying(t, pk, 400_000)
				b := &bip125Backend{
					stubBackend: &stubBackend{
						feeRate: rate,
						utxos:   []chain.UTXO{{TxID: ft, Vout: 0, Value: 400_000, Status: chain.Status{Confirmed: true, BlockHeight: 100}}},
						rawTx:   map[string]string{ft: fh},
					},
					inValue: 400_000,
				}
				m := newManager(t, b)
				var sw *Swap
				do := m.RedeemAt
				if leg == LegReceive {
					sw = &Swap{
						ID: "ee00000000000004", Network: "regtest", Role: RoleInitiator, Leg: LegReceive,
						State: StateFunded, Key: redeemKey, CounterpartyPKH: refundKey.PKH,
						Secret: secret, SecretHash: hash, AmountSats: 400_000, Contract: contract,
						ContractAddr: addr.String(), DestAddr: regtestDest, LockTime: lock,
						Funding: &FundingOutput{TxID: ft, Value: 400_000, Confirmed: true, Confirmations: 1},
					}
				} else {
					do = m.RefundAt
					sw = &Swap{
						ID: "ee00000000000004", Network: "regtest", Role: RoleParticipant, Leg: LegSend,
						State: StateExpired, Key: refundKey, CounterpartyPKH: redeemKey.PKH,
						SecretHash: hash, AmountSats: 400_000, Contract: contract,
						ContractAddr: addr.String(), DestAddr: regtestDest, LockTime: lock,
						Funding: &FundingOutput{TxID: ft, Value: 400_000, Confirmed: true},
					}
				}
				_ = m.Store.Save(sw)
				if _, err := do(t.Context(), sw.ID, "", 0); err != nil {
					t.Fatalf("initial broadcast: %v", err)
				}
				if _, err := do(t.Context(), sw.ID, "", 0); err != nil {
					t.Fatalf("auto bump rejected by BIP125: %v", err)
				}
			})
		}
	}
}

// 5. Small contracts under a fee spike and absurd server estimates fall back
// cleanly to the valid pre-signed refund instead of failing or burning funds.
func TestSmallRefundAndFeeSpikeFallbackToPreSigned(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	refundKey, redeemKey := mustKey(t), mustKey(t)
	_, hash, _ := NewSecret()
	lock := time.Now().Add(-2 * time.Hour).Unix()
	contract, _ := BuildContract(refundKey.PKH, redeemKey.PKH, lock, hash)
	addr, _ := ContractAddress(contract, params)
	pk, _ := contractPkScript(contract, params)

	// Case A: 20,000 sat contract, live estimate 80 sat/vB hits dust -> falls back to pre-signed.
	fh1, ft1 := fundingTxPaying(t, pk, 20_000)
	f1 := FundingOutput{TxID: ft1, Value: 20_000, Confirmed: true, PkScriptHex: hex.EncodeToString(pk)}
	pre1, err := BuildRefund(contract, f1, refundKey, regtestDest, 10, params)
	if err != nil {
		t.Fatal(err)
	}
	m1 := newManager(t, &stubBackend{feeRate: 80, rawTx: map[string]string{ft1: fh1}})
	sw1 := &Swap{
		ID: "ee00000000000005", Network: "regtest", Role: RoleParticipant, Leg: LegSend,
		State: StateExpired, Key: refundKey, CounterpartyPKH: redeemKey.PKH,
		SecretHash: hash, AmountSats: 20_000, Contract: contract, ContractAddr: addr.String(),
		DestAddr: regtestDest, LockTime: lock, Funding: &f1, RefundTx: pre1,
	}
	_ = m1.Store.Save(sw1)
	got1, err := m1.Refund(t.Context(), sw1.ID, "")
	if err != nil {
		t.Fatalf("small refund failed despite valid pre-signed fallback: %v", err)
	}
	if got1.RefundTx.TxID != pre1.TxID {
		t.Fatalf("got txid %s, want pre-signed fallback %s", got1.RefundTx.TxID, pre1.TxID)
	}

	// Case B: 4,000,000 sat contract, bogus 9,999 sat/vB estimate (>25% share) -> falls back to pre-signed.
	fh2, ft2 := fundingTxPaying(t, pk, 4_000_000)
	f2 := FundingOutput{TxID: ft2, Value: 4_000_000, Confirmed: true, PkScriptHex: hex.EncodeToString(pk)}
	pre2, err := BuildRefund(contract, f2, refundKey, regtestDest, 10, params)
	if err != nil {
		t.Fatal(err)
	}
	m2 := newManager(t, &stubBackend{feeRate: 9999, rawTx: map[string]string{ft2: fh2}})
	sw2 := &Swap{
		ID: "ee00000000000006", Network: "regtest", Role: RoleParticipant, Leg: LegSend,
		State: StateExpired, Key: refundKey, CounterpartyPKH: redeemKey.PKH,
		SecretHash: hash, AmountSats: 4_000_000, Contract: contract, ContractAddr: addr.String(),
		DestAddr: regtestDest, LockTime: lock, Funding: &f2, RefundTx: pre2,
	}
	_ = m2.Store.Save(sw2)
	got2, err := m2.Refund(t.Context(), sw2.ID, "")
	if err != nil {
		t.Fatalf("spike refund failed despite pre-signed fallback: %v", err)
	}
	if got2.RefundTx.TxID != pre2.TxID || got2.RefundTx.Fee != pre2.Fee {
		t.Fatalf("excessive server fee was not capped/fallen back: paid %d sat, want pre-signed %d sat",
			got2.RefundTx.Fee, pre2.Fee)
	}
}

// 6. When an unconfirmed funding is fee-bumped after a redeem was broadcast
// over the old outpoint, Refresh rescans and adopts the confirmed replacement.
func TestReplacedFundingAfterEvictedRedeem(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	refundKey, redeemKey := mustKey(t), mustKey(t)
	secret, hash, _ := NewSecret()
	lock := time.Now().Add(24 * time.Hour).Unix()
	contract, _ := BuildContract(refundKey.PKH, redeemKey.PKH, lock, hash)
	addr, _ := ContractAddress(contract, params)
	pk, _ := contractPkScript(contract, params)
	ah, at := fundingTxPaying(t, pk, 400_000)
	bh, bt := fundingTxPaying(t, pk, 400_100)

	b := &stubBackend{feeRate: 2, rawTx: map[string]string{at: ah, bt: bh}}
	m := newManager(t, b)
	sw := &Swap{
		ID: "ee00000000000007", Network: "regtest", Role: RoleParticipant, Leg: LegReceive,
		State: StateFunded, Key: redeemKey, CounterpartyPKH: refundKey.PKH,
		Secret: secret, SecretHash: hash, AmountSats: 400_000, Contract: contract,
		ContractAddr: addr.String(), DestAddr: regtestDest, LockTime: lock,
		Funding: &FundingOutput{TxID: at, Value: 400_000},
	}
	_ = m.Store.Save(sw)
	if _, err := m.Redeem(t.Context(), sw.ID, ""); err != nil {
		t.Fatal(err)
	}
	st := chain.Status{Confirmed: true, BlockHeight: 100}
	b.utxos = []chain.UTXO{{TxID: bt, Value: 400_100, Status: st}}
	b.txStatus = map[string]chain.Status{bt: st}

	got, err := m.Refresh(t.Context(), sw.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Funding == nil || got.Funding.TxID != bt || got.State != StateFunded || got.RedeemTx != nil {
		t.Fatalf("stayed pinned to evicted funding: funding=%+v state=%s redeemTx=%v",
			got.Funding, got.State, got.RedeemTx != nil)
	}
}

// 7. A lying Broadcast endpoint returning a fake txid cannot cause Refresh to
// mark the swap settled without validating the real spending transaction.
func TestBroadcastTxidCannotSpoofSettlement(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	refundKey, redeemKey := mustKey(t), mustKey(t)
	secret, hash, _ := NewSecret()
	lock := time.Now().Add(24 * time.Hour).Unix()
	contract, _ := BuildContract(refundKey.PKH, redeemKey.PKH, lock, hash)
	addr, _ := ContractAddress(contract, params)
	pk, _ := contractPkScript(contract, params)
	fh, ft := fundingTxPaying(t, pk, 400_000)
	fake := strings.Repeat("cd", 32)
	b := &lyingBroadcastBackend{
		stubBackend: &stubBackend{
			feeRate:  2,
			utxos:    []chain.UTXO{{TxID: ft, Vout: 0, Value: 400_000, Status: chain.Status{Confirmed: true, BlockHeight: 100}}},
			rawTx:    map[string]string{ft: fh},
			outspend: chain.Outspend{Spent: true, TxID: fake, Status: chain.Status{Confirmed: true}},
		},
		fakeTxID: fake,
	}
	m := newManager(t, b)
	sw := &Swap{
		ID: "ee00000000000008", Network: "regtest", Role: RoleInitiator, Leg: LegReceive,
		State: StateFunded, Key: redeemKey, CounterpartyPKH: refundKey.PKH,
		Secret: secret, SecretHash: hash, AmountSats: 400_000, Contract: contract,
		ContractAddr: addr.String(), DestAddr: regtestDest, LockTime: lock,
		Funding: &FundingOutput{TxID: ft, Value: 400_000, Confirmed: true, Confirmations: 1},
	}
	_ = m.Store.Save(sw)
	rd, err := m.Redeem(t.Context(), sw.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if rd.SpendTxID != rd.RedeemTx.TxID {
		t.Fatalf("stored server-echoed txid %s instead of local %s", rd.SpendTxID, rd.RedeemTx.TxID)
	}
	got, err := m.Refresh(t.Context(), sw.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Settled() {
		t.Fatalf("settled on unvalidated fake txid %s", got.SpendTxID)
	}
}

// 8. An initiator must not broadcast a secret-revealing redeem into an active
// mempool race against a pending refund; a participant (whose secret is
// already public on Zenon) is still allowed to compete.
func TestInitiatorCannotRedeemAgainstPendingRefund(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	refundKey, redeemKey := mustKey(t), mustKey(t)
	secret, hash, _ := NewSecret()
	lock := time.Now().Add(-1 * time.Hour).Unix()
	contract, _ := BuildContract(refundKey.PKH, redeemKey.PKH, lock, hash)
	addr, _ := ContractAddress(contract, params)
	pk, _ := contractPkScript(contract, params)
	fh, ft := fundingTxPaying(t, pk, 400_000)
	b := &stubBackend{feeRate: 2, rawTx: map[string]string{ft: fh}}
	m := newManager(t, b)

	initSw := &Swap{
		ID: "ee00000000000009", Network: "regtest", Role: RoleInitiator, Leg: LegReceive,
		State: StateRefunded, SpendPending: true, SpendTxID: strings.Repeat("aa", 32),
		Key: redeemKey, CounterpartyPKH: refundKey.PKH, Secret: secret, SecretHash: hash,
		AmountSats: 400_000, Contract: contract, ContractAddr: addr.String(),
		DestAddr: regtestDest, LockTime: lock,
		Funding: &FundingOutput{TxID: ft, Value: 400_000, Confirmed: true},
	}
	_ = m.Store.Save(initSw)
	if _, err := m.Redeem(t.Context(), initSw.ID, ""); err == nil || !strings.Contains(err.Error(), "pending refund") {
		t.Fatalf("initiator allowed to reveal secret against pending refund: %v", err)
	}

	partSw := &Swap{
		ID: "ee0000000000000a", Network: "regtest", Role: RoleParticipant, Leg: LegReceive,
		State: StateRefunded, SpendPending: true, SpendTxID: strings.Repeat("aa", 32),
		Key: redeemKey, CounterpartyPKH: refundKey.PKH, Secret: secret, SecretHash: hash,
		AmountSats: 400_000, Contract: contract, ContractAddr: addr.String(),
		DestAddr: regtestDest, LockTime: lock,
		Funding: &FundingOutput{TxID: ft, Value: 400_000, Confirmed: true},
	}
	_ = m.Store.Save(partSw)
	if got, err := m.Redeem(t.Context(), partSw.ID, ""); err != nil || got.State != StateRedeemed {
		t.Fatalf("participant blocked from competing against pending refund: sw=%+v err=%v", got, err)
	}
}

// 9. A pre-upgrade record saved with StateRedeemed/StateRefunded while its
// funding was still unconfirmed loads with SpendPending=true so Refresh keeps
// monitoring it instead of treating it as settled.
func TestLegacyUnconfirmedFundingSpendLoadsAsPending(t *testing.T) {
	store := NewStore(NewMemStorage())
	sw := &Swap{
		ID:           "ee0000000000000b",
		Network:      "regtest",
		Role:         RoleInitiator,
		Leg:          LegReceive,
		State:        StateRedeemed,
		SpendPending: false,
		Key:          mustKey(t),
		Funding:      &FundingOutput{TxID: strings.Repeat("11", 32), Value: 400_000, Confirmed: false},
		RedeemTx:     &SpendResult{TxID: strings.Repeat("22", 32), VSize: 300, Fee: 600},
	}
	if err := store.Save(sw); err != nil {
		t.Fatalf("Save: %v", err)
	}
	loaded, err := store.Load(sw.ID)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !loaded.SpendPending || loaded.SpendTxID != sw.RedeemTx.TxID || loaded.Settled() {
		t.Fatalf("legacy unconfirmed spend loaded as final: pending=%v txid=%q settled=%v",
			loaded.SpendPending, loaded.SpendTxID, loaded.Settled())
	}
}

// 10. PR 8 round-3 regressions:
//   - Initiator who ALREADY broadcast a redeem (SecretPublished=true) CAN fight
//     a counterparty's pending refund with a higher-fee replacement redeem even
//     after an intermediate eviction.
//   - First automatic redeem of small contracts under high fees caps down to <=25%
//     and broadcasts instead of refusing and stranding a participant.
//   - Real Esplora Vin populated alongside 546-sat dust adopts the real spent
//     400k funding AND marks StateRedeemed; a spent 5k side output does NOT
//     displace a live 400k funding.
//   - A false "dropped" OutspendOf reading preserves RedeemTx so a later auto
//     fee bump still beats BIP125.
//   - An unconfirmed refund whose locktime is still in the future is rejected.
//   - minBumpRate handles extreme corrupt fees without hanging.
func TestPR8Round3Regressions(t *testing.T) {
	params := &chaincfg.RegressionNetParams

	t.Run("initiator_can_fight_refund_after_secret_published", func(t *testing.T) {
		refundKey, redeemKey := mustKey(t), mustKey(t)
		secret, hash, _ := NewSecret()
		lockPast := time.Now().Add(-1 * time.Hour).Unix()
		contract, _ := BuildContract(refundKey.PKH, redeemKey.PKH, lockPast, hash)
		addr, _ := ContractAddress(contract, params)
		pk, _ := contractPkScript(contract, params)
		fh, ft := fundingTxPaying(t, pk, 400_000)
		f := FundingOutput{TxID: ft, Value: 400_000, Confirmed: true, Confirmations: 1, PkScriptHex: hex.EncodeToString(pk)}
		ref, err := BuildRefund(contract, f, refundKey, regtestDest, 10, params)
		if err != nil {
			t.Fatal(err)
		}
		b := &stubBackend{
			feeRate: 2,
			utxos:   []chain.UTXO{{TxID: ft, Vout: 0, Value: 400_000, Status: chain.Status{Confirmed: true, BlockHeight: 100}}},
			rawTx:   map[string]string{ft: fh, ref.TxID: ref.RawHex},
		}
		m := newManager(t, b)
		// First redeem happens 2h BEFORE locktime (passing PR 4 safety margin),
		// then clock moves past locktime when the counterparty broadcasts a refund.
		clock := time.Unix(lockPast, 0).Add(-2 * time.Hour)
		m.now = func() time.Time { return clock }
		sw := &Swap{
			ID: "ee0000000000000c", Network: "regtest", Role: RoleInitiator, Leg: LegReceive,
			State: StateFunded, Key: redeemKey, CounterpartyPKH: refundKey.PKH,
			Secret: secret, SecretHash: hash, AmountSats: 400_000, Contract: contract,
			ContractAddr: addr.String(), DestAddr: regtestDest, LockTime: lockPast, Funding: &f,
		}
		_ = m.Store.Save(sw)

		// 1. Initiator broadcasts first redeem -> SecretPublished becomes true.
		got, err := m.RedeemAt(t.Context(), sw.ID, "", 5)
		if err != nil || !got.SecretPublished {
			t.Fatalf("first redeem failed or did not set SecretPublished: sw=%+v err=%v", got, err)
		}
		// 2. Clock passes locktime; redeem evicted, counterparty broadcasts a pending refund.
		clock = time.Unix(lockPast, 0).Add(1 * time.Hour)
		b.outspend = chain.Outspend{Spent: false}
		if _, err := m.Refresh(t.Context(), sw.ID); err != nil {
			t.Fatal(err)
		}
		b.outspend = chain.Outspend{Spent: true, TxID: ref.TxID, Status: chain.Status{Confirmed: false}}
		afterRef, err := m.Refresh(t.Context(), sw.ID)
		if err != nil || afterRef.State != StateRefunded || !afterRef.SpendPending || !afterRef.SecretPublished {
			t.Fatalf("pending refund state unexpected: state=%s pending=%v pub=%v err=%v",
				afterRef.State, afterRef.SpendPending, afterRef.SecretPublished, err)
		}
		// 3. Initiator MUST be allowed to fight the pending refund at 50 sat/vB.
		fought, err := m.RedeemAt(t.Context(), sw.ID, "", 50)
		if err != nil || fought.State != StateRedeemed || !fought.SpendPending {
			t.Fatalf("initiator blocked from fighting refund after publishing secret: sw=%+v err=%v", fought, err)
		}
	})

	t.Run("small_contract_first_redeem_requires_confirmation_or_explicit_rate", func(t *testing.T) {
		for _, tc := range []struct {
			val  int64
			rate float64
		}{
			{20_000, 16},
			{50_000, 40},
			{100_000, 80},
		} {
			refundKey, redeemKey := mustKey(t), mustKey(t)
			secret, hash, _ := NewSecret()
			lock := time.Now().Add(24 * time.Hour).Unix()
			contract, _ := BuildContract(refundKey.PKH, redeemKey.PKH, lock, hash)
			addr, _ := ContractAddress(contract, params)
			pk, _ := contractPkScript(contract, params)
			fh, ft := fundingTxPaying(t, pk, tc.val)
			b := &stubBackend{feeRate: tc.rate, rawTx: map[string]string{ft: fh}}
			m := newManager(t, b)
			sw := &Swap{
				ID: "ee0000000000000d", Network: "regtest", Role: RoleParticipant, Leg: LegReceive,
				State: StateFunded, Key: redeemKey, CounterpartyPKH: refundKey.PKH,
				Secret: secret, SecretHash: hash, AmountSats: tc.val, Contract: contract,
				ContractAddr: addr.String(), DestAddr: regtestDest, LockTime: lock,
				Funding: &FundingOutput{TxID: ft, Value: tc.val, Confirmed: true},
			}
			_ = m.Store.Save(sw)
			// Unconfirmed automatic spend above 25% must be refused.
			if _, err := m.Redeem(t.Context(), sw.ID, ""); err == nil || !strings.Contains(err.Error(), "25%") {
				t.Fatalf("val=%d rate=%v: unconfirmed >25%% redeem was not refused: %v", tc.val, tc.rate, err)
			}
			// Explicit user fee rate succeeds cleanly.
			got, err := m.RedeemWith(t.Context(), sw.ID, "", SpendOptions{FeeRate: 2})
			if err != nil {
				t.Fatalf("val=%d rate=%v: explicit-rate redeem refused: %v", tc.val, tc.rate, err)
			}
			if got.RedeemTx.Fee*4 > tc.val {
				t.Fatalf("val=%d rate=%v: explicit 2 sat/vB fee %d exceeded 25%% cap", tc.val, tc.rate, got.RedeemTx.Fee)
			}
		}
	})

	t.Run("real_esplora_vin_adopts_spent_funding_over_dust_but_side_output_cannot_displace_live", func(t *testing.T) {
		refundKey, redeemKey := mustKey(t), mustKey(t)
		secret, hash, _ := NewSecret()
		lock := time.Now().Add(24 * time.Hour).Unix()
		contract, _ := BuildContract(refundKey.PKH, redeemKey.PKH, lock, hash)
		addr, _ := ContractAddress(contract, params)
		pk, _ := contractPkScript(contract, params)
		outFor := func(v int64) chain.Vout {
			return chain.Vout{ScriptPubKey: hex.EncodeToString(pk), ScriptPubKeyAddress: addr.String(), Value: v}
		}

		// Case A: Real Esplora Vin populated alongside 546-sat dust UTXO.
		fh, ft := fundingTxPaying(t, pk, 400_000)
		dh, dt := fundingTxPaying(t, pk, 546)
		red, err := BuildRedeem(contract, FundingOutput{TxID: ft, Value: 400_000}, redeemKey, secret, regtestDest, 5, params)
		if err != nil {
			t.Fatal(err)
		}
		redTx, _ := DecodeRawTx(red.RawHex)
		conf := chain.Status{Confirmed: true, BlockHeight: 100}
		bA := &stubBackend{
			feeRate: 2,
			utxos:   []chain.UTXO{{TxID: dt, Value: 546, Status: conf}},
			addrTxs: []chain.Tx{
				{
					TxID:   red.TxID,
					Status: conf,
					Vin: []chain.Vin{{
						TxID:         ft,
						Vout:         0,
						ScriptSigHex: hex.EncodeToString(redTx.TxIn[0].SignatureScript),
					}},
				},
				{TxID: dt, Status: conf, Vout: []chain.Vout{outFor(546)}},
				{TxID: ft, Status: conf, Vout: []chain.Vout{outFor(400_000)}},
			},
			rawTx:    map[string]string{ft: fh, dt: dh, red.TxID: red.RawHex},
			txStatus: map[string]chain.Status{ft: conf, dt: conf, red.TxID: conf},
		}
		mA := newManager(t, bA)
		swA := &Swap{
			ID: "ee0000000000000e", Network: "regtest", Role: RoleParticipant, Leg: LegSend,
			State: StateAwaitingFunding, Key: refundKey, CounterpartyPKH: redeemKey.PKH,
			SecretHash: hash, AmountSats: 400_000, Contract: contract, ContractAddr: addr.String(),
			DestAddr: regtestDest, LockTime: lock,
		}
		_ = mA.Store.Save(swA)
		gotA, err := mA.Refresh(t.Context(), swA.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotA.Secret, secret) || gotA.Funding == nil || gotA.Funding.TxID != ft || gotA.State != StateRedeemed {
			t.Fatalf("dust hid real spent funding with Vin populated: secret=%v funding=%+v state=%s",
				len(gotA.Secret) > 0, gotA.Funding, gotA.State)
		}

		// Case B: A spent 5,000-sat side output must NOT displace a LIVE 400,000-sat funding.
		sh, stx := fundingTxPaying(t, pk, 5_000)
		sideRed, err := BuildRedeem(contract, FundingOutput{TxID: stx, Value: 5_000}, redeemKey, secret, regtestDest, 2, params)
		if err != nil {
			t.Fatal(err)
		}
		bB := &stubBackend{
			feeRate: 2,
			utxos:   []chain.UTXO{{TxID: ft, Value: 400_000, Status: conf}},
			addrTxs: []chain.Tx{
				{TxID: sideRed.TxID, Status: conf},
				{TxID: stx, Status: conf, Vout: []chain.Vout{outFor(5_000)}},
				{TxID: ft, Status: conf, Vout: []chain.Vout{outFor(400_000)}},
			},
			outspendByOut: map[string]chain.Outspend{stx + ":0": {Spent: true, TxID: sideRed.TxID, Status: conf}},
			rawTx:         map[string]string{ft: fh, stx: sh, sideRed.TxID: sideRed.RawHex},
			txStatus:      map[string]chain.Status{ft: conf, stx: conf, sideRed.TxID: conf},
		}
		mB := newManager(t, bB)
		swB := &Swap{
			ID: "ee0000000000000f", Network: "regtest", Role: RoleParticipant, Leg: LegSend,
			State: StateFunded, Key: refundKey, CounterpartyPKH: redeemKey.PKH,
			SecretHash: hash, AmountSats: 400_000, Contract: contract, ContractAddr: addr.String(),
			DestAddr: regtestDest, LockTime: lock,
			Funding: &FundingOutput{TxID: ft, Value: 400_000, Confirmed: true, PkScriptHex: hex.EncodeToString(pk)},
		}
		_ = mB.Store.Save(swB)
		gotB, err := mB.Refresh(t.Context(), swB.ID)
		if err != nil {
			t.Fatal(err)
		}
		if gotB.Funding.TxID != ft || gotB.State != StateFunded {
			t.Fatalf("5k spent side output displaced live 400k funding: funding=%s state=%s", gotB.Funding.TxID, gotB.State)
		}
		if !bytes.Equal(gotB.Secret, secret) {
			t.Fatal("secret was not learned from side-output redeem")
		}
	})

	t.Run("false_drop_preserves_redeem_baseline_for_bump", func(t *testing.T) {
		refundKey, redeemKey := mustKey(t), mustKey(t)
		secret, hash, _ := NewSecret()
		lock := time.Now().Add(24 * time.Hour).Unix()
		contract, _ := BuildContract(refundKey.PKH, redeemKey.PKH, lock, hash)
		addr, _ := ContractAddress(contract, params)
		pk, _ := contractPkScript(contract, params)
		fh, ft := fundingTxPaying(t, pk, 400_000)
		b := &bip125Backend{
			stubBackend: &stubBackend{feeRate: 5, rawTx: map[string]string{ft: fh}},
			inValue:     400_000,
		}
		m := newManager(t, b)
		sw := &Swap{
			ID: "ee00000000000010", Network: "regtest", Role: RoleParticipant, Leg: LegReceive,
			State: StateFunded, Key: redeemKey, CounterpartyPKH: refundKey.PKH,
			Secret: secret, SecretHash: hash, AmountSats: 400_000, Contract: contract,
			ContractAddr: addr.String(), DestAddr: regtestDest, LockTime: lock,
			Funding: &FundingOutput{TxID: ft, Value: 400_000, Confirmed: true},
		}
		_ = m.Store.Save(sw)
		first, err := m.RedeemAt(t.Context(), sw.ID, "", 0)
		if err != nil {
			t.Fatal(err)
		}
		b.rawTx[first.RedeemTx.TxID] = first.RedeemTx.RawHex
		// Stale "unspent" reading, then recovers to pending spend.
		b.outspend = chain.Outspend{Spent: false}
		if _, err := m.Refresh(t.Context(), sw.ID); err != nil {
			t.Fatal(err)
		}
		b.outspend = chain.Outspend{Spent: true, TxID: first.RedeemTx.TxID}
		if _, err := m.Refresh(t.Context(), sw.ID); err != nil {
			t.Fatal(err)
		}
		// Auto bump MUST still satisfy BIP125 against the original tx.
		if _, err := m.RedeemAt(t.Context(), sw.ID, "", 0); err != nil {
			t.Fatalf("bump after false drop failed BIP125: %v", err)
		}
	})

	t.Run("premature_unconfirmed_refund_is_rejected", func(t *testing.T) {
		refundKey, redeemKey := mustKey(t), mustKey(t)
		_, hash, _ := NewSecret()
		lockFuture := time.Now().Add(24 * time.Hour).Unix()
		contract, _ := BuildContract(refundKey.PKH, redeemKey.PKH, lockFuture, hash)
		addr, _ := ContractAddress(contract, params)
		pk, _ := contractPkScript(contract, params)
		fh, ft := fundingTxPaying(t, pk, 400_000)
		f := FundingOutput{TxID: ft, Value: 400_000, Confirmed: true, PkScriptHex: hex.EncodeToString(pk)}
		earlyRef, err := BuildRefund(contract, f, refundKey, regtestDest, 2, params)
		if err != nil {
			t.Fatal(err)
		}
		b := &stubBackend{
			feeRate:  2,
			outspend: chain.Outspend{Spent: true, TxID: earlyRef.TxID, Status: chain.Status{Confirmed: false}},
			rawTx:    map[string]string{ft: fh, earlyRef.TxID: earlyRef.RawHex},
		}
		m := newManager(t, b)
		sw := &Swap{
			ID: "ee00000000000011", Network: "regtest", Role: RoleParticipant, Leg: LegReceive,
			State: StateFunded, Key: redeemKey, CounterpartyPKH: refundKey.PKH,
			SecretHash: hash, AmountSats: 400_000, Contract: contract, ContractAddr: addr.String(),
			DestAddr: regtestDest, LockTime: lockFuture, Funding: &f,
		}
		_ = m.Store.Save(sw)
		got, err := m.Refresh(t.Context(), sw.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.State == StateRefunded {
			t.Fatal("non-final refund with locktime 24h in future marked live swap refunded")
		}
	})

	t.Run("minBumpRate_bounds_corrupt_extreme_fee", func(t *testing.T) {
		got := minBumpRate(&SpendResult{Fee: 1e18, VSize: 300}, 300)
		if got != float64(maxFeeRate) {
			t.Fatalf("minBumpRate(1e18) = %v, want %v", got, maxFeeRate)
		}
	})

	// S1 + N4: an initiator redeem seen only on chain (e.g. timed-out broadcast
	// reply or Recover page) sets SecretPublished in absorbSpend so a competing
	// refund can still be fought and short funding is no longer held.
	t.Run("chain_observed_initiator_redeem_marks_secret_published", func(t *testing.T) {
		refundKey, redeemKey := mustKey(t), mustKey(t)
		secret, hash, _ := NewSecret()
		lockPast := time.Now().Add(-10 * time.Minute).Unix()
		contract, _ := BuildContract(refundKey.PKH, redeemKey.PKH, lockPast, hash)
		addr, _ := ContractAddress(contract, params)
		pk, _ := contractPkScript(contract, params)
		fh, ft := fundingTxPaying(t, pk, 400_000)
		f := FundingOutput{TxID: ft, Value: 400_000, Confirmed: true, PkScriptHex: hex.EncodeToString(pk)}
		// External redeem (app never recorded RedeemTx / SecretPublished).
		extRed, err := BuildRedeem(contract, f, redeemKey, secret, regtestDest, 2, params)
		if err != nil {
			t.Fatal(err)
		}
		compRef, err := BuildRefund(contract, f, refundKey, regtestDest, 10, params)
		if err != nil {
			t.Fatal(err)
		}
		b := &stubBackend{
			feeRate:  15,
			outspend: chain.Outspend{Spent: true, TxID: extRed.TxID},
			rawTx:    map[string]string{ft: fh, extRed.TxID: extRed.RawHex, compRef.TxID: compRef.RawHex},
		}
		m := newManager(t, b)
		sw := &Swap{
			ID: "ee00000000000012", Network: "regtest", Role: RoleInitiator, Leg: LegReceive,
			State: StateFunded, Key: redeemKey, CounterpartyPKH: refundKey.PKH,
			Secret: secret, SecretHash: hash, AmountSats: 400_000, Contract: contract,
			ContractAddr: addr.String(), DestAddr: regtestDest, LockTime: lockPast, Funding: &f,
		}
		_ = m.Store.Save(sw)

		// Poll 1: Refresh sees the external unconfirmed redeem -> marks SecretPublished.
		got, err := m.Refresh(t.Context(), sw.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !got.SecretPublished || got.State != StateRedeemed || !got.SpendPending {
			t.Fatalf("chain-observed redeem did not set SecretPublished: %+v", got)
		}
		// Poll 2: counterparty replaces redeem with an unconfirmed refund.
		b.outspend = chain.Outspend{Spent: true, TxID: compRef.TxID}
		got, err = m.Refresh(t.Context(), sw.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !got.SecretPublished || got.State != StateRefunded || !got.SpendPending {
			t.Fatalf("unexpected state after competing refund: %+v", got)
		}
		// Initiator MUST be allowed to fight the pending refund at 50 sat/vB.
		if _, err := m.RedeemAt(t.Context(), sw.ID, "", 50); err != nil {
			t.Fatalf("initiator could not fight refund after chain-observed redeem: %v", err)
		}
		// N4: once SecretPublished is true, short funding no longer holds redeem.
		got.AmountSats = 800_000
		if got.RedeemHeldForShortFunding() {
			t.Fatal("RedeemHeldForShortFunding stayed true after SecretPublished")
		}
	})

	// S2: when a participant's redeem of a short 5k output drops from the mempool,
	// keeping RedeemTx must NOT prevent Refresh from adopting a later full 400k output.
	t.Run("dropped_short_redeem_still_adopts_full_funding", func(t *testing.T) {
		refundKey, redeemKey := mustKey(t), mustKey(t)
		secret, hash, _ := NewSecret()
		lock := time.Now().Add(24 * time.Hour).Unix()
		contract, _ := BuildContract(refundKey.PKH, redeemKey.PKH, lock, hash)
		addr, _ := ContractAddress(contract, params)
		pk, _ := contractPkScript(contract, params)
		shHex, shTx := fundingTxPaying(t, pk, 5_000)
		fullHex, fullTx := fundingTxPaying(t, pk, 400_000)
		conf := chain.Status{Confirmed: true, BlockHeight: 100}
		b := &stubBackend{
			feeRate: 2,
			utxos: []chain.UTXO{
				{TxID: shTx, Vout: 0, Value: 5_000, Status: conf},
			},
			rawTx: map[string]string{shTx: shHex, fullTx: fullHex},
		}
		m := newManager(t, b)
		sw := &Swap{
			ID: "ee00000000000013", Network: "regtest", Role: RoleParticipant, Leg: LegReceive,
			State: StateFunded, Key: redeemKey, CounterpartyPKH: refundKey.PKH,
			Secret: secret, SecretHash: hash, AmountSats: 400_000, Contract: contract,
			ContractAddr: addr.String(), DestAddr: regtestDest, LockTime: lock,
			Funding: &FundingOutput{TxID: shTx, Value: 5_000, Confirmed: true, PkScriptHex: hex.EncodeToString(pk)},
		}
		_ = m.Store.Save(sw)

		// Participant redeems the 5k output; redeem then drops from mempool.
		if _, err := m.RedeemAt(t.Context(), sw.ID, "", 0); err != nil {
			t.Fatal(err)
		}
		b.outspend = chain.Outspend{Spent: false}
		if _, err := m.Refresh(t.Context(), sw.ID); err != nil {
			t.Fatal(err)
		}
		// Full 400k funding now arrives at the contract address.
		b.utxos = append(b.utxos, chain.UTXO{TxID: fullTx, Vout: 0, Value: 400_000, Status: conf})
		got, err := m.Refresh(t.Context(), sw.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Funding == nil || got.Funding.TxID != fullTx || got.Funding.Value != 400_000 {
			t.Fatalf("Refresh did not adopt full 400k funding after short redeem dropped: funding=%+v", got.Funding)
		}
	})
}

// Counterparty Bitcoin locktimes are capped at MaxCounterpartyLock so a
// hostile peer cannot send a multi-year contract that forces this side to lock
// ZNN for years + 24h; locks above 72h emit an explicit warning.
func TestAuditContractCapsCounterpartyLocktimeAndWarnsLong(t *testing.T) {
	refund, redeem := mustKey(t), mustKey(t)
	secret, hash, _ := NewSecret()

	for _, tc := range []struct {
		name string
		role Role
		dur  time.Duration
		want string // "" = accepted, else error substring
		warn bool
	}{
		{"normal 48h initiator", RoleInitiator, 48 * time.Hour, "", false},
		{"long 5d warns", RoleInitiator, 5 * 24 * time.Hour, "", true},
		{"excessive 30d initiator refused", RoleInitiator, 30 * 24 * time.Hour, "maximum", false},
		{"excessive 5y participant refused", RoleParticipant, 5 * 365 * 24 * time.Hour, "maximum", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newManager(t, &stubBackend{feeRate: 2})
			sw := &Swap{
				ID: "bb00000000000001", Network: "regtest", Role: tc.role, Leg: LegReceive,
				State: StateDraft, Key: redeem, Secret: secret, SecretHash: hash,
				AmountSats: 400_000, DestAddr: regtestDest,
			}
			_ = m.Store.Save(sw)
			contract, err := BuildContract(refund.PKH, redeem.PKH, time.Now().Add(tc.dur).Unix(), hash)
			if err != nil {
				t.Fatalf("BuildContract: %v", err)
			}
			got, err := m.AuditContract(sw.ID, hex.EncodeToString(contract))
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("AuditContract(%s): err=%v, want %q", tc.name, err, tc.want)
				}
				return
			}
			if err != nil {
				t.Fatalf("AuditContract(%s) refused valid lock: %v", tc.name, err)
			}
			hasWarn := false
			for _, ev := range got.Events {
				if strings.Contains(ev.Message, "WARNING: counterparty Bitcoin locktime") {
					hasWarn = true
				}
			}
			if hasWarn != tc.warn {
				t.Fatalf("long-lock warning=%v, want %v", hasWarn, tc.warn)
			}
		})
	}
	// Re-auditing identical bytes of a pre-upgrade over-long contract must
	// still refuse it rather than silently keeping the multi-year locktime.
	t.Run("identical-bytes re-audit of pre-upgrade 5y contract refused", func(t *testing.T) {
		m := newManager(t, &stubBackend{feeRate: 2})
		lock := time.Now().Add(5 * 365 * 24 * time.Hour).Unix()
		contract, err := BuildContract(refund.PKH, redeem.PKH, lock, hash)
		if err != nil {
			t.Fatalf("BuildContract: %v", err)
		}
		sw := &Swap{
			ID: "bb000000000000d1", Network: "regtest", Role: RoleInitiator, Leg: LegReceive,
			State: StateAwaitingFunding, Key: redeem, Secret: secret, SecretHash: hash,
			AmountSats: 400_000, DestAddr: regtestDest, Contract: contract, LockTime: lock,
			Zenon: ZenonLeg{ExpirationSeconds: 5 * 365 * 24 * 3600},
		}
		_ = m.Store.Save(sw)
		if _, err := m.AuditContract(sw.ID, hex.EncodeToString(contract)); err == nil || !strings.Contains(err.Error(), "maximum") {
			t.Fatalf("re-audit accepted pre-upgrade 5y contract: %v", err)
		}
	})

	// Own-side Create aligns maxLockHours (166h) with AuditContract's 168h
	// ceiling so anything Create allows is also accepted by the peer's AuditContract.
	t.Run("Create enforces maxLockHours matching peer AuditContract", func(t *testing.T) {
		m := newManager(t, &stubBackend{feeRate: 2})
		if _, err := m.Create(CreateParams{
			Role: RoleInitiator, Leg: LegSend, AmountSats: 400_000,
			DestAddr: regtestDest, LockHours: maxLockHours,
		}); err != nil {
			t.Fatalf("Create refused maxLockHours=%d: %v", maxLockHours, err)
		}
		for _, bad := range []int{maxLockHours + 1, 168, 240, 720} {
			if _, err := m.Create(CreateParams{
				Role: RoleInitiator, Leg: LegSend, AmountSats: 400_000,
				DestAddr: regtestDest, LockHours: bad,
			}); err == nil {
				t.Fatalf("Create accepted lockHours=%d above maxLockHours=%d", bad, maxLockHours)
			}
		}
	})
}

// Server-supplied Esplora fee rates are bounded by maxServerFeeRate (500
// sat/vB) and a 25% share of the contract output unless explicitly confirmed
// with a concrete satoshi ceiling (MaxFeeSats) or overridden with a user-typed
// fee rate.
func TestServerFeeRateCeilingAndFeeShareCap(t *testing.T) {
	params := &chaincfg.RegressionNetParams
	refundKey, redeemKey := mustKey(t), mustKey(t)
	secret, hash, _ := NewSecret()
	lockFuture := time.Now().Add(24 * time.Hour).Unix()
	lockPast := time.Now().Add(-2 * time.Hour).Unix()

	// 1. Redeem refuses >500 sat/vB server quote even with MaxFeeSats,
	//    and succeeds with explicit user-typed FeeRate.
	c1, _ := BuildContract(refundKey.PKH, redeemKey.PKH, lockFuture, hash)
	a1, _ := ContractAddress(c1, params)
	pk1, _ := contractPkScript(c1, params)
	fh1, ft1 := fundingTxPaying(t, pk1, 4_000_000)
	b1 := &stubBackend{feeRate: 600, rawTx: map[string]string{ft1: fh1}}
	m1 := newManager(t, b1)
	sw1 := &Swap{
		ID: "bb00000000000002", Network: "regtest", Role: RoleParticipant, Leg: LegReceive,
		State: StateFunded, Key: redeemKey, CounterpartyPKH: refundKey.PKH,
		Secret: secret, SecretHash: hash, AmountSats: 4_000_000, Contract: c1,
		ContractAddr: a1.String(), DestAddr: regtestDest, LockTime: lockFuture,
		Funding: &FundingOutput{TxID: ft1, Value: 4_000_000, Confirmed: true},
	}
	_ = m1.Store.Save(sw1)
	if _, err := m1.Redeem(t.Context(), sw1.ID, ""); err == nil || !strings.Contains(err.Error(), "automatic ceiling") {
		t.Fatalf("Redeem accepted 600 sat/vB server quote: %v", err)
	}
	if _, err := m1.RedeemWith(t.Context(), sw1.ID, "", SpendOptions{MaxFeeSats: 1_000_000}); err == nil || !strings.Contains(err.Error(), "automatic ceiling") {
		t.Fatalf("Redeem accepted >500 server quote without explicit rate: %v", err)
	}
	if got, err := m1.RedeemWith(t.Context(), sw1.ID, "", SpendOptions{FeeRate: 10}); err != nil || got.State != StateRedeemed {
		t.Fatalf("Redeem with explicit rate failed: sw=%+v err=%v", got, err)
	}

	// 2. Redeem binds high-fee confirmation to MaxFeeSats: if the server
	//    quotes 130 sat/vB on click 1 and spikes to 455 sat/vB on click 2,
	//    the confirmed MaxFeeSats from click 1 refuses the spike.
	fh2, ft2 := fundingTxPaying(t, pk1, 150_000)
	b2 := &stubBackend{feeRate: 130, rawTx: map[string]string{ft2: fh2}}
	m2 := newManager(t, b2)
	sw2 := &Swap{
		ID: "bb00000000000003", Network: "regtest", Role: RoleParticipant, Leg: LegReceive,
		State: StateFunded, Key: redeemKey, CounterpartyPKH: refundKey.PKH,
		Secret: secret, SecretHash: hash, AmountSats: 150_000, Contract: c1,
		ContractAddr: a1.String(), DestAddr: regtestDest, LockTime: lockFuture,
		Funding: &FundingOutput{TxID: ft2, Value: 150_000, Confirmed: true},
	}
	_ = m2.Store.Save(sw2)
	if _, err := m2.Redeem(t.Context(), sw2.ID, ""); err == nil || !strings.Contains(err.Error(), "25%") {
		t.Fatalf("Redeem accepted >25%% automatic fee without confirmation: %v", err)
	}
	// Compute the exact fee quoted at 130 sat/vB.
	quoted130, err := BuildRedeem(c1, *sw2.Funding, redeemKey, secret, regtestDest, 130, params)
	if err != nil {
		t.Fatal(err)
	}
	// Server spikes to 455 sat/vB before the confirmed click.
	b2.feeRate = 455
	if _, err := m2.RedeemWith(t.Context(), sw2.ID, "", SpendOptions{MaxFeeSats: quoted130.Fee}); err == nil ||
		!strings.Contains(err.Error(), "above the") {
		t.Fatalf("Redeem accepted server fee spike above confirmed MaxFeeSats: %v", err)
	}
	// When the live fee matches the confirmed ceiling, broadcast succeeds.
	b2.feeRate = 130
	if got, err := m2.RedeemWith(t.Context(), sw2.ID, "", SpendOptions{MaxFeeSats: quoted130.Fee}); err != nil || got.State != StateRedeemed {
		t.Fatalf("Redeem with matching MaxFeeSats failed: sw=%+v err=%v", got, err)
	}

	// 3. Refund without pre-signed tx refuses >500 sat/vB and >25% share;
	//    pre-signed refund with >25% share also requires matching MaxFeeSats or explicit FeeRate.
	c3, _ := BuildContract(refundKey.PKH, redeemKey.PKH, lockPast, hash)
	a3, _ := ContractAddress(c3, params)
	pk3, _ := contractPkScript(c3, params)
	fh3, ft3 := fundingTxPaying(t, pk3, 20_000)
	b3 := &stubBackend{feeRate: 25, rawTx: map[string]string{ft3: fh3}}
	m3 := newManager(t, b3)
	sw3 := &Swap{
		ID: "bb00000000000004", Network: "regtest", Role: RoleInitiator, Leg: LegSend,
		State: StateExpired, Key: refundKey, CounterpartyPKH: redeemKey.PKH,
		SecretHash: hash, AmountSats: 20_000, Contract: c3,
		ContractAddr: a3.String(), DestAddr: regtestDest, LockTime: lockPast,
		Funding: &FundingOutput{TxID: ft3, Value: 20_000, Confirmed: true},
	}
	_ = m3.Store.Save(sw3)
	if _, err := m3.Refund(t.Context(), sw3.ID, ""); err == nil || !strings.Contains(err.Error(), "25%") {
		t.Fatalf("Refund accepted >25%% automatic fee: %v", err)
	}
	// Legacy oversized pre-signed refund (>25%) also refused without confirmation
	// or with an under-sized MaxFeeSats.
	bigPre, err := BuildRefund(c3, *sw3.Funding, refundKey, regtestDest, 25, params)
	if err != nil {
		t.Fatal(err)
	}
	sw3.RefundTx = bigPre
	_ = m3.Store.Save(sw3)
	if _, err := m3.Refund(t.Context(), sw3.ID, ""); err == nil || !strings.Contains(err.Error(), "25%") {
		t.Fatalf("Refund broadcast oversized pre-signed tx without confirmation: %v", err)
	}
	if _, err := m3.RefundWith(t.Context(), sw3.ID, "", SpendOptions{MaxFeeSats: bigPre.Fee - 1}); err == nil ||
		!strings.Contains(err.Error(), "fee you confirmed") {
		t.Fatalf("Refund broadcast oversized pre-signed tx above MaxFeeSats: %v", err)
	}
	if got, err := m3.RefundWith(t.Context(), sw3.ID, "", SpendOptions{FeeRate: 2}); err != nil || got.State != StateRefunded || got.RefundTx.Fee*4 > 20_000 {
		t.Fatalf("Refund with explicit low fee rate failed: sw=%+v err=%v", got, err)
	}

	// 4. Refresh pre-signing caps server quotes BEFORE BuildRefund across the
	//    full range of values and rates (including quotes that would eat the
	//    output into dust inside BuildRefund), while surfacing genuine DestAddr
	//    errors verbatim.
	for _, tc := range []struct {
		value     int64
		rate      float64
		wantBuild bool
	}{
		{100_000, 100, true},
		{100_000, 300, true},
		{100_000, 350, true},
		{100_000, 450, true},
		{100_000, 500, true},
		{100_000, 501, true},
		{100_000, 9999, true},
		{50_000, 200, true},
		{20_000, 60, true},
		{20_000, 80, true},
		{1_100, 1, true},
		{1_100, 2, true},
	} {
		fh, ft := fundingTxPaying(t, pk1, tc.value)
		b := &stubBackend{
			feeRate: tc.rate,
			utxos:   []chain.UTXO{{TxID: ft, Value: tc.value, Status: chain.Status{Confirmed: true, BlockHeight: 100}}},
			rawTx:   map[string]string{ft: fh},
		}
		m := newManager(t, b)
		sw := &Swap{
			ID: "bb00000000000005", Network: "regtest", Role: RoleInitiator, Leg: LegSend,
			State: StateAwaitingFunding, Key: refundKey, CounterpartyPKH: redeemKey.PKH,
			SecretHash: hash, AmountSats: tc.value, Contract: c1,
			ContractAddr: a1.String(), DestAddr: regtestDest, LockTime: lockFuture,
		}
		_ = m.Store.Save(sw)
		got, err := m.Refresh(t.Context(), sw.ID)
		if err != nil {
			t.Fatalf("Refresh(value=%d, rate=%g): %v", tc.value, tc.rate, err)
		}
		if tc.wantBuild {
			if got.RefundTx == nil {
				t.Fatalf("value=%d rate=%g: pre-signed refund was skipped", tc.value, tc.rate)
			}
			// Must stay within 25% share whenever a >=1 sat/vB rate fits;
			// for tiny outputs (1,100 sat) where even 1 sat/vB exceeds 25%,
			// it must fall back to the 1 sat/vB minimum relay rate.
			maxAllowed := tc.value / 4
			minFee := feeFor(minRelayFeeRate, got.RefundTx.VSize)
			if minFee > maxAllowed {
				maxAllowed = minFee
			}
			if got.RefundTx.Fee > maxAllowed {
				t.Fatalf("value=%d rate=%g: pre-signed fee %d exceeded cap %d",
					tc.value, tc.rate, got.RefundTx.Fee, maxAllowed)
			}
		}
	}

	// Genuine DestAddr error during Refresh pre-signing must be logged as-is,
	// not masked by fee-cap fallback logic.
	fhBad, ftBad := fundingTxPaying(t, pk1, 100_000)
	bBad := &stubBackend{
		feeRate: 5,
		utxos:   []chain.UTXO{{TxID: ftBad, Value: 100_000, Status: chain.Status{Confirmed: true, BlockHeight: 100}}},
		rawTx:   map[string]string{ftBad: fhBad},
	}
	mBad := newManager(t, bBad)
	swBad := &Swap{
		ID: "bb00000000000006", Network: "regtest", Role: RoleInitiator, Leg: LegSend,
		State: StateAwaitingFunding, Key: refundKey, CounterpartyPKH: redeemKey.PKH,
		SecretHash: hash, AmountSats: 100_000, Contract: c1,
		ContractAddr: a1.String(), DestAddr: "not-a-btc-address", LockTime: lockFuture,
	}
	_ = mBad.Store.Save(swBad)
	gotBad, err := mBad.Refresh(t.Context(), swBad.ID)
	if err != nil {
		t.Fatalf("Refresh(bad dest): %v", err)
	}
	if gotBad.RefundTx != nil {
		t.Fatal("Refresh built pre-signed refund for invalid DestAddr")
	}
	foundAddrErr := false
	for _, ev := range gotBad.Events {
		if strings.Contains(ev.Message, "could not pre-sign refund:") && strings.Contains(ev.Message, "invalid destination address") {
			foundAddrErr = true
		}
	}
	if !foundAddrErr {
		t.Fatalf("bad DestAddr error was not logged verbatim: %+v", gotBad.Events)
	}

	// Smooth clamping above 500 sat/vB: 500 and 501 sat/vB on a large output
	// must produce the exact same ceiling-clamped pre-signed refund (no cliff
	// dropping to 2 sat/vB at 501).
	fhBig, ftBig := fundingTxPaying(t, pk1, 4_000_000)
	runBig := func(rate float64) *SpendResult {
		b := &stubBackend{
			feeRate: rate,
			utxos:   []chain.UTXO{{TxID: ftBig, Value: 4_000_000, Status: chain.Status{Confirmed: true, BlockHeight: 100}}},
			rawTx:   map[string]string{ftBig: fhBig},
		}
		m := newManager(t, b)
		sw := &Swap{
			ID: "bb00000000000007", Network: "regtest", Role: RoleInitiator, Leg: LegSend,
			State: StateAwaitingFunding, Key: refundKey, CounterpartyPKH: redeemKey.PKH,
			SecretHash: hash, AmountSats: 4_000_000, Contract: c1,
			ContractAddr: a1.String(), DestAddr: regtestDest, LockTime: lockFuture,
		}
		_ = m.Store.Save(sw)
		got, err := m.Refresh(t.Context(), sw.ID)
		if err != nil {
			t.Fatalf("Refresh(rate=%g): %v", rate, err)
		}
		if got.RefundTx == nil {
			t.Fatalf("Refresh(rate=%g) produced nil RefundTx", rate)
		}
		return got.RefundTx
	}
	r500 := runBig(500)
	r501 := runBig(501)
	if r500.Fee != r501.Fee {
		t.Fatalf("pre-signed refund cliff between 500 (%d sat) and 501 (%d sat)", r500.Fee, r501.Fee)
	}
}

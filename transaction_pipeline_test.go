/*
 * Flow Go SDK
 *
 * Copyright Flow Foundation
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package flow_test

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/onflow/cadence"
	jsoncdc "github.com/onflow/cadence/encoding/json"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ethereum/go-ethereum/rlp"

	"github.com/onflow/flow-go-sdk"
	"github.com/onflow/flow-go-sdk/test"
)

// ---------------------------------------------------------------------------
// Deep-copy helpers — every test gets its own transaction for parallel safety.
// ---------------------------------------------------------------------------

// deepCopyTx returns a fully independent clone of tx.
// Slice fields (Script, Arguments, signatures) are deep-copied so concurrent
// mutation in parallel subtests cannot cause data races or phantom failures.
func deepCopyTx(tx *flow.Transaction) *flow.Transaction {
	cp := *tx

	if tx.Script != nil {
		cp.Script = make([]byte, len(tx.Script))
		copy(cp.Script, tx.Script)
	}

	if tx.Arguments != nil {
		cp.Arguments = make([][]byte, len(tx.Arguments))
		for i, arg := range tx.Arguments {
			cp.Arguments[i] = make([]byte, len(arg))
			copy(cp.Arguments[i], arg)
		}
	}

	if tx.PayloadSignatures != nil {
		cp.PayloadSignatures = make([]flow.TransactionSignature, len(tx.PayloadSignatures))
		for i, s := range tx.PayloadSignatures {
			cp.PayloadSignatures[i] = deepCopySig(s)
		}
	}

	if tx.EnvelopeSignatures != nil {
		cp.EnvelopeSignatures = make([]flow.TransactionSignature, len(tx.EnvelopeSignatures))
		for i, s := range tx.EnvelopeSignatures {
			cp.EnvelopeSignatures[i] = deepCopySig(s)
		}
	}

	return &cp
}

func deepCopySig(s flow.TransactionSignature) flow.TransactionSignature {
	cp := s
	if s.Signature != nil {
		cp.Signature = make([]byte, len(s.Signature))
		copy(cp.Signature, s.Signature)
	}
	if s.ExtensionData != nil {
		cp.ExtensionData = make([]byte, len(s.ExtensionData))
		copy(cp.ExtensionData, s.ExtensionData)
	}
	return cp
}

// ---------------------------------------------------------------------------
// Diagnostic helpers — pinpoint failure stage without leaking secrets.
// These are test-only utilities; they do not alter any public API.
// ---------------------------------------------------------------------------

// diffStage returns the name of the first field where two transactions differ.
// It inspects fields in the order they appear in the canonical payload, so
// the returned string directly tells the tester which assembly step changed.
// Returns "" when the transactions are identical.
func diffStage(a, b *flow.Transaction) string {
	if !bytes.Equal(a.Script, b.Script) {
		return "script"
	}
	if len(a.Arguments) != len(b.Arguments) {
		return fmt.Sprintf("argument_count(%d vs %d)", len(a.Arguments), len(b.Arguments))
	}
	for i := range a.Arguments {
		if !bytes.Equal(a.Arguments[i], b.Arguments[i]) {
			return fmt.Sprintf("argument[%d]", i)
		}
	}
	if a.ReferenceBlockID != b.ReferenceBlockID {
		return "reference_block_id"
	}
	if a.GasLimit != b.GasLimit {
		return "gas_limit"
	}
	if a.ProposalKey.Address != b.ProposalKey.Address {
		return "proposal_key_address"
	}
	if a.ProposalKey.KeyIndex != b.ProposalKey.KeyIndex {
		return "proposal_key_index"
	}
	if a.ProposalKey.SequenceNumber != b.ProposalKey.SequenceNumber {
		return "proposal_key_sequence_number"
	}
	if a.Payer != b.Payer {
		return "payer"
	}
	if len(a.Authorizers) != len(b.Authorizers) {
		return fmt.Sprintf("authorizer_count(%d vs %d)", len(a.Authorizers), len(b.Authorizers))
	}
	for i := range a.Authorizers {
		if a.Authorizers[i] != b.Authorizers[i] {
			return fmt.Sprintf("authorizer[%d]", i)
		}
	}
	return ""
}

// assertPipelineConsistency verifies a transaction at each stage of the
// construct → sign → encode → decode pipeline.  On failure the assertion
// message names the exact stage where the mismatch first appears:
//
//	"payload assembly", "payload signatures", "envelope signatures", or
//	"full encoding".
//
// No private keys or complete signatures are included in diagnostics —
// only byte lengths and 4-byte hex prefixes.
func assertPipelineConsistency(t *testing.T, tx *flow.Transaction) {
	t.Helper()

	txCopy := deepCopyTx(tx)

	payloadBefore := tx.PayloadMessage()
	envelopeBefore := tx.EnvelopeMessage()

	// Re-derive to check idempotency.
	payloadAgain := tx.PayloadMessage()
	envelopeAgain := tx.EnvelopeMessage()
	if !bytes.Equal(payloadBefore, payloadAgain) {
		t.Fatalf("PayloadMessage not idempotent: %x vs %x",
			truncB(payloadBefore), truncB(payloadAgain))
	}
	if !bytes.Equal(envelopeBefore, envelopeAgain) {
		t.Fatalf("EnvelopeMessage not idempotent: %x vs %x",
			truncB(envelopeBefore), truncB(envelopeAgain))
	}

	encoded := tx.Encode()

	decoded, err := flow.DecodeTransaction(encoded)
	require.NoError(t, err, "DecodeTransaction")

	if stage := diffStage(txCopy, decoded); stage != "" {
		t.Fatalf("assembly mismatch at %s", stage)
	}

	decPayload := decoded.PayloadMessage()
	if !bytes.Equal(payloadBefore, decPayload) {
		t.Fatalf("payload mismatch after decode: want %x, got %x",
			truncB(payloadBefore), truncB(decPayload))
	}

	decEnvelope := decoded.EnvelopeMessage()
	if !bytes.Equal(envelopeBefore, decEnvelope) {
		t.Fatalf("envelope mismatch after decode: want %x, got %x",
			truncB(envelopeBefore), truncB(decEnvelope))
	}

	if len(tx.PayloadSignatures) > 0 {
		for i, s := range tx.PayloadSignatures {
			ds := decoded.PayloadSignatures[i]
			if s.Address != ds.Address || s.KeyIndex != ds.KeyIndex {
				t.Fatalf("payload sig[%d] mismatch: addr=%s keyIdx=%d vs addr=%s keyIdx=%d",
					i, s.Address, s.KeyIndex, ds.Address, ds.KeyIndex)
			}
			if !bytes.Equal(s.Signature, ds.Signature) {
				t.Fatalf("payload sig[%d] bytes: len %d vs %d",
					i, len(s.Signature), len(ds.Signature))
			}
		}
	}

	if len(tx.EnvelopeSignatures) > 0 {
		for i, s := range tx.EnvelopeSignatures {
			ds := decoded.EnvelopeSignatures[i]
			if s.Address != ds.Address || s.KeyIndex != ds.KeyIndex {
				t.Fatalf("envelope sig[%d] mismatch: addr=%s keyIdx=%d vs addr=%s keyIdx=%d",
					i, s.Address, s.KeyIndex, ds.Address, ds.KeyIndex)
			}
			if !bytes.Equal(s.Signature, ds.Signature) {
				t.Fatalf("envelope sig[%d] bytes: len %d vs %d",
					i, len(s.Signature), len(ds.Signature))
			}
		}
	}

	reEncoded := decoded.Encode()
	if !bytes.Equal(encoded, reEncoded) {
		t.Fatalf("full encoding mismatch: original=%x, re-encoded=%x",
			truncB(encoded), truncB(reEncoded))
	}

	assert.Equal(t, tx.ID(), decoded.ID(), "transaction ID mismatch after round-trip")
}

// truncB returns a short hex prefix for diagnostics, never exposing full
// signatures or key material.
func truncB(b []byte) []byte {
	if len(b) <= 16 {
		return b
	}
	return b[:16]
}

// ---------------------------------------------------------------------------
// Test fixtures — deterministic factory functions.
// Each call returns a fresh set of values; nothing is shared between tests.
// ---------------------------------------------------------------------------

var fixtureScript = []byte(`transaction { execute { log("pipeline test") } }`)

func fixtureAddresses() *test.Addresses {
	return test.AddressGenerator()
}

// newSinglePartyTx builds an unsigned transaction where one account is
// proposer, payer, and sole authorizer — matching the pattern used in
// examples/transaction_signing/single_party.
func newSinglePartyTx() (
	tx *flow.Transaction,
	addr flow.Address,
	keyIdx uint32,
	seqNum uint64,
) {
	addrs := fixtureAddresses()
	addr = addrs.New()
	keyIdx = 0
	seqNum = 42

	tx = flow.NewTransaction().
		SetScript(fixtureScript).
		SetReferenceBlockID(flow.HexToID(
			"f0e4c2f76c58916ec258f246851bea091d14d4247a2fc3e18694461b1816e13b")).
		SetComputeLimit(100).
		SetProposalKey(addr, keyIdx, seqNum).
		SetPayer(addr).
		AddAuthorizer(addr)

	return tx, addr, keyIdx, seqNum
}

// newSinglePartyMultisigTx builds an unsigned transaction for a single
// account with two keys (weight 500 each) — matching the pattern used in
// examples/transaction_signing/single_party_multisig.
func newSinglePartyMultisigTx() (
	tx *flow.Transaction,
	addr flow.Address,
	keyIdx0, keyIdx1 uint32,
	seqNum uint64,
) {
	addrs := fixtureAddresses()
	addr = addrs.New()
	keyIdx0 = 0
	keyIdx1 = 1
	seqNum = 42

	tx = flow.NewTransaction().
		SetScript(fixtureScript).
		SetReferenceBlockID(flow.HexToID(
			"f0e4c2f76c58916ec258f246851bea091d14d4247a2fc3e18694461b1816e13b")).
		SetComputeLimit(100).
		SetProposalKey(addr, keyIdx0, seqNum).
		SetPayer(addr).
		AddAuthorizer(addr)

	return tx, addr, keyIdx0, keyIdx1, seqNum
}

// newMultiPartyTx builds an unsigned transaction where account1 is proposer
// and authorizer, account2 is payer — matching the pattern used in
// examples/transaction_signing/multi_party.
func newMultiPartyTx() (
	tx *flow.Transaction,
	propAddr, payerAddr flow.Address,
	propKeyIdx, payerKeyIdx uint32,
	propSeqNum uint64,
) {
	addrs := fixtureAddresses()
	propAddr = addrs.New()
	payerAddr = addrs.New()
	propKeyIdx = 0
	payerKeyIdx = 0
	propSeqNum = 42

	tx = flow.NewTransaction().
		SetScript(fixtureScript).
		SetReferenceBlockID(flow.HexToID(
			"f0e4c2f76c58916ec258f246851bea091d14d4247a2fc3e18694461b1816e13b")).
		SetComputeLimit(100).
		SetProposalKey(propAddr, propKeyIdx, propSeqNum).
		SetPayer(payerAddr).
		AddAuthorizer(propAddr)

	return tx, propAddr, payerAddr, propKeyIdx, payerKeyIdx, propSeqNum
}

// newMultiPartyTwoAuthTx builds an unsigned transaction with two authorizers
// and a separate payer — matching examples/transaction_signing/
// multi_party_two_authorizers.
func newMultiPartyTwoAuthTx() (
	tx *flow.Transaction,
	propAddr, auth2Addr, payerAddr flow.Address,
	propKeyIdx, auth2KeyIdx, payerKeyIdx uint32,
	propSeqNum uint64,
) {
	addrs := fixtureAddresses()
	propAddr = addrs.New()
	auth2Addr = addrs.New()
	payerAddr = addrs.New()
	propKeyIdx = 0
	auth2KeyIdx = 0
	payerKeyIdx = 0
	propSeqNum = 42

	tx = flow.NewTransaction().
		SetScript(fixtureScript).
		SetReferenceBlockID(flow.HexToID(
			"f0e4c2f76c58916ec258f246851bea091d14d4247a2fc3e18694461b1816e13b")).
		SetComputeLimit(100).
		SetProposalKey(propAddr, propKeyIdx, propSeqNum).
		SetPayer(payerAddr).
		AddAuthorizer(propAddr).
		AddAuthorizer(auth2Addr)

	return tx, propAddr, auth2Addr, payerAddr,
		propKeyIdx, auth2KeyIdx, payerKeyIdx, propSeqNum
}

// newMultiPartyMultisigTx builds an unsigned transaction with two accounts,
// each having two keys (weight 500) — matching examples/transaction_signing/
// multi_party_multisig.
func newMultiPartyMultisigTx() (
	tx *flow.Transaction,
	propAddr, payerAddr flow.Address,
	propKeyIdx0, propKeyIdx1 uint32,
	payerKeyIdx0, payerKeyIdx1 uint32,
	propSeqNum uint64,
) {
	addrs := fixtureAddresses()
	propAddr = addrs.New()
	payerAddr = addrs.New()
	propKeyIdx0 = 0
	propKeyIdx1 = 1
	payerKeyIdx0 = 0
	payerKeyIdx1 = 1
	propSeqNum = 42

	tx = flow.NewTransaction().
		SetScript(fixtureScript).
		SetReferenceBlockID(flow.HexToID(
			"f0e4c2f76c58916ec258f246851bea091d14d4247a2fc3e18694461b1816e13b")).
		SetComputeLimit(100).
		SetProposalKey(propAddr, propKeyIdx0, propSeqNum).
		SetPayer(payerAddr).
		AddAuthorizer(propAddr)

	return tx, propAddr, payerAddr,
		propKeyIdx0, propKeyIdx1,
		payerKeyIdx0, payerKeyIdx1,
		propSeqNum
}

// ---------------------------------------------------------------------------
// Tests: diagnostic helpers
// ---------------------------------------------------------------------------

func TestDiagnosticDiffStage(t *testing.T) {
	t.Parallel()

	t.Run("detects script change", func(t *testing.T) {
		t.Parallel()
		tx, _, _, _ := newSinglePartyTx()
		mut := deepCopyTx(tx)
		mut.Script = []byte("different")
		assert.Equal(t, "script", diffStage(tx, mut))
	})

	t.Run("detects argument change", func(t *testing.T) {
		t.Parallel()
		tx, _, _, _ := newSinglePartyTx()
		_ = tx.AddArgument(cadence.String("hello"))
		mut := deepCopyTx(tx)
		mut.Arguments[0] = jsoncdc.MustEncode(cadence.String("world"))
		assert.Equal(t, "argument[0]", diffStage(tx, mut))
	})

	t.Run("detects reference block change", func(t *testing.T) {
		t.Parallel()
		tx, _, _, _ := newSinglePartyTx()
		mut := deepCopyTx(tx)
		mut.ReferenceBlockID = flow.HexToID("aa")
		assert.Equal(t, "reference_block_id", diffStage(tx, mut))
	})

	t.Run("detects gas limit change", func(t *testing.T) {
		t.Parallel()
		tx, _, _, _ := newSinglePartyTx()
		mut := deepCopyTx(tx)
		mut.GasLimit = 999
		assert.Equal(t, "gas_limit", diffStage(tx, mut))
	})

	t.Run("detects proposal key address change", func(t *testing.T) {
		t.Parallel()
		tx, _, _, _ := newSinglePartyTx()
		mut := deepCopyTx(tx)
		mut.ProposalKey.Address = flow.HexToAddress("ff")
		assert.Equal(t, "proposal_key_address", diffStage(tx, mut))
	})

	t.Run("detects payer change", func(t *testing.T) {
		t.Parallel()
		tx, _, _, _ := newSinglePartyTx()
		mut := deepCopyTx(tx)
		mut.Payer = flow.HexToAddress("ee")
		assert.Equal(t, "payer", diffStage(tx, mut))
	})

	t.Run("identical returns empty", func(t *testing.T) {
		t.Parallel()
		tx, _, _, _ := newSinglePartyTx()
		clone := deepCopyTx(tx)
		assert.Equal(t, "", diffStage(tx, clone))
	})
}

// ---------------------------------------------------------------------------
// Tests: mutation and determinism
// ---------------------------------------------------------------------------

// TestMutationDetectedAtEachStage verifies that any field mutation is caught
// by the diagnostic helpers and the failure message names the exact stage.
func TestMutationDetectedAtEachStage(t *testing.T) {
	t.Parallel()

	cases := []struct {
		stage   string
		mutate  func(tx *flow.Transaction)
	}{
		{"script", func(tx *flow.Transaction) {
			tx.Script = []byte(`transaction { execute { log("MUTATED") } }`)
		}},
		{"reference_block_id", func(tx *flow.Transaction) {
			tx.ReferenceBlockID = flow.HexToID("deadbeef")
		}},
		{"gas_limit", func(tx *flow.Transaction) {
			tx.GasLimit = 1
		}},
		{"proposal_key_sequence_number", func(tx *flow.Transaction) {
			tx.ProposalKey.SequenceNumber = 999
		}},
		{"payer", func(tx *flow.Transaction) {
			tx.Payer = flow.HexToAddress("ff")
		}},
		{"authorizer[0]", func(tx *flow.Transaction) {
			tx.Authorizers[0] = flow.HexToAddress("deadbeef")
		}},
	}

	for _, tc := range cases {
		t.Run(tc.stage, func(t *testing.T) {
			t.Parallel()
			tx, _, _, _ := newSinglePartyTx()
			original := deepCopyTx(tx)
			tc.mutate(tx)

			stage := diffStage(original, tx)
			assert.Equal(t, tc.stage, stage,
				"mutation should be detected at stage %q, got %q", tc.stage, stage)
		})
	}
}

// TestArgumentMutation_NoPhantomIDChange catches the case where
// PayloadMessage() mutates the transaction's Arguments slice in place
// (trailing-newline stripping for non-system transactions).  If the
// arguments don't have trailing newlines the ID must be stable.
func TestArgumentMutation_NoPhantomIDChange(t *testing.T) {
	t.Parallel()

	tx, _, _, _ := newSinglePartyTx()
	_ = tx.AddArgument(cadence.String("hello"))

	idBefore := tx.ID()
	_ = tx.PayloadMessage()
	idAfter := tx.ID()

	assert.Equal(t, idBefore, idAfter,
		"PayloadMessage must not alter ID when arguments have no trailing newlines")
}

// TestArgumentMutation_TrailingNewlineStability verifies that even when
// arguments have trailing newlines (which PayloadMessage strips for non-system
// transactions), repeated calls produce the same payload and ID.
func TestArgumentMutation_TrailingNewlineStability(t *testing.T) {
	t.Parallel()

	tx, _, _, _ := newSinglePartyTx()
	// Add argument whose JSON-CDC encoding ends with \n (from json.Marshal).
	rawArg := append(jsoncdc.MustEncode(cadence.String("hello")), byte('\n'))
	tx.AddRawArgument(rawArg)

	p1 := tx.PayloadMessage()
	p2 := tx.PayloadMessage()
	assert.Equal(t, p1, p2,
		"PayloadMessage must be stable after first newline strip")

	id1 := tx.ID()
	id2 := tx.ID()
	assert.Equal(t, id1, id2,
		"ID must be stable after PayloadMessage stabilises")
}

// TestSigningInvariants_DeterministicPipeline signs a transaction twice from
// the same inputs and verifies every intermediate value is identical.  This
// catches bugs where signer ordering, index computation, or canonical-form
// selection produce non-deterministic output.
func TestSigningInvariants_DeterministicPipeline(t *testing.T) {
	t.Parallel()

	sign := func() (*flow.Transaction, []byte, []byte, flow.Identifier) {
		tx, addr, keyIdx, _ := newSinglePartyTx()

		require.NoError(t,
			tx.SignPayload(addr, keyIdx, test.MockSigner([]byte{0xAA})))
		require.NoError(t,
			tx.SignEnvelope(addr, keyIdx, test.MockSigner([]byte{0xBB})))

		return tx, tx.PayloadMessage(), tx.EnvelopeMessage(), tx.ID()
	}

	tx1, payload1, envelope1, id1 := sign()
	tx2, payload2, envelope2, id2 := sign()

	assert.Equal(t, payload1, payload2, "payload bytes diverged between two runs")
	assert.Equal(t, envelope1, envelope2, "envelope bytes diverged between two runs")
	assert.Equal(t, id1, id2, "transaction ID diverged between two runs")
	assert.Equal(t, tx1.Encode(), tx2.Encode(), "full encoding diverged between two runs")
}

// TestPayloadIdempotency_MultipleCalls verifies that PayloadMessage and
// EnvelopeMessage are safe to call repeatedly without side-effects on the
// computed bytes.
func TestPayloadIdempotency_MultipleCalls(t *testing.T) {
	t.Parallel()

	tx, addr, keyIdx, _ := newSinglePartyTx()
	require.NoError(t, tx.SignPayload(addr, keyIdx, test.MockSigner([]byte{1})))

	first := tx.PayloadMessage()
	for i := 0; i < 5; i++ {
		assert.Equal(t, first, tx.PayloadMessage(),
			"PayloadMessage diverged on call %d", i+2)
	}

	require.NoError(t, tx.SignEnvelope(addr, keyIdx, test.MockSigner([]byte{2})))

	envFirst := tx.EnvelopeMessage()
	for i := 0; i < 5; i++ {
		assert.Equal(t, envFirst, tx.EnvelopeMessage(),
			"EnvelopeMessage diverged on call %d", i+2)
	}
}

// ---------------------------------------------------------------------------
// Tests: example signing-pattern regression
// ---------------------------------------------------------------------------

func TestExampleRegression_SingleParty(t *testing.T) {
	t.Parallel()

	// One account is proposer, payer, and authorizer; signs envelope only.
	tx, addr, keyIdx, _ := newSinglePartyTx()

	require.NoError(t,
		tx.SignEnvelope(addr, keyIdx, test.MockSigner([]byte{0x01})))

	require.Len(t, tx.PayloadSignatures, 0)
	require.Len(t, tx.EnvelopeSignatures, 1)

	assertPipelineConsistency(t, tx)
}

func TestExampleRegression_SinglePartyMultisig(t *testing.T) {
	t.Parallel()

	// One account, two keys (weight 500 each); both sign envelope.
	tx, addr, keyIdx0, keyIdx1, _ := newSinglePartyMultisigTx()

	require.NoError(t,
		tx.SignEnvelope(addr, keyIdx0, test.MockSigner([]byte{0x01})))
	require.NoError(t,
		tx.SignEnvelope(addr, keyIdx1, test.MockSigner([]byte{0x02})))

	require.Len(t, tx.PayloadSignatures, 0)
	require.Len(t, tx.EnvelopeSignatures, 2)

	assertPipelineConsistency(t, tx)
}

func TestExampleRegression_MultiParty(t *testing.T) {
	t.Parallel()

	// account1 is proposer+authorizer (signs payload),
	// account2 is payer (signs envelope).
	tx, propAddr, payerAddr, propKeyIdx, payerKeyIdx, _ := newMultiPartyTx()

	require.NoError(t,
		tx.SignPayload(propAddr, propKeyIdx, test.MockSigner([]byte{0x01})))
	require.NoError(t,
		tx.SignEnvelope(payerAddr, payerKeyIdx, test.MockSigner([]byte{0x02})))

	require.Len(t, tx.PayloadSignatures, 1)
	require.Len(t, tx.EnvelopeSignatures, 1)

	encoded := tx.Encode()
	decoded, err := flow.DecodeTransaction(encoded)
	require.NoError(t, err)

	assert.Equal(t, propAddr, decoded.PayloadSignatures[0].Address,
		"payload signer should be proposer")
	assert.Equal(t, payerAddr, decoded.EnvelopeSignatures[0].Address,
		"envelope signer should be payer")

	assertPipelineConsistency(t, tx)
}

func TestExampleRegression_MultiPartyTwoAuthorizers(t *testing.T) {
	t.Parallel()

	tx, propAddr, auth2Addr, payerAddr,
		propKeyIdx, auth2KeyIdx, payerKeyIdx, _ := newMultiPartyTwoAuthTx()

	// Both authorizers sign the payload; payer signs the envelope.
	require.NoError(t,
		tx.SignPayload(propAddr, propKeyIdx, test.MockSigner([]byte{0x01})))
	require.NoError(t,
		tx.SignPayload(auth2Addr, auth2KeyIdx, test.MockSigner([]byte{0x02})))
	require.NoError(t,
		tx.SignEnvelope(payerAddr, payerKeyIdx, test.MockSigner([]byte{0x03})))

	require.Len(t, tx.PayloadSignatures, 2)
	require.Len(t, tx.EnvelopeSignatures, 1)

	encoded := tx.Encode()
	decoded, err := flow.DecodeTransaction(encoded)
	require.NoError(t, err)

	assert.Len(t, decoded.Authorizers, 2)
	assert.Equal(t, propAddr, decoded.Authorizers[0])
	assert.Equal(t, auth2Addr, decoded.Authorizers[1])

	assertPipelineConsistency(t, tx)
}

func TestExampleRegression_MultiPartyMultisig(t *testing.T) {
	t.Parallel()

	// account1 (proposer+authorizer) has 2 keys; both sign payload.
	// account2 (payer) has 2 keys; both sign envelope.
	tx, propAddr, payerAddr,
		propKeyIdx0, propKeyIdx1,
		payerKeyIdx0, payerKeyIdx1, _ := newMultiPartyMultisigTx()

	require.NoError(t,
		tx.SignPayload(propAddr, propKeyIdx0, test.MockSigner([]byte{0x01})))
	require.NoError(t,
		tx.SignPayload(propAddr, propKeyIdx1, test.MockSigner([]byte{0x02})))
	require.NoError(t,
		tx.SignEnvelope(payerAddr, payerKeyIdx0, test.MockSigner([]byte{0x03})))
	require.NoError(t,
		tx.SignEnvelope(payerAddr, payerKeyIdx1, test.MockSigner([]byte{0x04})))

	require.Len(t, tx.PayloadSignatures, 2)
	require.Len(t, tx.EnvelopeSignatures, 2)

	assertPipelineConsistency(t, tx)
}

// TestExampleRegression_SendTransactions mirrors the common send path in
// examples/send_transactions: the service account is proposer, payer, and
// authorizer, and only the envelope is signed.
func TestExampleRegression_SendTransactions(t *testing.T) {
	t.Parallel()

	addrs := fixtureAddresses()
	serviceAddr := addrs.New()

	tx := flow.NewTransaction().
		SetPayer(serviceAddr).
		SetProposalKey(serviceAddr, 0, 42).
		SetScript([]byte(`transaction { prepare(signer: auth(Storage) &Account) {} execute { log("test") } }`)).
		AddAuthorizer(serviceAddr).
		SetReferenceBlockID(flow.HexToID(
			"f0e4c2f76c58916ec258f246851bea091d14d4247a2fc3e18694461b1816e13b")).
		SetComputeLimit(100)

	require.NoError(t,
		tx.SignEnvelope(serviceAddr, 0, test.MockSigner([]byte{0xAA})))

	assertPipelineConsistency(t, tx)
}

// ---------------------------------------------------------------------------
// Tests: legacy-format replay
// ---------------------------------------------------------------------------

// encodeLegacyRLP manually RLP-encodes a transaction in the legacy 3-field
// signature format (no ExtensionData).  This simulates bytes captured from
// an older SDK or network node that only emitted the legacy canonical form.
func encodeLegacyRLP(t *testing.T, tx *flow.Transaction) []byte {
	t.Helper()

	type legacySig struct {
		SignerIndex uint
		KeyIndex    uint32
		Signature   []byte
	}

	type legacyTx struct {
		Payload            interface{}
		PayloadSignatures  interface{}
		EnvelopeSignatures interface{}
	}

	toLegacySigs := func(sigs []flow.TransactionSignature) []legacySig {
		out := make([]legacySig, len(sigs))
		for i, s := range sigs {
			out[i] = legacySig{
				SignerIndex: uint(s.SignerIndex),
				KeyIndex:    s.KeyIndex,
				Signature:   s.Signature,
			}
		}
		return out
	}

	// Use the same payload canonical form the SDK uses internally.
	// We access it indirectly through PayloadMessage, but we need the struct
	// for RLP list encoding.  Re-derive by decoding the payload bytes.
	payloadBytes := tx.PayloadMessage()

	type payloadStruct struct {
		Script                    []byte
		Arguments                 [][]byte
		ReferenceBlockID          []byte
		GasLimit                  uint64
		ProposalKeyAddress        []byte
		ProposalKeyIndex          uint32
		ProposalKeySequenceNumber uint64
		Payer                     []byte
		Authorizers               [][]byte
	}

	var payload payloadStruct
	require.NoError(t, rlp.DecodeBytes(payloadBytes, &payload))

	full := legacyTx{
		Payload:            payload,
		PayloadSignatures:  toLegacySigs(tx.PayloadSignatures),
		EnvelopeSignatures: toLegacySigs(tx.EnvelopeSignatures),
	}

	encoded, err := rlp.EncodeToBytes(full)
	require.NoError(t, err)
	return encoded
}

func TestLegacyFormat_ReplayProducesSameID(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		sign func(t *testing.T) *flow.Transaction
	}{
		{
			name: "single party",
			sign: func(t *testing.T) *flow.Transaction {
				tx, addr, keyIdx, _ := newSinglePartyTx()
				require.NoError(t, tx.SignPayload(addr, keyIdx, test.MockSigner([]byte{0x01})))
				require.NoError(t, tx.SignEnvelope(addr, keyIdx, test.MockSigner([]byte{0x02})))
				return tx
			},
		},
		{
			name: "multi party",
			sign: func(t *testing.T) *flow.Transaction {
				tx, propAddr, payerAddr, propKeyIdx, payerKeyIdx, _ := newMultiPartyTx()
				require.NoError(t, tx.SignPayload(propAddr, propKeyIdx, test.MockSigner([]byte{0x01})))
				require.NoError(t, tx.SignEnvelope(payerAddr, payerKeyIdx, test.MockSigner([]byte{0x02})))
				return tx
			},
		},
		{
			name: "multi party multisig",
			sign: func(t *testing.T) *flow.Transaction {
				tx, propAddr, payerAddr,
					pki0, pki1, pyi0, pyi1, _ := newMultiPartyMultisigTx()
				require.NoError(t, tx.SignPayload(propAddr, pki0, test.MockSigner([]byte{0x01})))
				require.NoError(t, tx.SignPayload(propAddr, pki1, test.MockSigner([]byte{0x02})))
				require.NoError(t, tx.SignEnvelope(payerAddr, pyi0, test.MockSigner([]byte{0x03})))
				require.NoError(t, tx.SignEnvelope(payerAddr, pyi1, test.MockSigner([]byte{0x04})))
				return tx
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tx := tc.sign(t)

			// All signatures in these fixtures are plain (no extension data),
			// so the SDK's Encode() already uses the legacy 3-field form.
			// Capture those bytes as our "wire capture" from an old node.
			legacyBytes := encodeLegacyRLP(t, tx)
			originalBytes := tx.Encode()

			// The legacy encoding must be a prefix of (or equal to) the full
			// encoding — both should decode to the same transaction.
			decodedLegacy, err := flow.DecodeTransaction(legacyBytes)
			require.NoError(t, err, "decode legacy bytes")

			decodedModern, err := flow.DecodeTransaction(originalBytes)
			require.NoError(t, err, "decode modern bytes")

			assert.Equal(t, decodedLegacy.ID(), decodedModern.ID(),
				"legacy and modern decode must produce the same transaction ID")
			assert.Equal(t, decodedLegacy.ID(), tx.ID(),
				"decoded legacy ID must match original")

			if stage := diffStage(decodedLegacy, decodedModern); stage != "" {
				t.Fatalf("legacy vs modern field mismatch at: %s", stage)
			}

			// Re-encode the legacy-decoded tx and verify ID stability.
			assert.Equal(t, decodedLegacy.Encode(), decodedModern.Encode(),
				"re-encoded bytes must match")
		})
	}
}

// TestLegacyFormat_RoundTripEnvelopeOnly tests decoding a legacy-format
// envelope (payload + payload signatures, no envelope signatures) and
// verifies the decoded transaction is consistent.
func TestLegacyFormat_RoundTripEnvelopeOnly(t *testing.T) {
	t.Parallel()

	tx, propAddr, payerAddr, propKeyIdx, payerKeyIdx, _ := newMultiPartyTx()

	// Proposer signs payload.
	require.NoError(t,
		tx.SignPayload(propAddr, propKeyIdx, test.MockSigner([]byte{0x01})))

	// Capture envelope bytes (payload + payload sigs) in legacy format.
	envelopeBytes := tx.EnvelopeMessage()

	decoded, err := flow.DecodeTransaction(envelopeBytes)
	require.NoError(t, err, "decode envelope-only legacy bytes")

	assert.Equal(t, tx.Script, decoded.Script)
	assert.Equal(t, tx.Payer, decoded.Payer)
	assert.Equal(t, tx.ProposalKey, decoded.ProposalKey)
	require.Len(t, decoded.PayloadSignatures, 1)
	assert.Equal(t, propAddr, decoded.PayloadSignatures[0].Address)
	assert.Empty(t, decoded.EnvelopeSignatures)

	// Complete the signing as the payer would, and verify full pipeline.
	require.NoError(t,
		decoded.SignEnvelope(payerAddr, payerKeyIdx, test.MockSigner([]byte{0x02})))

	assertPipelineConsistency(t, decoded)
}

// ---------------------------------------------------------------------------
// Tests: wire encoding (serialize → deserialize → re-serialize)
// ---------------------------------------------------------------------------

func TestWireEncoding_RoundTrip(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		sign func(t *testing.T) *flow.Transaction
	}{
		{
			name: "single party",
			sign: func(t *testing.T) *flow.Transaction {
				tx, addr, keyIdx, _ := newSinglePartyTx()
				require.NoError(t, tx.SignEnvelope(addr, keyIdx, test.MockSigner([]byte{0x01})))
				return tx
			},
		},
		{
			name: "single party multisig",
			sign: func(t *testing.T) *flow.Transaction {
				tx, addr, ki0, ki1, _ := newSinglePartyMultisigTx()
				require.NoError(t, tx.SignEnvelope(addr, ki0, test.MockSigner([]byte{0x01})))
				require.NoError(t, tx.SignEnvelope(addr, ki1, test.MockSigner([]byte{0x02})))
				return tx
			},
		},
		{
			name: "multi party",
			sign: func(t *testing.T) *flow.Transaction {
				tx, propAddr, payerAddr, pki, pyi, _ := newMultiPartyTx()
				require.NoError(t, tx.SignPayload(propAddr, pki, test.MockSigner([]byte{0x01})))
				require.NoError(t, tx.SignEnvelope(payerAddr, pyi, test.MockSigner([]byte{0x02})))
				return tx
			},
		},
		{
			name: "multi party two authorizers",
			sign: func(t *testing.T) *flow.Transaction {
				tx, propAddr, auth2Addr, payerAddr,
					pki, a2ki, pyi, _ := newMultiPartyTwoAuthTx()
				require.NoError(t, tx.SignPayload(propAddr, pki, test.MockSigner([]byte{0x01})))
				require.NoError(t, tx.SignPayload(auth2Addr, a2ki, test.MockSigner([]byte{0x02})))
				require.NoError(t, tx.SignEnvelope(payerAddr, pyi, test.MockSigner([]byte{0x03})))
				return tx
			},
		},
		{
			name: "multi party multisig",
			sign: func(t *testing.T) *flow.Transaction {
				tx, propAddr, payerAddr,
					pki0, pki1, pyi0, pyi1, _ := newMultiPartyMultisigTx()
				require.NoError(t, tx.SignPayload(propAddr, pki0, test.MockSigner([]byte{0x01})))
				require.NoError(t, tx.SignPayload(propAddr, pki1, test.MockSigner([]byte{0x02})))
				require.NoError(t, tx.SignEnvelope(payerAddr, pyi0, test.MockSigner([]byte{0x03})))
				require.NoError(t, tx.SignEnvelope(payerAddr, pyi1, test.MockSigner([]byte{0x04})))
				return tx
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tx := tc.sign(t)
			originalID := tx.ID()
			originalEncoded := tx.Encode()

			// Simulate: Node A serializes → wire → Node B deserializes.
			decoded, err := flow.DecodeTransaction(originalEncoded)
			require.NoError(t, err)

			assert.Equal(t, originalID, decoded.ID(),
				"ID must survive wire round-trip")

			reEncoded := decoded.Encode()
			assert.Equal(t, originalEncoded, reEncoded,
				"encoding must be byte-identical after round-trip")

			// Simulate: Node B re-serializes → wire → Node C deserializes.
			decodedAgain, err := flow.DecodeTransaction(reEncoded)
			require.NoError(t, err)

			assert.Equal(t, originalID, decodedAgain.ID(),
				"ID must survive double round-trip")

			if stage := diffStage(tx, decodedAgain); stage != "" {
				t.Fatalf("field mismatch after double round-trip at: %s", stage)
			}
		})
	}
}

// TestWireEncoding_PayloadOnlyRoundTrip verifies that a partially-signed
// transaction (payload only, no envelope signatures) survives serialization.
func TestWireEncoding_PayloadOnlyRoundTrip(t *testing.T) {
	t.Parallel()

	tx, addr, keyIdx, _ := newSinglePartyTx()
	require.NoError(t,
		tx.SignPayload(addr, keyIdx, test.MockSigner([]byte{0x01})))

	payloadBytes := tx.PayloadMessage()
	decoded, err := flow.DecodeTransaction(payloadBytes)
	require.NoError(t, err)

	assert.Equal(t, tx.Script, decoded.Script)
	assert.Equal(t, tx.Payer, decoded.Payer)
	assert.Empty(t, decoded.PayloadSignatures)
	assert.Empty(t, decoded.EnvelopeSignatures)
}

// TestWireEncoding_WithArguments verifies round-trip fidelity when the
// transaction carries Cadence arguments of various types.
func TestWireEncoding_WithArguments(t *testing.T) {
	t.Parallel()

	tx, addr, keyIdx, _ := newSinglePartyTx()

	require.NoError(t, tx.AddArgument(cadence.String("hello")))
	require.NoError(t, tx.AddArgument(cadence.NewInt(42)))
	require.NoError(t, tx.AddArgument(cadence.NewUFix64(12345678)))

	require.NoError(t,
		tx.SignEnvelope(addr, keyIdx, test.MockSigner([]byte{0x01})))

	encoded := tx.Encode()
	decoded, err := flow.DecodeTransaction(encoded)
	require.NoError(t, err)

	require.Len(t, decoded.Arguments, 3)

	arg0, err := decoded.Argument(0)
	require.NoError(t, err)
	assert.Equal(t, cadence.String("hello"), arg0)

	arg1, err := decoded.Argument(1)
	require.NoError(t, err)
	assert.Equal(t, cadence.NewInt(42), arg1)

	assertPipelineConsistency(t, tx)
}

// ---------------------------------------------------------------------------
// Tests: parallel isolation — no shared mutable state
// ---------------------------------------------------------------------------

// TestParallelIsolation_NoSharedState runs the same signing scenario many
// times in parallel to catch data races or accidental shared-state bugs.
// Each goroutine works on its own deep-copied transaction.
func TestParallelIsolation_NoSharedState(t *testing.T) {
	t.Parallel()

	const N = 20

	for i := 0; i < N; i++ {
		t.Run(fmt.Sprintf("instance_%d", i), func(t *testing.T) {
			t.Parallel()

			// Each instance gets a fully independent transaction.
			tx, propAddr, payerAddr, propKeyIdx, payerKeyIdx, _ := newMultiPartyTx()

			require.NoError(t,
				tx.SignPayload(propAddr, propKeyIdx, test.MockSigner([]byte{byte(i)})))
			require.NoError(t,
				tx.SignEnvelope(payerAddr, payerKeyIdx, test.MockSigner([]byte{byte(i + 100)})))

			encoded := tx.Encode()
			decoded, err := flow.DecodeTransaction(encoded)
			require.NoError(t, err)
			assert.Equal(t, tx.ID(), decoded.ID(),
				"round-trip ID mismatch in parallel instance %d", i)
		})
	}
}

// TestParallelIsolation_DifferentSignerCounts runs transactions with
// varying numbers of signers concurrently to ensure signer-index
// computation doesn't leak across goroutines.
func TestParallelIsolation_DifferentSignerCounts(t *testing.T) {
	t.Parallel()

	t.Run("single_party", func(t *testing.T) {
		t.Parallel()
		tx, addr, keyIdx, _ := newSinglePartyTx()
		require.NoError(t, tx.SignEnvelope(addr, keyIdx, test.MockSigner([]byte{1})))
		assertPipelineConsistency(t, tx)
	})

	t.Run("two_parties", func(t *testing.T) {
		t.Parallel()
		tx, propAddr, payerAddr, pki, pyi, _ := newMultiPartyTx()
		require.NoError(t, tx.SignPayload(propAddr, pki, test.MockSigner([]byte{2})))
		require.NoError(t, tx.SignEnvelope(payerAddr, pyi, test.MockSigner([]byte{3})))
		assertPipelineConsistency(t, tx)
	})

	t.Run("three_parties", func(t *testing.T) {
		t.Parallel()
		tx, propAddr, auth2Addr, payerAddr,
			pki, a2ki, pyi, _ := newMultiPartyTwoAuthTx()
		require.NoError(t, tx.SignPayload(propAddr, pki, test.MockSigner([]byte{4})))
		require.NoError(t, tx.SignPayload(auth2Addr, a2ki, test.MockSigner([]byte{5})))
		require.NoError(t, tx.SignEnvelope(payerAddr, pyi, test.MockSigner([]byte{6})))
		assertPipelineConsistency(t, tx)
	})

	t.Run("two_accounts_four_keys", func(t *testing.T) {
		t.Parallel()
		tx, propAddr, payerAddr,
			pki0, pki1, pyi0, pyi1, _ := newMultiPartyMultisigTx()
		require.NoError(t, tx.SignPayload(propAddr, pki0, test.MockSigner([]byte{7})))
		require.NoError(t, tx.SignPayload(propAddr, pki1, test.MockSigner([]byte{8})))
		require.NoError(t, tx.SignEnvelope(payerAddr, pyi0, test.MockSigner([]byte{9})))
		require.NoError(t, tx.SignEnvelope(payerAddr, pyi1, test.MockSigner([]byte{10})))
		assertPipelineConsistency(t, tx)
	})
}

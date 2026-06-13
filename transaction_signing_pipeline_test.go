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
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/onflow/cadence"
	jsoncdc "github.com/onflow/cadence/encoding/json"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/onflow/flow-go-sdk"
	"github.com/onflow/flow-go-sdk/test"
)

var (
	pipelineScript     = []byte(`transaction { execute { log("Hello, World!") } }`)
	pipelineRefBlockID = flow.HexToID("f0e4c2f76c58916ec258f246851bea091d14d4247a2fc3e18694461b1816e13b")
	pipelineGasLimit   = uint64(42)
	pipelineSeqNum     = uint64(10)
	pipelineAddr1      = flow.HexToAddress("01")
	pipelineAddr2      = flow.HexToAddress("02")
)

func maskSig(sig []byte) string {
	n := len(sig)
	switch {
	case n == 0:
		return "<empty>"
	case n <= 2:
		return fmt.Sprintf("len=%d", n)
	default:
		return fmt.Sprintf("len=%d [0x%02x..0x%02x]", n, sig[0], sig[n-1])
	}
}

func describeTx(tx *flow.Transaction) string {
	var b strings.Builder
	if len(tx.Script) > 0 {
		end := min(16, len(tx.Script))
		fmt.Fprintf(&b, "  Script:       %q... (len=%d)\n", tx.Script[:end], len(tx.Script))
	} else {
		b.WriteString("  Script:       <nil>\n")
	}
	fmt.Fprintf(&b, "  RefBlockID:   %s\n", tx.ReferenceBlockID)
	fmt.Fprintf(&b, "  GasLimit:     %d\n", tx.GasLimit)
	fmt.Fprintf(&b, "  ProposalKey:  addr=%s idx=%d seq=%d\n",
		tx.ProposalKey.Address, tx.ProposalKey.KeyIndex, tx.ProposalKey.SequenceNumber)
	fmt.Fprintf(&b, "  Payer:        %s\n", tx.Payer)
	b.WriteString("  Authorizers:  ")
	for i, a := range tx.Authorizers {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s", a)
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "  PayloadSigs (%d):\n", len(tx.PayloadSignatures))
	for _, s := range tx.PayloadSignatures {
		fmt.Fprintf(&b, "    addr=%s idx=%d signer=%d sig=%s\n",
			s.Address, s.KeyIndex, s.SignerIndex, maskSig(s.Signature))
	}
	fmt.Fprintf(&b, "  EnvelopeSigs (%d):\n", len(tx.EnvelopeSignatures))
	for _, s := range tx.EnvelopeSignatures {
		fmt.Fprintf(&b, "    addr=%s idx=%d signer=%d sig=%s\n",
			s.Address, s.KeyIndex, s.SignerIndex, maskSig(s.Signature))
	}
	return b.String()
}

func assertStageConsistency(t *testing.T, label string, want, got *flow.Transaction) {
	t.Helper()

	wantPayload := hex.EncodeToString(want.PayloadMessage())
	gotPayload := hex.EncodeToString(got.PayloadMessage())
	if wantPayload != gotPayload {
		t.Fatalf("[%s] diverged at ASSEMBLY stage (PayloadMessage).\n"+
			"The transaction fields themselves are not identical.\n"+
			"want tx:\n%sgot tx:\n%s"+
			"want payload: %s\n got payload: %s",
			label, describeTx(want), describeTx(got), wantPayload, gotPayload)
	}

	wantEnvelope := hex.EncodeToString(want.EnvelopeMessage())
	gotEnvelope := hex.EncodeToString(got.EnvelopeMessage())
	if wantEnvelope != gotEnvelope {
		t.Fatalf("[%s] diverged at SIGNING stage (EnvelopeMessage).\n"+
			"Payload is identical but payload signatures differ.\n"+
			"want tx:\n%sgot tx:\n%s"+
			"want envelope: %s\n got envelope: %s",
			label, describeTx(want), describeTx(got), wantEnvelope, gotEnvelope)
	}

	wantEncode := hex.EncodeToString(want.Encode())
	gotEncode := hex.EncodeToString(got.Encode())
	if wantEncode != gotEncode {
		t.Fatalf("[%s] diverged at ENCODING stage (Encode).\n"+
			"Payload and envelope match but full encoding differs.\n"+
			"want tx:\n%sgot tx:\n%s"+
			"want encode: %s\n got encode: %s",
			label, describeTx(want), describeTx(got), wantEncode, gotEncode)
	}

	wantID := want.ID().Hex()
	gotID := got.ID().Hex()
	if wantID != gotID {
		t.Fatalf("[%s] diverged at ID computation.\n"+
			"Encoding is identical but IDs differ.\n"+
			"want: %s\n got: %s",
			label, wantID, gotID)
	}
}

func assertRoundTrip(t *testing.T, label string, tx *flow.Transaction) {
	t.Helper()

	encoded := tx.Encode()
	decoded, err := flow.DecodeTransaction(encoded)
	require.NoError(t, err, "[%s] DecodeTransaction failed", label)

	reEncoded := decoded.Encode()
	if hex.EncodeToString(encoded) != hex.EncodeToString(reEncoded) {
		t.Fatalf("[%s] round-trip encoding diverged.\n"+
			"original tx:\n%sdecoded tx:\n%s"+
			"original: %s\nre-encode: %s",
			label, describeTx(tx), describeTx(decoded),
			hex.EncodeToString(encoded), hex.EncodeToString(reEncoded))
	}

	if tx.ID() != decoded.ID() {
		t.Fatalf("[%s] round-trip ID diverged.\n"+
			"original: %s\ndecoded:  %s",
			label, tx.ID(), decoded.ID())
	}
}

type signingScenario struct {
	name  string
	build func() *flow.Transaction
}

func allSigningScenarios() []signingScenario {
	return []signingScenario{
		{
			name: "single party single sig",
			build: func() *flow.Transaction {
				tx := flow.NewTransaction().
					SetScript(pipelineScript).
					SetReferenceBlockID(pipelineRefBlockID).
					SetComputeLimit(pipelineGasLimit).
					SetProposalKey(pipelineAddr1, 0, pipelineSeqNum).
					SetPayer(pipelineAddr1).
					AddAuthorizer(pipelineAddr1)
				if err := tx.SignEnvelope(pipelineAddr1, 0, test.MockSigner([]byte{1})); err != nil {
					panic(err)
				}
				return tx
			},
		},
		{
			name: "single party multi-sig",
			build: func() *flow.Transaction {
				tx := flow.NewTransaction().
					SetScript(pipelineScript).
					SetReferenceBlockID(pipelineRefBlockID).
					SetComputeLimit(pipelineGasLimit).
					SetProposalKey(pipelineAddr1, 0, pipelineSeqNum).
					SetPayer(pipelineAddr1).
					AddAuthorizer(pipelineAddr1)
				if err := tx.SignEnvelope(pipelineAddr1, 0, test.MockSigner([]byte{1})); err != nil {
					panic(err)
				}
				if err := tx.SignEnvelope(pipelineAddr1, 1, test.MockSigner([]byte{2})); err != nil {
					panic(err)
				}
				return tx
			},
		},
		{
			name: "multi-party two roles",
			build: func() *flow.Transaction {
				tx := flow.NewTransaction().
					SetScript(pipelineScript).
					SetReferenceBlockID(pipelineRefBlockID).
					SetComputeLimit(pipelineGasLimit).
					SetProposalKey(pipelineAddr1, 0, pipelineSeqNum).
					SetPayer(pipelineAddr2).
					AddAuthorizer(pipelineAddr1)
				if err := tx.SignPayload(pipelineAddr1, 0, test.MockSigner([]byte{1})); err != nil {
					panic(err)
				}
				if err := tx.SignEnvelope(pipelineAddr2, 0, test.MockSigner([]byte{2})); err != nil {
					panic(err)
				}
				return tx
			},
		},
		{
			name: "multi-party multi-sig",
			build: func() *flow.Transaction {
				tx := flow.NewTransaction().
					SetScript(pipelineScript).
					SetReferenceBlockID(pipelineRefBlockID).
					SetComputeLimit(pipelineGasLimit).
					SetProposalKey(pipelineAddr1, 0, pipelineSeqNum).
					SetPayer(pipelineAddr2).
					AddAuthorizer(pipelineAddr1)
				if err := tx.SignPayload(pipelineAddr1, 0, test.MockSigner([]byte{1})); err != nil {
					panic(err)
				}
				if err := tx.SignPayload(pipelineAddr1, 1, test.MockSigner([]byte{2})); err != nil {
					panic(err)
				}
				if err := tx.SignEnvelope(pipelineAddr2, 0, test.MockSigner([]byte{3})); err != nil {
					panic(err)
				}
				if err := tx.SignEnvelope(pipelineAddr2, 1, test.MockSigner([]byte{4})); err != nil {
					panic(err)
				}
				return tx
			},
		},
		{
			name: "multi-party two authorizers",
			build: func() *flow.Transaction {
				tx := flow.NewTransaction().
					SetScript(pipelineScript).
					SetReferenceBlockID(pipelineRefBlockID).
					SetComputeLimit(pipelineGasLimit).
					SetProposalKey(pipelineAddr1, 0, pipelineSeqNum).
					SetPayer(pipelineAddr2).
					AddAuthorizer(pipelineAddr1).
					AddAuthorizer(pipelineAddr2)
				if err := tx.SignPayload(pipelineAddr1, 0, test.MockSigner([]byte{1})); err != nil {
					panic(err)
				}
				if err := tx.SignEnvelope(pipelineAddr2, 0, test.MockSigner([]byte{2})); err != nil {
					panic(err)
				}
				return tx
			},
		},
		{
			name: "with cadence arguments",
			build: func() *flow.Transaction {
				tx := flow.NewTransaction().
					SetScript(pipelineScript).
					SetReferenceBlockID(pipelineRefBlockID).
					SetComputeLimit(pipelineGasLimit).
					SetProposalKey(pipelineAddr1, 0, pipelineSeqNum).
					SetPayer(pipelineAddr1).
					AddAuthorizer(pipelineAddr1).
					AddRawArgument(jsoncdc.MustEncode(cadence.String("foo"))).
					AddRawArgument(jsoncdc.MustEncode(cadence.NewInt(42)))
				if err := tx.SignEnvelope(pipelineAddr1, 0, test.MockSigner([]byte{1})); err != nil {
					panic(err)
				}
				return tx
			},
		},
		{
			name: "with extension data",
			build: func() *flow.Transaction {
				extData := []byte{0x01, 0x02}
				tx := flow.NewTransaction().
					SetScript(pipelineScript).
					SetReferenceBlockID(pipelineRefBlockID).
					SetComputeLimit(pipelineGasLimit).
					SetProposalKey(pipelineAddr1, 0, pipelineSeqNum).
					SetPayer(pipelineAddr2).
					AddAuthorizer(pipelineAddr1)
				tx.AddPayloadSignatureWithExtensionData(pipelineAddr1, 0, []byte{1}, extData)
				tx.AddEnvelopeSignatureWithExtensionData(pipelineAddr2, 0, []byte{2}, extData)
				return tx
			},
		},
	}
}

func TestSigningPipeline(t *testing.T) {
	t.Parallel()
	for _, sc := range allSigningScenarios() {
		sc := sc
		t.Run(sc.name, func(t *testing.T) {
			t.Parallel()

			tx1 := sc.build()
			tx2 := sc.build()

			require.NotEmpty(t, tx1.PayloadMessage(), "PayloadMessage must not be empty")
			require.NotEmpty(t, tx1.EnvelopeMessage(), "EnvelopeMessage must not be empty")
			require.NotEmpty(t, tx1.Encode(), "Encode must not be empty")
			require.NotEqual(t, flow.EmptyID, tx1.ID(), "ID must not be empty")

			assertStageConsistency(t, "rebuild", tx1, tx2)
			assertRoundTrip(t, "encode-decode", tx1)
		})
	}
}

func TestSigningPipeline_LegacyReplay(t *testing.T) {
	t.Parallel()

	const (
		goldenPayloadHex  = "f872b07472616e73616374696f6e207b2065786563757465207b206c6f67282248656c6c6f2c20576f726c64212229207d207dc0a0f0e4c2f76c58916ec258f246851bea091d14d4247a2fc3e18694461b1816e13b2a880000000000000001040a880000000000000001c9880000000000000001"
		goldenEnvelopeHex = "f899f872b07472616e73616374696f6e207b2065786563757465207b206c6f67282248656c6c6f2c20576f726c64212229207d207dc0a0f0e4c2f76c58916ec258f246851bea091d14d4247a2fc3e18694461b1816e13b2a880000000000000001040a880000000000000001c9880000000000000001e4e38004a0f7225388c1d69d57e6251c9fda50cbbf9e05131e5adb81e5aa0422402f048162"
	)

	goldenSig, err := hex.DecodeString("f7225388c1d69d57e6251c9fda50cbbf9e05131e5adb81e5aa0422402f048162")
	require.NoError(t, err)

	buildGoldenTx := func() *flow.Transaction {
		return flow.NewTransaction().
			SetScript(pipelineScript).
			SetReferenceBlockID(pipelineRefBlockID).
			SetComputeLimit(pipelineGasLimit).
			SetProposalKey(pipelineAddr1, 4, pipelineSeqNum).
			SetPayer(pipelineAddr1).
			AddAuthorizer(pipelineAddr1).
			AddPayloadSignature(pipelineAddr1, 4, goldenSig)
	}

	t.Run("golden payload regression", func(t *testing.T) {
		t.Parallel()
		tx := buildGoldenTx()
		got := hex.EncodeToString(tx.PayloadMessage())
		if goldenPayloadHex != got {
			t.Fatalf("payload encoding regression.\n"+
				"golden: %s\n   got: %s\ntx:\n%s",
				goldenPayloadHex, got, describeTx(tx))
		}
	})

	t.Run("golden envelope regression", func(t *testing.T) {
		t.Parallel()
		tx := buildGoldenTx()
		got := hex.EncodeToString(tx.EnvelopeMessage())
		if goldenEnvelopeHex != got {
			t.Fatalf("envelope encoding regression.\n"+
				"golden: %s\n   got: %s\ntx:\n%s",
				goldenEnvelopeHex, got, describeTx(tx))
		}
	})

	t.Run("decode from payload bytes", func(t *testing.T) {
		t.Parallel()
		b, err := hex.DecodeString(goldenPayloadHex)
		require.NoError(t, err)
		tx, err := flow.DecodeTransaction(b)
		require.NoError(t, err)

		assert.Equal(t, pipelineScript, tx.Script)
		assert.Equal(t, pipelineAddr1, tx.Payer)
		assert.Equal(t, pipelineRefBlockID, tx.ReferenceBlockID)
		assert.Equal(t, pipelineGasLimit, tx.GasLimit)
		require.Len(t, tx.Authorizers, 1)
		assert.Equal(t, pipelineAddr1, tx.Authorizers[0])
		assert.Empty(t, tx.PayloadSignatures)
		assert.Empty(t, tx.EnvelopeSignatures)
	})

	t.Run("decode from envelope bytes", func(t *testing.T) {
		t.Parallel()
		b, err := hex.DecodeString(goldenEnvelopeHex)
		require.NoError(t, err)
		tx, err := flow.DecodeTransaction(b)
		require.NoError(t, err)

		assert.Equal(t, pipelineScript, tx.Script)
		assert.Equal(t, pipelineAddr1, tx.Payer)
		require.Len(t, tx.Authorizers, 1)
		require.Len(t, tx.PayloadSignatures, 1)
		assert.Equal(t, pipelineAddr1, tx.PayloadSignatures[0].Address)
		assert.Equal(t, uint32(4), tx.PayloadSignatures[0].KeyIndex)
		assert.Empty(t, tx.EnvelopeSignatures)
	})

	t.Run("full round-trip legacy format", func(t *testing.T) {
		t.Parallel()
		tx := buildGoldenTx()
		assertRoundTrip(t, "legacy", tx)
	})

	t.Run("full round-trip with envelope sig", func(t *testing.T) {
		t.Parallel()
		tx := buildGoldenTx().AddEnvelopeSignature(pipelineAddr1, 4, goldenSig)
		assertRoundTrip(t, "legacy-with-envelope", tx)
	})

	t.Run("full round-trip extension data", func(t *testing.T) {
		t.Parallel()
		extData := []byte{0x01, 0x02}
		tx := flow.NewTransaction().
			SetScript(pipelineScript).
			SetReferenceBlockID(pipelineRefBlockID).
			SetComputeLimit(pipelineGasLimit).
			SetProposalKey(pipelineAddr1, 0, pipelineSeqNum).
			SetPayer(pipelineAddr2).
			AddAuthorizer(pipelineAddr1)
		tx.AddPayloadSignatureWithExtensionData(pipelineAddr1, 0, []byte{1}, extData)
		tx.AddEnvelopeSignatureWithExtensionData(pipelineAddr2, 0, []byte{2}, extData)
		assertRoundTrip(t, "extension-data", tx)
	})

	t.Run("cross-format payload consistency", func(t *testing.T) {
		t.Parallel()
		tx := buildGoldenTx().AddEnvelopeSignature(pipelineAddr1, 4, goldenSig)

		payloadTx, err := flow.DecodeTransaction(tx.PayloadMessage())
		require.NoError(t, err)

		envelopeTx, err := flow.DecodeTransaction(tx.EnvelopeMessage())
		require.NoError(t, err)

		fullTx, err := flow.DecodeTransaction(tx.Encode())
		require.NoError(t, err)

		payloadFromPayload := hex.EncodeToString(payloadTx.PayloadMessage())
		payloadFromEnvelope := hex.EncodeToString(envelopeTx.PayloadMessage())
		payloadFromFull := hex.EncodeToString(fullTx.PayloadMessage())

		if payloadFromPayload != payloadFromEnvelope {
			t.Fatalf("payload-vs-envelope: payload messages differ.\n"+
				"from payload:  %s\nfrom envelope: %s",
				payloadFromPayload, payloadFromEnvelope)
		}
		if payloadFromPayload != payloadFromFull {
			t.Fatalf("payload-vs-full: payload messages differ.\n"+
				"from payload: %s\nfrom full:    %s",
				payloadFromPayload, payloadFromFull)
		}
	})

	t.Run("rebuild consistency", func(t *testing.T) {
		t.Parallel()
		tx1 := buildGoldenTx()
		tx2 := buildGoldenTx()
		assertStageConsistency(t, "golden-rebuild", tx1, tx2)
	})
}

func TestSigningPipeline_ParallelIsolation(t *testing.T) {
	t.Parallel()
	for _, sc := range allSigningScenarios() {
		sc := sc
		t.Run(sc.name, func(t *testing.T) {
			t.Parallel()

			const goroutines = 8
			type snapshot struct {
				payload  string
				envelope string
				encode   string
				id       string
			}

			results := make([]snapshot, goroutines)
			var wg sync.WaitGroup
			wg.Add(goroutines)
			for i := 0; i < goroutines; i++ {
				go func(idx int) {
					defer wg.Done()
					tx := sc.build()
					results[idx] = snapshot{
						payload:  hex.EncodeToString(tx.PayloadMessage()),
						envelope: hex.EncodeToString(tx.EnvelopeMessage()),
						encode:   hex.EncodeToString(tx.Encode()),
						id:       tx.ID().Hex(),
					}
				}(i)
			}
			wg.Wait()

			ref := results[0]
			for i := 1; i < goroutines; i++ {
				r := results[i]
				if ref.payload != r.payload {
					t.Fatalf("goroutine %d diverged at ASSEMBLY stage.\nref: %s\ngot: %s", i, ref.payload, r.payload)
				}
				if ref.envelope != r.envelope {
					t.Fatalf("goroutine %d diverged at SIGNING stage.\nref: %s\ngot: %s", i, ref.envelope, r.envelope)
				}
				if ref.encode != r.encode {
					t.Fatalf("goroutine %d diverged at ENCODING stage.\nref: %s\ngot: %s", i, ref.encode, r.encode)
				}
				if ref.id != r.id {
					t.Fatalf("goroutine %d diverged at ID computation.\nref: %s\ngot: %s", i, ref.id, r.id)
				}
			}
		})
	}
}

package proxy

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/dappnode/dappnode-nexus-sdk/internal/attestation"
	"github.com/dappnode/dappnode-nexus-sdk/internal/confidential"
	"github.com/dappnode/dappnode-nexus-sdk/internal/ledger"
	"github.com/tinfoilsh/encrypted-http-body-protocol/identity"
)

func TestRequiresAttestedInference(t *testing.T) {
	tests := []struct {
		body string
		want bool
	}{
		{`{"model":"private/gemma4-31b","messages":[]}`, true},
		{`{"model":" Private/GLM-5.3 ","messages":[]}`, true},
		{`{"model":"deepseek/deepseek-v4-pro","messages":[]}`, false},
		{`{"model":"nexus/auto","messages":[]}`, false},
		{`{"model":"privateer/model","messages":[]}`, false},
		{`{"messages":[]}`, false},
		{`{"model":7}`, false},
		// The Gateway reads the model the same way: the last matching key,
		// whatever its case.
		{`{"model":"deepseek/deepseek-v4-pro","Model":"private/kimi-k3"}`, true},
		{`{"model":"private/kimi-k3","model":"deepseek/deepseek-v4-pro"}`, false},
	}
	for _, test := range tests {
		if got := requiresAttestedInference([]byte(test.body)); got != test.want {
			t.Errorf("%s: got %v, want %v", test.body, got, test.want)
		}
	}
}

// A private model's request asks for attested inference inside the encrypted
// envelope, and the verification history records it; any other model's
// request leaves the field out, as before.
func TestPrivateModelRequestsAskForAttestedInference(t *testing.T) {
	serverIdentity, err := identity.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var envelopes []map[string]json.RawMessage
	application := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var observed map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&observed); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		envelopes = append(envelopes, observed)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"chatcmpl-test","choices":[]}`)
	})
	gateway, capture := newCapturedEHBPServer(t, serverIdentity, application)
	verifier := &fakeEvidenceVerifier{key: serverIdentity.MarshalPublicKey()}
	record := ledger.New()
	local := newLocalProxyWithLedger(t, gateway.URL, verifier, gateway.Client().Transport, record)

	for _, model := range []string{"private/gemma4-31b", "deepseek/deepseek-v4-pro"} {
		request, err := http.NewRequest(http.MethodPost, local.URL+LocalChatEndpoint,
			strings.NewReader(`{"model":"`+model+`","messages":[{"role":"user","content":"hi"}]}`))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("%s: HTTP %d", model, response.StatusCode)
		}
	}

	if len(envelopes) != 2 {
		t.Fatalf("Gateway saw %d envelopes, want 2", len(envelopes))
	}
	if got := string(envelopes[0]["require_attested_inference"]); got != "true" {
		t.Fatalf("private model envelope require_attested_inference = %q, want true", got)
	}
	if _, present := envelopes[1]["require_attested_inference"]; present {
		t.Fatalf("other model envelope carries require_attested_inference: %v", envelopes[1])
	}
	_, encryptedRequest, _, _ := capture.snapshot()
	if strings.Contains(string(encryptedRequest), "require_attested_inference") {
		t.Fatal("the requirement is visible outside the encryption")
	}

	requests := record.Snapshot().Requests
	if len(requests) != 2 {
		t.Fatalf("ledger has %d requests, want 2", len(requests))
	}
	attested := 0
	for _, request := range requests {
		if request.AttestedInference {
			attested++
		}
	}
	if attested != 1 {
		t.Fatalf("ledger marks %d requests attested, want 1: %+v", attested, requests)
	}
}

func newLocalProxyWithLedger(t *testing.T, gatewayURL string, verifier *fakeEvidenceVerifier, wireTransport http.RoundTripper, record *ledger.Ledger) *httptest.Server {
	t.Helper()
	wireClient := &http.Client{
		Transport: confidential.GuardEHBPResponses(wireTransport),
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("redirects are not allowed")
		},
	}
	client, err := confidential.NewClient(gatewayURL+attestation.ConfidentialEndpoint, verifier, wireClient)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewHandler(client, nil)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler.WithLedger(record))
	t.Cleanup(server.Close)
	return server
}

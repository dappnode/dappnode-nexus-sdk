package confidential

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/tinfoilsh/encrypted-http-body-protocol/protocol"
)

type staticRoundTripper struct {
	response *http.Response
	err      error
}

func (t *staticRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return t.response, t.err
}

func TestFrameGuardPassesValidFramesUnchanged(t *testing.T) {
	wire := append(frame([]byte("first")), frame([]byte("second"))...)
	reader := &frameGuardReader{source: io.NopCloser(bytes.NewReader(wire))}
	got, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	if !bytes.Equal(got, wire) {
		t.Fatalf("guard output = %x, want %x", got, wire)
	}
}

func TestFrameGuardRejectsHostileFraming(t *testing.T) {
	oversized := make([]byte, 4)
	binary.BigEndian.PutUint32(oversized, maxEncryptedResponseFrame+1)
	tests := []struct {
		name string
		wire []byte
		want string
	}{
		{name: "zero frame", wire: []byte{0, 0, 0, 0}, want: "zero-length"},
		{name: "partial prefix", wire: []byte{0, 0, 1}, want: "truncated"},
		{name: "oversized", wire: oversized, want: "exceeds"},
		{name: "truncated ciphertext", wire: append([]byte{0, 0, 0, 5}, []byte("abc")...), want: "truncated"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			reader := &frameGuardReader{source: io.NopCloser(bytes.NewReader(test.wire))}
			_, err := io.ReadAll(reader)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("ReadAll() error = %v, want containing %q", err, test.want)
			}
		})
	}
}

func TestGuardCapsUnauthenticatedKeyMismatchBody(t *testing.T) {
	response := &http.Response{
		StatusCode: http.StatusUnprocessableEntity,
		Header: http.Header{
			"Content-Type": {protocol.ProblemJSONMediaType},
		},
		Body: io.NopCloser(bytes.NewReader(bytes.Repeat([]byte{'x'}, maxProblemResponseBody+1))),
	}
	transport := GuardEHBPResponses(&staticRoundTripper{response: response})
	request, err := http.NewRequest(http.MethodPost, "https://gateway.example", nil)
	if err != nil {
		t.Fatal(err)
	}
	gotResponse, err := transport.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(gotResponse.Body)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("ReadAll() error = %v, want size error", err)
	}
	if len(body) > maxProblemResponseBody {
		t.Fatalf("body length = %d, want at most %d", len(body), maxProblemResponseBody)
	}
}

func TestGuardRejectsMalformedOrDuplicateResponseNonce(t *testing.T) {
	tests := []struct {
		name   string
		header http.Header
	}{
		{name: "malformed", header: http.Header{protocol.ResponseNonceHeader: {"bad"}}},
		{name: "uppercase", header: http.Header{protocol.ResponseNonceHeader: {strings.Repeat("AA", 32)}}},
		{name: "duplicate", header: http.Header{protocol.ResponseNonceHeader: {strings.Repeat("aa", 32), strings.Repeat("bb", 32)}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := &http.Response{
				StatusCode: http.StatusOK,
				Header:     test.header,
				Body:       io.NopCloser(bytes.NewReader(frame([]byte("ciphertext")))),
			}
			transport := GuardEHBPResponses(&staticRoundTripper{response: response})
			request, err := http.NewRequest(http.MethodPost, "https://gateway.example", nil)
			if err != nil {
				t.Fatal(err)
			}
			_, err = transport.RoundTrip(request)
			if err == nil || !strings.Contains(err.Error(), "nonce") {
				t.Fatalf("RoundTrip() error = %v, want nonce error", err)
			}
		})
	}
}

func TestGuardDescribesUnencryptedReplyToEncryptedRequest(t *testing.T) {
	closed := false
	response := &http.Response{
		StatusCode: http.StatusTooManyRequests,
		Header: http.Header{
			"Content-Type": {"text/html"},
			"Server":       {"cloudflare"},
			"Retry-After":  {"5"},
			"Cf-Ray":       {"8f00aa-MAD"},
		},
		Body: &closeRecorder{
			Reader: strings.NewReader("<html>\n  <title>Rate limited</title>\n" + strings.Repeat("x", 2*maxUnencryptedExcerpt)),
			closed: &closed,
		},
	}
	transport := GuardEHBPResponses(&staticRoundTripper{response: response})
	_, err := transport.RoundTrip(encryptedRequest(t))
	if err == nil {
		t.Fatal("RoundTrip() error = nil, want unencrypted reply error")
	}
	for _, want := range []string{
		"without EHBP encryption",
		"HTTP 429",
		"Content-Type=text/html",
		"Server=cloudflare",
		"Retry-After=5",
		"Cf-Ray=8f00aa-MAD",
		"<html> <title>Rate limited</title>",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "\n") {
		t.Errorf("error %q spans several lines", err)
	}
	if len(err.Error()) > 2*maxUnencryptedExcerpt {
		t.Errorf("error is %d bytes, want the body excerpt capped", len(err.Error()))
	}
	if !closed {
		t.Error("response body was not closed")
	}
}

func TestGuardPassesKeyMismatchAndUnencryptedRequests(t *testing.T) {
	tests := []struct {
		name     string
		response *http.Response
		request  func(*testing.T) *http.Request
	}{
		{
			name: "key mismatch keeps EHBP re-verification",
			response: &http.Response{
				StatusCode: http.StatusUnprocessableEntity,
				Header:     http.Header{"Content-Type": {protocol.ProblemJSONMediaType}},
				Body:       io.NopCloser(strings.NewReader(`{"title":"key configuration mismatch"}`)),
			},
			request: encryptedRequest,
		},
		{
			name: "request that was never encrypted",
			response: &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{}`)),
			},
			request: func(t *testing.T) *http.Request {
				request, err := http.NewRequest(http.MethodGet, "https://gateway.example/v1/models", nil)
				if err != nil {
					t.Fatal(err)
				}
				return request
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			transport := GuardEHBPResponses(&staticRoundTripper{response: test.response})
			got, err := transport.RoundTrip(test.request(t))
			if err != nil {
				t.Fatalf("RoundTrip() error = %v, want the response passed through", err)
			}
			if got.StatusCode != test.response.StatusCode {
				t.Fatalf("status = %d, want %d", got.StatusCode, test.response.StatusCode)
			}
		})
	}
}

func encryptedRequest(t *testing.T) *http.Request {
	request, err := http.NewRequest(http.MethodPost, "https://gateway.example", strings.NewReader("ciphertext"))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set(protocol.EncapsulatedKeyHeader, strings.Repeat("ab", 32))
	return request
}

type closeRecorder struct {
	io.Reader
	closed *bool
}

func (r *closeRecorder) Close() error {
	*r.closed = true
	return nil
}

func frame(payload []byte) []byte {
	result := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(result, uint32(len(payload)))
	copy(result[4:], payload)
	return result
}

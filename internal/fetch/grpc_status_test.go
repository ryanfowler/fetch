package fetch

import (
	"net/http"
	"testing"

	"github.com/ryanfowler/fetch/internal/core"
	fetchgrpc "github.com/ryanfowler/fetch/internal/grpc"
)

func TestGRPCStatusUsesFinalTrailers(t *testing.T) {
	resp := &http.Response{
		Header:  http.Header{"Grpc-Status": {"0"}},
		Trailer: http.Header{"Grpc-Status": {"5"}, "Grpc-Message": {"not%20found"}},
	}
	status := grpcStatusFromResponse(resp)
	if status == nil {
		t.Fatal("grpcStatusFromResponse() returned nil")
	}
	if status.Code != fetchgrpc.NotFound || status.Message != "not found" {
		t.Fatalf("status = %#v, want NOT_FOUND/not found", status)
	}
}

func TestGRPCStatusUsesInitialHeadersForTrailersOnly(t *testing.T) {
	resp := &http.Response{
		Header: http.Header{
			"Grpc-Status":  {"13"},
			"Grpc-Message": {"server%20failed"},
		},
		Trailer: make(http.Header),
	}
	status := grpcStatusFromResponse(resp)
	if status == nil || status.Code != fetchgrpc.Internal || status.Message != "server failed" {
		t.Fatalf("status = %#v, want INTERNAL/server failed", status)
	}
}

func TestGRPCStatusTrailerOKOverridesInitialStatus(t *testing.T) {
	resp := &http.Response{
		Header:  http.Header{"Grpc-Status": {"13"}},
		Trailer: http.Header{"Grpc-Status": {"0"}},
	}
	if status := grpcStatusFromResponse(resp); status != nil {
		t.Fatalf("grpcStatusFromResponse() = %#v, want nil for final OK", status)
	}
}

func TestCheckGRPCStatusReportsMissingStatus(t *testing.T) {
	status := func(value string) http.Header { return http.Header{"Grpc-Status": {value}} }
	for _, tt := range []struct {
		name     string
		resp     http.Response
		complete bool
		exitCode int
		want     int
	}{
		{"missing", http.Response{StatusCode: 200}, true, 0, 1},
		{"incomplete body", http.Response{StatusCode: 200}, false, 0, 0},
		{"HTTP error", http.Response{StatusCode: 503}, true, 5, 5},
		{"OK in trailers", http.Response{StatusCode: 200, Trailer: status("0")}, true, 0, 0},
		{"OK in headers", http.Response{StatusCode: 200, Header: status("0")}, true, 0, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			handle := core.NewHandle(core.ColorOff)
			got := checkGRPCStatus(&Request{PrinterHandle: handle}, &tt.resp, tt.exitCode, tt.complete)
			if got != tt.want {
				t.Errorf("exit code = %d, want %d", got, tt.want)
			}
		})
	}
}

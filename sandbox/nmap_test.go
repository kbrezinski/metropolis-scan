package sandbox

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func testNmapRequest() NmapRequest {
	return NmapRequest{NmapOptions: NmapOptions{Targets: []string{"192.168.210.10/31"}, Ports: "2222,2223", Scan: "syn", MaxRate: 20, TimeoutSeconds: 60}, ScopeCIDRs: []string{"192.168.210.0/24"}}
}
func TestNmapPlan(t *testing.T) {
	r := testNmapRequest()
	r.OSDetection = true
	r.ServiceDetection = true
	argv, targets, err := nmapPlan(context.Background(), "scan-test", r, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(targets, ",") != "192.168.210.10/31" {
		t.Fatal(targets)
	}
	for _, flag := range []string{"-sS", "-O", "-sV", "-oX"} {
		if !strings.Contains(strings.Join(argv, " "), flag) {
			t.Fatal(argv)
		}
	}
}
func TestNmapRejects(t *testing.T) {
	tests := map[string]func(*NmapRequest){
		"outside":      func(r *NmapRequest) { r.Targets = []string{"192.168.211.10"} },
		"partial CIDR": func(r *NmapRequest) { r.ScopeCIDRs = []string{"192.168.210.10/32"} },
		"empty scope":  func(r *NmapRequest) { r.ScopeCIDRs = nil },
		"hostname":     func(r *NmapRequest) { r.Targets = []string{"example.com"} },
		"argument":     func(r *NmapRequest) { r.Targets = []string{"--script=all"} },
		"IPv6":         func(r *NmapRequest) { r.Targets = []string{"::1"} },
		"metadata":     func(r *NmapRequest) { r.Targets = []string{"169.254.169.254"}; r.ScopeCIDRs = []string{"0.0.0.0/0"} },
		"loopback":     func(r *NmapRequest) { r.Targets = []string{"127.0.0.1"}; r.ScopeCIDRs = []string{"0.0.0.0/0"} },

		"deny": func(r *NmapRequest) {
			r.Targets = []string{"192.168.210.11"}
			r.DenyRules = []DenyRule{{Kind: "exact_ip", Pattern: "192.168.210.11"}}
		},
		"deny CIDR": func(r *NmapRequest) { r.DenyRules = []DenyRule{{Kind: "cidr", Pattern: "192.168.210.0/24"}} },
		"unlimited": func(r *NmapRequest) { r.TimeoutSeconds = -1 },
		"rate":      func(r *NmapRequest) { r.MaxRate = -1 },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			r := testNmapRequest()
			mutate(&r)
			if _, _, err := nmapPlan(context.Background(), "scan-test", r, nil); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	r := testNmapRequest()
	if _, _, err := nmapPlan(context.Background(), "scan-test", r, []netip.Prefix{netip.MustParsePrefix("192.168.210.0/24")}); err == nil {
		t.Fatal("protected network accepted")
	}
}
func TestNmapRunnerAuthAndUnsupported(t *testing.T) {
	rs, err := NewRunnerServer("nmap-unit-test-token-long-enough", "test", newFakeBackend())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(testNmapRequest())
	for _, tc := range []struct {
		token  string
		status int
	}{{"", http.StatusUnauthorized}, {"nmap-unit-test-token-long-enough", http.StatusNotImplemented}} {
		r := httptest.NewRequest("POST", "/v1/tasks/scan-test/nmap", strings.NewReader(string(raw)))
		if tc.token != "" {
			r.Header.Set("Authorization", "Bearer "+tc.token)
		}
		w := httptest.NewRecorder()
		rs.Handler().ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatalf("%d: %s", w.Code, w.Body.String())
		}
	}
}

func TestNmapNoArbitraryTargetRateOrRetryCeilings(t *testing.T) {
	r := testNmapRequest()
	r.Targets = []string{"192.168.208.0/21"}
	r.ScopeCIDRs = []string{"192.168.208.0/21"}
	r.MaxRate = 2000
	r.TimeoutSeconds = 600
	r.OSDetection = true
	r.ServiceDetection = true
	argv, targets, err := nmapPlan(context.Background(), "scan-test", r, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 {
		t.Fatal(len(targets))
	}
	for _, arg := range argv {
		if arg == "--max-retries" || arg == "--max-os-tries" || arg == "--version-light" {
			t.Fatalf("stock default overridden: %s", arg)
		}
	}
	r.Targets = []string{"198.19.0.0/16"}
	r.ScopeCIDRs = r.Targets
	if _, _, err = nmapPlan(context.Background(), "scan-test", r, nil); err != nil {
		t.Fatalf("stock target CIDR rejected: %v", err)
	}
	r.Args = []string{strings.Repeat("x", MaxDenyEnvBytes+1)}
	if _, _, err = nmapPlan(context.Background(), "scan-test", r, nil); err == nil {
		t.Fatal("host argument size not checked")
	}

	r = testNmapRequest()
	r.TimeoutSeconds = MaxTimeoutMS/1000 + 1
	if _, _, err = nmapPlan(context.Background(), "scan-test", r, nil); err == nil {
		t.Fatal("runner timeout ceiling bypassed")
	}
}

func TestNmapStockPortAndRateDefaults(t *testing.T) {
	r := testNmapRequest()
	r.Ports = ""
	r.MaxRate = 0
	r.TimeoutSeconds = 0
	argv, _, err := nmapPlan(context.Background(), "scan-test", r, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, arg := range argv {
		if arg == "-p" || arg == "--max-rate" {
			t.Fatalf("stock default overridden: %v", argv)
		}
	}
	for _, flag := range []string{"-n", "-Pn", "--host-timeout"} {
		if slicesContains(argv, flag) {
			t.Fatalf("native scan defaults overridden: %v", argv)
		}
	}
}

func TestNmapNativeArgsNSEAndIPv6(t *testing.T) {
	r := NmapRequest{NmapOptions: NmapOptions{Args: []string{"-sF", "-sC", "--script", "banner", "--script-args", "banner.timeout=1s", "-PS2222", "-T4", "-oA", "native"}, Targets: []string{"2001:db8::10"}}, ScopeCIDRs: []string{"2001:db8::/64"}}
	plan, err := planNativeNmap(context.Background(), "native-test", r, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, arg := range r.Args {
		if !slicesContains(plan.Argv, arg) {
			t.Fatalf("native argument lost: %s", arg)
		}
	}
	if !slicesContains(plan.Argv, "-6") || plan.XMLPath != "native.xml" || len(plan.Allow6) == 0 {
		t.Fatal(plan)
	}
	for _, args := range [][]string{{"-oX", "/tmp/artex-native.xml"}, {"-oX-"}, {"--help"}, {"--iflist"}, {"--resume", "old.nmap"}} {
		r = NmapRequest{NmapOptions: NmapOptions{Args: args}, ScopeCIDRs: []string{"192.0.2.0/24"}}
		plan, err = planNativeNmap(context.Background(), "native-test", r, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.Argv) != len(args) {
			t.Fatalf("native output/information args modified: %v", plan.Argv)
		}
	}
	if !prefixCovered(netip.MustParsePrefix("192.0.2.0/24"), []netip.Prefix{netip.MustParsePrefix("192.0.2.0/25"), netip.MustParsePrefix("192.0.2.128/25")}) {
		t.Fatal("scope union coverage lost")
	}
}

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNmapQualityAndPreservedObservations(t *testing.T) {
	raw := `<nmaprun><host><status state="up" reason="reset"/><address addr="192.0.2.1" addrtype="ipv4"/></host><host timedout="true"><status state="up" reason="echo-reply"/><address addr="192.0.2.2" addrtype="ipv4"/></host><host><status state="up" reason="user-set"/><address addr="192.0.2.3" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/></port></ports></host></nmaprun>`
	q, err := InspectNmapXML(strings.NewReader(raw))
	if err != nil || q.HostsUp != 3 || q.HostsTimedOut != 1 || q.ResetOnlyCandidates != 1 || q.HostsWithPortResults != 1 || !q.Incomplete || len(q.Warnings) < 3 {
		t.Fatalf("quality=%+v err=%v", q, err)
	}
	s := newScanIngest()
	if err := readNmapXML(strings.NewReader(raw), s); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s.Notable["hosts"][0], "ports untested") || !strings.Contains(s.Notable["hosts"][1], "host timeout") {
		t.Fatalf("misleading notable hosts: %v", s.Notable)
	}
	if len(s.hosts) != 3 || s.Ports != 1 {
		t.Fatalf("observations discarded: %+v", s)
	}
	if !strings.Contains(s.Facts[0].Summary, "port states untested") || !strings.Contains(s.Facts[1].Summary, "host timeout") {
		t.Fatalf("misleading summaries: %+v", s.Facts)
	}
	if !strings.Contains(s.Facts[1].Detail, "host_timed_out") {
		t.Fatal("timeout provenance missing")
	}
}

func TestNmapQualityTruncationAndClosedPort(t *testing.T) {
	raw := `<nmaprun><host><status state="up" reason="echo-reply"/><address addr="192.0.2.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="closed" reason="reset"/></port></ports></host>`
	q, err := InspectNmapXML(strings.NewReader(raw))
	if err != nil || !q.Incomplete || q.ResetOnlyCandidates != 0 || q.HostsWithPortResults != 1 {
		t.Fatalf("%+v %v", q, err)
	}
}

// Scan guidance travels with Nmap results only: prompts of other tasks, and the
// worker's default tools, stay as upstream ARTEX defines them.
func TestScanGuidanceOnlyInNmapResults(t *testing.T) {
	const guidance = "cannot falsify a claim"
	q, err := InspectNmapXML(strings.NewReader(`<nmaprun></nmaprun>`))
	if err != nil || !strings.Contains(strings.Join(q.Warnings, " "), guidance) {
		t.Fatalf("Nmap result lacks reporting guidance: %+v %v", q, err)
	}
	for name, prompt := range map[string]string{
		"worker":  workerSystem("", "", "/data", "/run"),
		"planner": plannerRoundInput("", "", "", "goal", ""),
	} {
		if strings.Contains(prompt, guidance) || strings.Contains(prompt, "scan_quality") {
			t.Fatalf("%s prompt carries scan guidance", name)
		}
	}
}

// Optional replay of the actual previous LAN failures, never synthetic inventory.
func TestNmapQualityPriorLANRegression(t *testing.T) {
	dir := os.Getenv("ARTEX_NMAP_QUALITY_FIXTURES")
	if dir == "" {
		t.Skip("requires private prior LAN XML")
	}
	for _, tc := range []struct {
		name                string
		up, timeout, resets int
	}{
		{"discovery.xml", 115, 0, 107}, {"ports.xml", 115, 109, 102}, {"confirmed-ports.xml", 8, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := os.Open(filepath.Join(dir, tc.name))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			q, err := InspectNmapXML(f)
			if err != nil || q.HostsUp != tc.up || q.HostsTimedOut != tc.timeout || q.ResetOnlyCandidates != tc.resets || q.Incomplete != (tc.timeout > 0) {
				t.Fatalf("%+v %v", q, err)
			}
		})
	}
}

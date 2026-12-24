package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNativeNmapXMLImport(t *testing.T) {
	dir := os.Getenv("ARTEX_NMAP_RESULTS")
	if dir == "" {
		t.Skip("requires real local Nmap XML")
	}
	for _, mode := range []string{"connect", "syn", "udp", "os", "ipv6"} {
		t.Run(mode, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(dir, "native-nmap-"+mode+".xml"))
			if err != nil {
				t.Fatal(err)
			}
			result := parseScan(t, "nmap-xml", string(raw))
			checkScanFacts(t, result)
			if len(result.hosts) != 2 || result.Ports != 2 || len(result.Assets) < 4 {
				t.Fatalf("hosts=%d open ports=%d assets=%d", len(result.hosts), result.Ports, len(result.Assets))
			}
			t.Logf("existing importer: hosts=%d open ports=%d assets=%d facts=%d", len(result.hosts), result.Ports, len(result.Assets), len(result.Facts))
		})
	}
}

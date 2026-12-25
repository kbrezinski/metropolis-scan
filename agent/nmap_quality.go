package agent

import "io"

// NmapScanQuality describes observations, not independently verified inventory.
// It never drops hosts, changes scanner options, or prevents an import.
type NmapScanQuality struct {
	HostsUp              int            `json:"hosts_reported_up"`
	HostsTimedOut        int            `json:"hosts_timed_out"`
	HostsWithPortResults int            `json:"hosts_with_port_results"`
	ResetOnlyCandidates  int            `json:"reset_only_candidates"`
	HostUpReasons        map[string]int `json:"host_up_reasons"`
	Incomplete           bool           `json:"incomplete"`
	Warnings             []string       `json:"warnings,omitempty"`
}

func nmapDiscoveryReason(reason string) string {
	switch reason {
	case "echo-reply", "timestamp-reply", "syn-ack", "reset", "user-set", "arp-response", "nd-response":
		return reason
	default:
		return "other"
	}
}

func (q *NmapScanQuality) observe(h nmapHost) {
	if h.Status.State != "up" {
		return
	}
	q.HostsUp++
	if q.HostUpReasons == nil {
		q.HostUpReasons = map[string]int{}
	}
	reason := nmapDiscoveryReason(h.Status.Reason)
	q.HostUpReasons[reason]++
	if h.TimedOut {
		q.HostsTimedOut++
	}
	if len(h.Ports) > 0 || len(h.ExtraPorts) > 0 {
		q.HostsWithPortResults++
	}
	if h.Status.Reason == "reset" && len(h.Ports) == 0 && len(h.ExtraPorts) == 0 {
		q.ResetOnlyCandidates++
	}
}

func (q NmapScanQuality) result(truncated bool) NmapScanQuality {
	q.Incomplete = truncated || q.HostsTimedOut > 0
	if q.Incomplete {
		q.Warnings = append(q.Warnings, "Incomplete scan: timed-out hosts and truncated output cannot establish absence of open ports.")
	}
	if q.ResetOnlyCandidates > 0 {
		q.Warnings = append(q.Warnings, "Reset-only host-up claims need corroboration; intermediary-generated resets can inflate inventory. Hosts are retained as scanner observations.")
	}
	if q.HostUpReasons["user-set"] > 0 {
		q.Warnings = append(q.Warnings, "User-set host-up status (for example -Pn) is not discovery evidence.")
	}
	q.Warnings = append(q.Warnings, "Filtered/no-response ports are inconclusive. Service labels alone do not verify service identity. Timeouts, filtering and missing evidence cannot falsify a claim. Scanner success is not assessment completeness.")
	return q
}

// InspectNmapXML reuses the same parser as ingest_scan_output.
func InspectNmapXML(r io.Reader) (NmapScanQuality, error) {
	s := newScanIngest()
	if err := readNmapXML(r, s); err != nil {
		return NmapScanQuality{}, err
	}
	return s.NmapQuality.result(s.Truncated), nil
}

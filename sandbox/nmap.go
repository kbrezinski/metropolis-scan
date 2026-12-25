package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// NmapOptions passes native argv to stock Nmap. Scope is supplied by the panel, never the model. Legacy convenience fields remain compatible.
type NmapOptions struct {
	Args             []string `json:"args,omitempty"`
	Targets          []string `json:"targets"`
	Ports            string   `json:"ports"`
	Scan             string   `json:"scan"` // connect, syn, udp
	OSDetection      bool     `json:"os_detection"`
	ServiceDetection bool     `json:"service_detection"`
	MaxRate          int      `json:"max_rate"`
	TimeoutSeconds   int      `json:"timeout_seconds"`
}
type NmapRequest struct {
	NmapOptions
	Workdir      string     `json:"workdir,omitempty"`
	ScopeDomains []string   `json:"scope_domains,omitempty"`
	ScopeCIDRs   []string   `json:"scope_cidrs"`
	DenyRules    []DenyRule `json:"deny_rules,omitempty"`
}
type NmapResponse struct {
	Stdout    string `json:"stdout,omitempty"`
	XML       string `json:"xml"`
	Stderr    string `json:"stderr"`
	ExitCode  int    `json:"exit_code"`
	Truncated bool   `json:"truncated"`
}

// A scan may address any already-approved task CIDR. The network firewall, not
// an argv/NSE allowlist, enforces those same scope/block rules for every packet.
type nativeNmapPlan struct {
	Argv, Targets, ExtraHosts    []string
	Allow4, Allow6, Deny4, Deny6 []string
	XMLPath                      string
}

func nmapPlan(ctx context.Context, taskID string, r NmapRequest, never []netip.Prefix) ([]string, []string, error) {
	plan, err := planNativeNmap(ctx, taskID, r, never)
	return plan.Argv, plan.Targets, err
}
func prefixCovered(p netip.Prefix, allowed []netip.Prefix) bool {
	overlap := false
	for _, a := range allowed {
		if a.Addr().BitLen() != p.Addr().BitLen() {
			continue
		}
		if a.Bits() <= p.Bits() && a.Contains(p.Addr()) {
			return true
		}
		overlap = overlap || a.Overlaps(p)
	}
	if !overlap || p.Bits() == p.Addr().BitLen() {
		return false
	}
	raw := p.Addr().As16()
	bit := p.Bits()
	if p.Addr().Is4() {
		bit += 96
	}
	raw[bit/8] |= 1 << uint(7-bit%8)
	return prefixCovered(netip.PrefixFrom(p.Addr(), p.Bits()+1), allowed) && prefixCovered(netip.PrefixFrom(netip.AddrFrom16(raw).Unmap(), p.Bits()+1), allowed)
}
func planNativeNmap(ctx context.Context, taskID string, r NmapRequest, never []netip.Prefix) (plan nativeNmapPlan, err error) {
	bad := func(msg string) (nativeNmapPlan, error) { return plan, fmt.Errorf("%w: %s", ErrBadRequest, msg) }
	if err := ValidateTaskID(taskID); err != nil {
		return bad(err.Error())
	}
	if len(r.Targets) == 0 && len(r.Args) == 0 {
		return bad("provide native args or targets")
	}
	if r.TimeoutSeconds == 0 {
		r.TimeoutSeconds = DefaultTimeoutMS / 1000
	}
	if r.MaxRate < 0 || r.TimeoutSeconds < 1 || r.TimeoutSeconds > MaxTimeoutMS/1000 {
		return bad("invalid rate or runner timeout")
	}
	p, e := NewEgressPolicy(taskID, r.ScopeDomains, r.ScopeCIDRs, nil)
	if e != nil {
		return bad(e.Error())
	}
	p.Never = append(mustParsePrefixes(neverCIDRs), never...)
	if e = p.SetDeny(r.DenyRules); e != nil {
		return bad(e.Error())
	}
	ipv6 := slicesContains(r.Args, "-6")
	if ipv6 {
		p.Resolver = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip6", host)
		}
	}
	add := func(a netip.Prefix, deny bool) {
		a = a.Masked()
		switch {
		case a.Addr().Is4() && deny:
			plan.Deny4 = append(plan.Deny4, a.String())
		case a.Addr().Is4():
			plan.Allow4 = append(plan.Allow4, a.String())
		case deny:
			plan.Deny6 = append(plan.Deny6, a.String())
		default:
			plan.Allow6 = append(plan.Allow6, a.String())
		}
	}
	for _, prefix := range p.CIDRs {
		add(prefix, false)
	}
	for _, prefix := range p.Never {
		add(prefix, true)
	}
	for _, prefix := range p.denyCIDRs {
		add(prefix, true)
	}
	for _, a := range p.denyIPs {
		add(netip.PrefixFrom(a, a.BitLen()), true)
	}
	for _, target := range r.Targets {
		if err := ctx.Err(); err != nil {
			return plan, err
		}
		if prefix, e := netip.ParsePrefix(target); e == nil {
			prefix = prefix.Masked()
			for _, raw := range append(append([]string{}, plan.Deny4...), plan.Deny6...) {
				denied, _ := netip.ParsePrefix(raw)
				if denied.Addr().BitLen() == prefix.Addr().BitLen() && denied.Bits() <= prefix.Bits() && denied.Contains(prefix.Addr()) {
					return bad("target CIDR is blocked by existing network policy")
				}
			}

			if !prefixCovered(prefix, p.CIDRs) {
				return bad("target CIDR is not fully in approved task scope")
			}
			plan.Targets = append(plan.Targets, prefix.String())
			ipv6 = ipv6 || prefix.Addr().Is6()
			continue
		}
		a, e := p.ResolveAndCheck(ctx, target)
		if e != nil {
			return bad(e.Error())
		}
		add(netip.PrefixFrom(a, a.BitLen()), false)
		if _, e = netip.ParseAddr(target); e != nil {
			plan.ExtraHosts = append(plan.ExtraHosts, target+":"+a.String())
		}
		plan.Targets = append(plan.Targets, target)
		ipv6 = ipv6 || a.Is6()
	}
	// Domain-only engagements need pinned forward resolution too. Wildcard suffixes
	// cannot be enumerated; explicit hostname targets above are resolved by ARTEX.
	for _, domain := range r.ScopeDomains {
		host := strings.TrimPrefix(strings.TrimPrefix(domain, "="), ".")
		if a, e := p.ResolveAndCheck(ctx, host); e == nil {
			add(netip.PrefixFrom(a, a.BitLen()), false)
			plan.ExtraHosts = append(plan.ExtraHosts, host+":"+a.String())
		}
	}
	// Native argv may contain approved hostname targets without the convenience
	// targets field. Pin them through the same existing domain policy as well.
	for _, host := range r.Args {
		if !p.domainAllowed(host) {
			continue
		}
		if a, e := p.ResolveAndCheck(ctx, host); e == nil {
			add(netip.PrefixFrom(a, a.BitLen()), false)
			plan.ExtraHosts = append(plan.ExtraHosts, host+":"+a.String())
		}
	}
	if r.Scan != "" {
		mode := map[string]string{"connect": "-sT", "syn": "-sS", "udp": "-sU"}[r.Scan]
		if mode == "" {
			return bad("unknown legacy scan value; use args for native scan modes")
		}
		plan.Argv = append(plan.Argv, mode)
	}
	if r.Ports != "" {
		plan.Argv = append(plan.Argv, "-p", r.Ports)
	}
	if r.MaxRate > 0 {
		plan.Argv = append(plan.Argv, "--max-rate", strconv.Itoa(r.MaxRate))
	}
	if r.OSDetection {
		plan.Argv = append(plan.Argv, "-O")
	}
	if r.ServiceDetection {
		plan.Argv = append(plan.Argv, "-sV")
	}
	if ipv6 && !slicesContains(r.Args, "-6") {
		plan.Argv = append(plan.Argv, "-6")
	}
	plan.Argv = append(plan.Argv, r.Args...)
	plan.XMLPath = nmapXMLPath(plan.Argv)
	if plan.XMLPath == "/tmp/artex-native.xml" {
		if !hasNmapXMLArg(plan.Argv) {
			plan.Argv = append([]string{"-oX", plan.XMLPath}, plan.Argv...)
		}
	}
	plan.Argv = append(plan.Argv, plan.Targets...)
	for _, a := range plan.Argv {
		if strings.ContainsRune(a, 0) || len(a) > MaxDenyEnvBytes {
			return bad("argument contains NUL or exceeds host argument size")
		}
	}
	plan.Allow4 = canonicalNmapPrefixes(plan.Allow4)
	plan.Allow6 = canonicalNmapPrefixes(plan.Allow6)
	plan.Deny4 = canonicalNmapPrefixes(plan.Deny4)
	plan.Deny6 = canonicalNmapPrefixes(plan.Deny6)
	return plan, nil
}
func slicesContains(ss []string, s string) bool {
	for _, v := range ss {
		if v == s {
			return true
		}
	}
	return false
}

// Only inspect output destinations for collecting XML; all native options and
// script expressions themselves are passed through to stock Nmap unchanged.
func nmapXMLPath(argv []string) string {
	dest := "/tmp/artex-native.xml"
	for i, a := range argv {
		if a == "--" {
			break
		}
		switch a {
		case "-h", "--help", "-V", "--version", "--iflist", "--resume", "--script-help":
			return ""
		}
		if strings.HasPrefix(a, "--script-help=") {
			return ""
		}
		for _, flag := range []string{"-oX", "-oA"} {
			value := ""
			if a == flag && i+1 < len(argv) {
				value = argv[i+1]
			} else if strings.HasPrefix(a, flag) && len(a) > len(flag) {
				value = strings.TrimPrefix(a, flag)
			}
			if value != "" {
				dest = value
				if flag == "-oA" {
					dest += ".xml"
				}
			}
		}
	}
	return dest
}

type nmapBackend interface {
	Nmap(context.Context, string, NmapRequest) (NmapResponse, error)
}

func (rs *RunnerServer) handleNmap(w http.ResponseWriter, r *http.Request) {
	var req NmapRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeRunnerErr(w, 400, "invalid nmap request")
		return
	}
	if _, _, err := nmapPlan(r.Context(), r.PathValue("id"), req, nil); err != nil {
		writeRunnerErr(w, 400, err.Error())
		return
	}
	b, ok := rs.backend.(nmapBackend)
	if !ok {
		writeRunnerErr(w, 501, "native Nmap requires the Docker backend")
		return
	}
	res, err := b.Nmap(r.Context(), r.PathValue("id"), req)
	if err != nil {
		rs.writeBackendErr(w, err)
		return
	}
	writeRunnerJSON(w, 200, res)
}
func (c *Client) Nmap(ctx context.Context, taskID string, req NmapRequest) (NmapResponse, error) {
	var out NmapResponse
	if err := ValidateTaskID(taskID); err != nil {
		return out, err
	}
	err := c.doJSON(ctx, http.MethodPost, "/v1/tasks/"+taskID+"/nmap", req, &out)
	return out, err
}

func hasNmapXMLArg(argv []string) bool {
	for _, a := range argv {
		if a == "--" {
			break
		}
		if strings.HasPrefix(a, "-oX") || strings.HasPrefix(a, "-oA") {
			return true
		}
	}
	return false
}

func canonicalNmapPrefixes(raw []string) []string {
	prefixes := mustParsePrefixes(raw)
	slices.SortFunc(prefixes, func(a, b netip.Prefix) int {
		if a.Bits() != b.Bits() {
			return a.Bits() - b.Bits()
		}
		return a.Addr().Compare(b.Addr())
	})
	kept := map[netip.Prefix]bool{}
	out := []string{}
	for _, p := range prefixes {
		covered := false
		for bits := 0; bits <= p.Bits(); bits++ {
			if kept[netip.PrefixFrom(p.Addr(), bits).Masked()] {
				covered = true
				break
			}
		}
		if !covered {
			kept[p] = true
			out = append(out, p.String())
		}
	}
	return out
}

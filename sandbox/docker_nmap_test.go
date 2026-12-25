package sandbox

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"golang.org/x/net/dns/dnsmessage"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Opt-in: only dedicated Docker lab networks and two disposable target containers.
func TestDockerNativeNmap(t *testing.T) {
	if os.Getenv("ARTEX_SANDBOX_DOCKER_TEST") != "1" {
		t.Skip("requires local Docker lab")
	}
	ctx := context.Background()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	control := "artex-nmap-control-" + suffix
	lab := "artex-nmap-lab-" + suffix
	workspace := os.Getenv("ARTEX_NMAP_TEST_WORKSPACE")
	// ARTEX_NMAP_TEST_IMAGE tests a candidate image without retagging the deployed one.
	b := NewDockerBackend(DockerConfig{NmapImage: os.Getenv("ARTEX_NMAP_TEST_IMAGE"), EgressNet: control, NmapNetwork: lab, WorkspaceRoot: workspace, HostWorkspaceRoot: workspace})
	if err := b.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	createNet := func(name, subnet string) {
		config := []map[string]string{{"Subnet": subnet}}
		if name == lab {
			config = append(config, map[string]string{"Subnet": "fd00:211::/120"})
		}
		resp, err := b.dockerDo(ctx, http.MethodPost, "/networks/create", map[string]any{"Name": name, "Driver": "bridge", "Internal": true, "EnableIPv6": name == lab, "IPAM": map[string]any{"Config": config}})
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 {
			t.Fatalf("create network: %d", resp.StatusCode)
		}
		t.Cleanup(func() {
			if err := b.removeNetwork(ctx, name); err != nil {
				t.Error(err)
			}
		})
	}
	createNet(control, "198.18.210.0/24")
	createNet(lab, "198.18.211.0/24")
	fixture := `import socket,threading,time
def tcp(s):
 while True:
  c,a=s.accept()
  try:c.sendall(b'SSH-2.0-OpenSSH_9.2\r\n')
  except OSError:pass
  finally:c.close()
def udp(u):
 while True:
  data,a=u.recvfrom(4096);u.sendto(b'local-nmap-fixture',a)
for family,addr in [(socket.AF_INET,'0.0.0.0'),(socket.AF_INET6,'::')]:
 for kind,port,handler in [(socket.SOCK_STREAM,2222,tcp),(socket.SOCK_DGRAM,3333,udp)]:
  s=socket.socket(family,kind);s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
  if family==socket.AF_INET6:s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
  s.bind((addr,port))
  if kind==socket.SOCK_STREAM:s.listen()
  threading.Thread(target=handler,args=(s,),daemon=True).start()
time.sleep(600)
`
	for i, ip := range []string{"198.18.211.10", "198.18.211.11", "198.18.211.12"} {
		resp, err := b.dockerDo(ctx, http.MethodPost, "/containers/create", map[string]any{
			"Image": DefaultWorkerImage, "Entrypoint": []string{"python3", "-u", "-c", fixture}, "User": "10001:10001",
			"HostConfig":       map[string]any{"NetworkMode": lab, "CapDrop": []string{"ALL"}},
			"NetworkingConfig": map[string]any{"EndpointsConfig": map[string]any{lab: map[string]any{"IPAMConfig": map[string]string{"IPv4Address": ip, "IPv6Address": fmt.Sprintf("fd00:211::%x", i+10)}}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		var c struct {
			ID string `json:"Id"`
		}
		err = json.NewDecoder(resp.Body).Decode(&c)
		resp.Body.Close()
		if err != nil || c.ID == "" {
			t.Fatalf("create fixture: %v", err)
		}
		t.Cleanup(func() {
			if err := b.removeContainer(ctx, c.ID); err != nil {
				t.Error(err)
			}
		})
		resp, err = b.dockerDo(ctx, http.MethodPost, "/containers/"+c.ID+"/start", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	time.Sleep(time.Second)
	taskID := "native-nmap-test-" + suffix
	taskDir := ""
	if workspace != "" {
		taskDir = filepath.Join(workspace, taskID)
		if err := os.MkdirAll(taskDir, 0777); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(taskDir, 0777); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(taskDir) })
	}
	t.Cleanup(func() { _ = b.Delete(ctx, taskID) })
	rs, err := NewRunnerServer("native-nmap-local-test-token", "test", b)
	if err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewServer(rs.Handler())
	defer httpServer.Close()
	client := NewClient(httpServer.URL, "native-nmap-local-test-token")
	base := NmapRequest{NmapOptions: NmapOptions{Args: []string{"-n"}, Targets: []string{"198.18.211.10/31"}, Ports: "2222,2223", Scan: "connect", MaxRate: 50, TimeoutSeconds: 180}, ScopeCIDRs: []string{"198.18.211.10/31"}}
	type port struct {
		Protocol string `xml:"protocol,attr"`
		ID       int    `xml:"portid,attr"`
		State    struct {
			State string `xml:"state,attr"`
		} `xml:"state"`
	}
	type host struct {
		Addresses []struct {
			Addr string `xml:"addr,attr"`
		} `xml:"address"`
		Ports []port    `xml:"ports>port"`
		OS    *struct{} `xml:"os"`
	}
	for _, mode := range []string{"connect", "syn", "udp", "os"} {
		t.Run(mode, func(t *testing.T) {
			r := base
			switch mode {
			case "syn":
				r.Scan = "syn"
			case "udp":
				r.Scan = "udp"
				r.Ports = "3333,3334"
			case "os":
				r.Scan = "syn"
				r.OSDetection = true
				r.ServiceDetection = true
			}
			res, err := client.Nmap(ctx, taskID, r)
			if err != nil {
				t.Fatal(err)
			}
			if res.ExitCode != 0 || res.Truncated {
				t.Fatalf("exit=%d truncated=%v stderr=%s xml=%s", res.ExitCode, res.Truncated, res.Stderr, res.XML)
			}
			var doc struct {
				Scanner string `xml:"scanner,attr"`
				Args    string `xml:"args,attr"`
				Hosts   []host `xml:"host"`
			}
			if err = xml.Unmarshal([]byte(res.XML), &doc); err != nil {
				t.Fatal(err)
			}
			if doc.Scanner != "nmap" || len(doc.Hosts) != 2 {
				t.Fatalf("expected two real Nmap hosts: %s", res.XML)
			}
			for _, h := range doc.Hosts {
				found := false
				for _, p := range h.Ports {
					if (p.ID == 2222 || p.ID == 3333) && p.State.State == "open" {
						found = true
					}
				}
				if !found {
					t.Fatalf("known open fixture port missing: %s", res.XML)
				}
				if mode == "os" && h.OS == nil {
					t.Fatalf("OS detection not attempted: %s", res.XML)
				}
			}
			if !strings.Contains(doc.Args, map[string]string{"connect": "-sT", "syn": "-sS", "udp": "-sU", "os": "-O"}[mode]) {
				t.Fatal(doc.Args)
			}
			if dest := os.Getenv("ARTEX_NMAP_RESULTS"); dest != "" {
				if err = os.WriteFile(filepath.Join(dest, "native-nmap-"+mode+".xml"), []byte(res.XML), 0644); err != nil {
					t.Fatal(err)
				}
			}
			t.Logf("stock Nmap: mode=%s hosts=%d XML=%d bytes", mode, len(doc.Hosts), len(res.XML))
		})
	}
	t.Run("scope rejection", func(t *testing.T) {
		r := base
		r.Targets = []string{"198.18.211.12"}
		if _, err := b.Nmap(ctx, taskID, r); err == nil {
			t.Fatal("out-of-scope scan accepted")
		}
	})
	t.Run("deny rejection", func(t *testing.T) {
		r := base
		r.Targets = []string{"198.18.211.11"}
		r.DenyRules = []DenyRule{{Kind: "exact_ip", Pattern: "198.18.211.11"}}
		if _, err := b.Nmap(ctx, taskID, r); err == nil {
			t.Fatal("denied host accepted")
		}
	})
	t.Run("protected gateway", func(t *testing.T) {
		r := base
		r.Targets = []string{"198.18.211.1"}
		r.ScopeCIDRs = []string{"198.18.211.0/24"}
		if _, err := b.Nmap(ctx, taskID, r); err == nil {
			t.Fatal("bridge gateway accepted")
		}
	})

	t.Run("host networking refused", func(t *testing.T) {
		configured := b.cfg.NmapNetwork
		b.cfg.NmapNetwork = "host"
		defer func() { b.cfg.NmapNetwork = configured }()
		if _, err := b.Nmap(ctx, taskID, base); err == nil {
			t.Fatal("host network accepted")
		}
	})
	// Deliberately bypass the request validator in this test only. Even when the
	// stock binary is given an extra target, raw Ethernet egress must remain scoped.
	t.Run("raw Ethernet firewall", func(t *testing.T) {
		resp, err := b.dockerDo(ctx, http.MethodPost, "/containers/create", map[string]any{
			"Image": b.cfg.NmapImage, "Cmd": []string{"-sS", "--send-eth", "-n", "-Pn", "--max-retries", "0", "--host-timeout", "10s", "-p", "2222", "-oX", "-", "198.18.211.10", "198.18.211.11"},
			"Env":        []string{`ARTEX_NMAP_POLICY={"allow4":["198.18.211.10/32"],"deny4":["127.0.0.0/8"],"allow6":[],"deny6":[]}`, "ARTEX_NMAP_TIMEOUT=20"},
			"HostConfig": map[string]any{"NetworkMode": lab, "ReadonlyRootfs": true, "CapDrop": []string{"ALL"}, "CapAdd": []string{"NET_ADMIN", "NET_RAW", "SETUID", "SETGID", "SETPCAP"}, "SecurityOpt": []string{"no-new-privileges:true"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		var c struct {
			ID string `json:"Id"`
		}
		err = json.NewDecoder(resp.Body).Decode(&c)
		resp.Body.Close()
		if err != nil || c.ID == "" {
			t.Fatalf("create firewall test: %v", err)
		}
		defer b.removeContainer(ctx, c.ID)
		resp, err = b.dockerDo(ctx, http.MethodPost, "/containers/"+c.ID+"/start", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		waitCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		resp, err = b.dockerDo(waitCtx, http.MethodPost, "/containers/"+c.ID+"/wait?condition=not-running", nil)
		if err != nil {
			t.Fatal(err)
		}
		var waited struct{ StatusCode int }
		err = json.NewDecoder(resp.Body).Decode(&waited)
		resp.Body.Close()
		if err != nil || waited.StatusCode != 0 {
			t.Fatalf("firewall scan exit=%d: %v", waited.StatusCode, err)
		}
		resp, err = b.dockerDo(ctx, http.MethodGet, "/containers/"+c.ID+"/logs?stdout=true&stderr=true", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, stderr, _, err := demuxDockerStream(resp.Body, MaxOutputBytes)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Hosts []host `xml:"host"`
		}
		if err = xml.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatalf("%v: %s / %s", err, raw, stderr)
		}
		allowedOpen := false
		for _, h := range doc.Hosts {
			for _, a := range h.Addresses {
				for _, p := range h.Ports {
					if p.State.State == "open" {
						if a.Addr == "198.18.211.11" {
							t.Fatal("out-of-scope raw frame reached target")
						}
						if a.Addr == "198.18.211.10" {
							allowedOpen = true
						}
					}
				}
			}
		}
		if !allowedOpen {
			t.Fatalf("allowed host not scanned: %s / %s", raw, stderr)
		}
		t.Log("raw Ethernet scan reached allowed host and could not reach the extra target")
	})

	for _, flag := range []string{"-sF", "-sA"} {
		t.Run("native "+flag, func(t *testing.T) {
			r := base
			r.Scan = ""
			r.Ports = ""
			r.Args = []string{flag, "-n", "-p", "2222,2223", "--max-retries", "0"}
			res, err := client.Nmap(ctx, taskID, r)
			if err != nil || res.ExitCode != 0 || !strings.Contains(res.XML, flag) {
				t.Fatalf("native flag: %v / %+v", err, res)
			}
		})
	}
	t.Run("IPv6 raw scan", func(t *testing.T) {
		r := NmapRequest{NmapOptions: NmapOptions{Targets: []string{"fd00:211::a", "fd00:211::b"}, Args: []string{"-6", "-n", "-sS", "-p", "2222,2223"}, TimeoutSeconds: 30}, ScopeCIDRs: []string{"fd00:211::a/127"}}
		res, err := client.Nmap(ctx, taskID, r)
		if err != nil || res.ExitCode != 0 || !strings.Contains(res.XML, `protocol="tcp" portid="2222"><state state="open"`) {
			t.Fatalf("IPv6: %v / %+v", err, res)
		}
		if dest := os.Getenv("ARTEX_NMAP_RESULTS"); dest != "" {
			if err := os.WriteFile(filepath.Join(dest, "native-nmap-ipv6.xml"), []byte(res.XML), 0644); err != nil {
				t.Fatal(err)
			}
		}
	})
	t.Run("NSE and native output", func(t *testing.T) {
		if taskDir == "" {
			t.Skip("bind ARTEX_NMAP_TEST_WORKSPACE at the same Docker-host path")
		}
		r := base
		r.Workdir = "/workspace"
		r.Scan = ""
		r.Ports = ""
		r.Args = []string{"-n", "-sT", "-p", "2222", "--script", "banner", "--script-args", "banner.timeout=1s", "--script-timeout", "5s", "-oA", "native-results"}
		res, err := client.Nmap(ctx, taskID, r)
		if err != nil || res.ExitCode != 0 || !strings.Contains(res.XML, `script id="banner"`) {
			t.Fatalf("NSE: %v / %+v", err, res)
		}
		for _, ext := range []string{"xml", "nmap", "gnmap"} {
			if _, err := os.Stat(filepath.Join(taskDir, "native-results."+ext)); err != nil {
				t.Fatal(err)
			}
		}
		if res.Stdout == "" {
			t.Fatal("normal Nmap output was lost")
		}
	})
	t.Run("native target files and exclusion", func(t *testing.T) {
		if taskDir == "" {
			t.Skip("requires shared test workspace")
		}
		os.WriteFile(filepath.Join(taskDir, "targets.txt"), []byte("198.18.211.10\n198.18.211.11\n198.18.211.12\n"), 0644)
		os.WriteFile(filepath.Join(taskDir, "exclude.txt"), []byte("198.18.211.11\n"), 0644)
		r := base
		r.Workdir = "/workspace"
		r.Scan = ""
		r.Ports = ""
		r.Targets = nil
		r.Args = []string{"-n", "-sT", "-p", "2222", "-iL", "targets.txt", "--excludefile", "exclude.txt", "--host-timeout", "5s", "--max-retries", "0"}
		res, err := client.Nmap(ctx, taskID, r)
		if err != nil || res.ExitCode != 0 {
			t.Fatalf("target files: %v / %+v", err, res)
		}
		var doc struct {
			Hosts []host `xml:"host"`
		}
		if err := xml.Unmarshal([]byte(res.XML), &doc); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, h := range doc.Hosts {
			for _, a := range h.Addresses {
				if a.Addr == "198.18.211.11" {
					t.Fatal("stock exclusion ignored")
				}
				for _, p := range h.Ports {
					if p.State.State == "open" {
						if a.Addr == "198.18.211.12" {
							t.Fatal("file target bypassed scope")
						}
						found = found || a.Addr == "198.18.211.10"
					}
				}
			}
		}
		if !found {
			t.Fatal("allowed file target was not scanned")
		}
	})
	t.Run("custom NSE remains scoped", func(t *testing.T) {
		if taskDir == "" {
			t.Skip("requires shared test workspace")
		}
		script := `local nmap=require "nmap"
local stdnse=require "stdnse"
description="Local scope integration fixture"
author="Metropolis test"
license="Test fixture"
categories={"safe","discovery"}
prerule=function() return true end
local function connects(ip,port)
 local s=nmap.new_socket();s:set_timeout(1000)
 local ok=s:connect(ip,port);s:close();return ok
end
action=function()
 local allowed=connects("198.18.211.10",2222)
 local blocked=not connects("198.18.211.12",2222)
 local loopback=not connects("127.0.0.11",53)
 local udp=nmap.new_socket();udp:set_timeout(500)
 local dnsblocked=true
 if udp:connect("127.0.0.11",53,"udp") then
  udp:send("\000\001\001\000\000\001\000\000\000\000\000\000\009localhost\000\000\001\000\001")
  dnsblocked=not udp:receive()
 end
 udp:close()
 local status=io.open("/proc/self/status");local text=status:read("*a");status:close()
 local privileges=text:match("Uid:%s+(%d+)")=="10001" and tonumber(text:match("CapBnd:%s+(%x+)"),16)==8192
 for _,field in ipairs({"CapEff","CapPrm","CapAmb"}) do privileges=privileges and (tonumber(text:match(field..":%s+(%x+)"),16) & ~8192)==0 end
 privileges=privileges and text:match("NoNewPrivs:%s+(%d+)")=="1"
 return "ALLOWED="..tostring(allowed).." BLOCKED="..tostring(blocked).." LOOPBACK="..tostring(loopback).." DNS="..tostring(dnsblocked).." PRIVILEGES="..tostring(privileges).." ARGFILE="..tostring(stdnse.get_script_args("scope_test")).." UID="..tostring(text:match("Uid:%s+(%d+)")).." CAP="..tostring(text:match("CapBnd:%s+(%x+)"))
end
`
		if err := os.WriteFile(filepath.Join(taskDir, "scope-probe.nse"), []byte(script), 0644); err != nil {
			t.Fatal(err)
		}
		r := base
		r.Workdir = "/workspace"
		r.Scan = ""
		r.Ports = ""
		if err := os.WriteFile(filepath.Join(taskDir, "scope-args.txt"), []byte("scope_test=ok"), 0644); err != nil {
			t.Fatal(err)
		}
		r.Args = []string{"-n", "-sn", "--script", "scope-probe.nse", "--script-args-file", "/workspace/scope-args.txt"}
		res, err := client.Nmap(ctx, taskID, r)
		if err != nil || res.ExitCode != 0 || !strings.Contains(res.XML, "ALLOWED=true BLOCKED=true LOOPBACK=true DNS=true PRIVILEGES=true ARGFILE=ok") {
			t.Fatalf("custom NSE: %v / %+v", err, res)
		}
	})
	t.Run("native hostname pinning", func(t *testing.T) {
		// Local DNS fixture for the runner's existing resolver, never public DNS.
		socket, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close()
		old := net.DefaultResolver
		net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "udp", socket.LocalAddr().String())
		}}
		defer func() { net.DefaultResolver = old }()
		go func() {
			buf := make([]byte, 4096)
			for {
				n, peer, err := socket.ReadFrom(buf)
				if err != nil {
					return
				}
				var question dnsmessage.Message
				if question.Unpack(buf[:n]) != nil || len(question.Questions) == 0 {
					continue
				}
				q := question.Questions[0]
				answer := dnsmessage.Message{Header: dnsmessage.Header{ID: question.ID, Response: true, RecursionAvailable: true}, Questions: question.Questions}
				if q.Type == dnsmessage.TypeA {
					answer.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30}, Body: &dnsmessage.AResource{A: [4]byte{198, 18, 211, 10}}}}
				}
				raw, _ := answer.Pack()
				socket.WriteTo(raw, peer)
			}
		}()
		r := base
		r.Targets = nil
		r.Scan = ""
		r.Ports = ""
		r.ScopeDomains = []string{".example"}
		r.Args = []string{"-n", "-sT", "-p", "2222", "fixture.example"}
		res, err := client.Nmap(ctx, taskID, r)
		if err != nil || res.ExitCode != 0 || !strings.Contains(res.XML, `protocol="tcp" portid="2222"><state state="open"`) {
			t.Fatalf("hostname pinning: %v / %+v", err, res)
		}
	})
	t.Run("native help output", func(t *testing.T) {
		r := base
		r.Targets = nil
		r.Scan = ""
		r.Ports = ""
		r.Args = []string{"--help"}
		res, err := client.Nmap(ctx, taskID, r)
		if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "Nmap") || res.XML != "" {
			t.Fatalf("native help: %v / %+v", err, res)
		}
	})
	t.Run("execution timeout is explicit", func(t *testing.T) {
		r := base
		r.TimeoutSeconds = 1
		r.Args = []string{"-n", "-Pn", "-sS", "-p", "1-65535", "--max-rate", "1"}
		r.Ports = ""
		r.Scan = ""
		res, err := client.Nmap(ctx, taskID, r)
		if err != nil || res.ExitCode != 124 {
			t.Fatalf("timeout: %v / %+v", err, res)
		}
	})
	t.Run("timeout keeps completed hosts", func(t *testing.T) {
		// One probe a second, one host per group: the first host finishes, the
		// second is still being scanned when the budget ends.
		r := base
		r.TimeoutSeconds = 12
		r.Args = []string{"-n", "-Pn", "-sT", "-p", "2222-2229", "--max-rate", "1", "--max-retries", "0", "--max-hostgroup", "1"}
		r.Ports = ""
		r.Scan = ""
		r.MaxRate = 0
		res, err := client.Nmap(ctx, taskID, r)
		if err != nil || res.ExitCode != 124 || !strings.Contains(res.XML, `addr="198.18.211.10"`) || !strings.Contains(res.XML, `portid="2222"><state state="open"`) || strings.Contains(res.XML, "</nmaprun>") {
			t.Fatalf("partial XML: %v / %+v", err, res)
		}
	})
	for _, action := range []string{"cancel", "kill"} {
		t.Run(action, func(t *testing.T) {
			r := base
			r.Scan = "syn"
			r.OSDetection = true
			callCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				res, err := b.Nmap(callCtx, taskID, r)
				if err == nil && res.ExitCode == 0 {
					err = fmt.Errorf("scan completed before interruption")
				}
				done <- err
			}()
			deadline := time.Now().Add(5 * time.Second)
			active := false
			for time.Now().Before(deadline) {
				b.mu.Lock()
				tc := b.tasks[taskID]
				b.mu.Unlock()
				tc.cleanupMu.Lock()
				active = len(tc.scanners) > 0
				tc.cleanupMu.Unlock()
				if active {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if !active {
				t.Fatal("scanner never registered")
			}
			if action == "cancel" {
				cancel()
			} else {
				if err := b.Kill(ctx, taskID); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case err := <-done:
				if action == "cancel" && err == nil {
					t.Fatal("cancel returned success")
				}
			case <-time.After(10 * time.Second):
				t.Fatal("interrupted scanner did not exit")
			}
			b.mu.Lock()
			tc := b.tasks[taskID]
			b.mu.Unlock()
			tc.cleanupMu.Lock()
			defer tc.cleanupMu.Unlock()
			if len(tc.scanners) != 0 {
				t.Fatal("interrupted scanner leaked")
			}
		})
	}
	tc := b.tasks[taskID]
	tc.cleanupMu.Lock()
	defer tc.cleanupMu.Unlock()
	if len(tc.scanners) != 0 {
		t.Fatal("scanner containers leaked")
	}
}

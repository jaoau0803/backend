package render

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/perfect-panel/server/internal/module/network/entity/node"
	dto "github.com/perfect-panel/server/internal/module/subscription/contract"
)

// serverOnlyFields are the protocol settings a client never receives: the
// node's own listening port (clients use the node entry's), the switch, the
// plugin in its server form, the server secrets, the REALITY handshake
// target (clients connect to the node and send the SNI) and the DNS provider
// with the credentials the node's ACME client uses.
var serverOnlyFields = map[string]bool{
	"Port": true, "Enable": true, "Plugin": true, "PluginOptions": true,
	"RealityPrivateKey": true, "EncryptionTicket": true, "EncryptionServerPadding": true, "EncryptionPrivateKey": true,
	"RealityServerAddr": true, "RealityServerPort": true, "CertDNSProvider": true, "CertDNSEnv": true,
}

// renamedFields maps protocol fields to the proxy field templates read them
// by.
var renamedFields = map[string]string{"Cipher": "Method"}

// Every client-facing protocol setting reaches the proxy, under the name the
// templates use, and no server secret does: each string setting carries a
// marker the proxy must or must not show.
func TestNewProxyMapsEveryClientField(t *testing.T) {
	var protocol node.Protocol
	pv := reflect.ValueOf(&protocol).Elem()
	pt := pv.Type()
	for i := 0; i < pt.NumField(); i++ {
		if pv.Field(i).Kind() == reflect.String {
			pv.Field(i).SetString("F:" + pt.Field(i).Name)
		}
	}
	protocol.AllowInsecure = true
	protocol.CertPinSHA256 = "" // a pin would switch AllowInsecure off
	proxy := newProxy(&node.Node{Name: "n", Address: "a", Port: 1, Tags: "t"}, protocol)
	proxyValue := reflect.ValueOf(proxy)
	proxyText := fmt.Sprintf("%+v", proxy)

	for i := 0; i < pt.NumField(); i++ {
		name := pt.Field(i).Name
		if serverOnlyFields[name] {
			if marker := "F:" + name; pv.Field(i).Kind() == reflect.String && strings.Contains(proxyText, marker) {
				t.Errorf("server-only %s reaches the client proxy", name)
			}
			continue
		}
		target := name
		if renamed, ok := renamedFields[name]; ok {
			target = renamed
		}
		field := proxyValue.FieldByName(target)
		if !field.IsValid() {
			t.Errorf("protocol field %s has no proxy field: map it in newProxy or list it as server-only", name)
			continue
		}
		if pv.Field(i).Kind() == reflect.String && field.Interface() != pv.Field(i).Interface() {
			t.Errorf("proxy %s = %v, want the protocol's %s", target, field.Interface(), name)
		}
	}
	if !proxy.AllowInsecure {
		t.Error("AllowInsecure without a certificate pin was dropped")
	}
	protocol.CertPinSHA256 = "pin"
	if newProxy(&node.Node{}, protocol).AllowInsecure {
		t.Error("a pinned certificate still allows insecure connections")
	}
}

// A template may dump whole proxies (toJson, toPrettyJson, printf "%+v"), so
// the proxies handed to it must not carry the server's secrets or targets at
// all.
// The rendering takes the path a subscription fetch takes, from the stored
// protocol JSON, which is not normalized on read: a row written by an older
// version still holds every field it was given.
func TestTemplatesCannotReachServerOnlySettings(t *testing.T) {
	protocols, err := json.Marshal([]node.Protocol{{
		Type: "vless", Port: 443, Enable: true, Security: "reality", SNI: "cdn.example",
		RealityServerAddr: "dest.example", RealityServerPort: 8443, RealityPrivateKey: "REALITY-PRIVATE-KEY",
		RealityPublicKey: "reality-public-key", RealityShortId: "0123abcd",
		CertMode: "dns", CertDNSProvider: "cloudflare", CertDNSEnv: "CF_DNS_API_TOKEN=cloudflare-secret-token",
		Encryption: "mlkem768x25519plus", EncryptionTicket: "ENCRYPTION-TICKET", EncryptionPrivateKey: "ENCRYPTION-PRIVATE-KEY",
		EncryptionServerPadding: "SERVER-PADDING",
	}})
	if err != nil {
		t.Fatal(err)
	}
	servers := []*node.Node{{
		Id: 1, Name: "edge", Address: "edge.example", Port: 443, Protocol: "vless",
		Server: &node.Server{Id: 1, Protocols: string(protocols)},
	}}
	client, err := NewAdapter(
		`{{ range .Proxies }}{{ toJson . }}{{ "\n" }}{{ toPrettyJson . }}{{ "\n" }}{{ printf "%+v" . }}{{ end }}`,
		WithServers(servers), WithOutputFormat("text"),
	).Client()
	if err != nil {
		t.Fatal(err)
	}
	out, err := client.Build()
	if err != nil {
		t.Fatal(err)
	}
	rendered := string(out)
	if !strings.Contains(rendered, "reality-public-key") || !strings.Contains(rendered, "cdn.example") {
		t.Fatalf("the client settings did not render:\n%s", rendered)
	}
	for _, secret := range []string{
		"dest.example", "8443", "REALITY-PRIVATE-KEY",
		"cloudflare", "CF_DNS_API_TOKEN", "cloudflare-secret-token",
		"ENCRYPTION-TICKET", "ENCRYPTION-PRIVATE-KEY", "SERVER-PADDING",
		"RealityServerAddr", "RealityServerPort", "CertDNSProvider", "CertDNSEnv",
	} {
		if strings.Contains(rendered, secret) {
			t.Errorf("template output carries the server-only %q:\n%s", secret, rendered)
		}
	}
}

func TestTemplateCacheParsesEachTextOnce(t *testing.T) {
	cache := newTemplateCache(2)
	first, err := cache.get("{{ .SiteName }}")
	if err != nil {
		t.Fatal(err)
	}
	again, err := cache.get("{{ .SiteName }}")
	if err != nil || again != first {
		t.Fatalf("second fetch parsed again: %p vs %p, %v", again, first, err)
	}
	if _, err := cache.get("{{ .Broken"); err == nil {
		t.Fatal("a broken template parsed")
	}
	if cache.order.Len() != 1 {
		t.Fatalf("a failed parse was cached: %d entries", cache.order.Len())
	}
	// The least recently used template leaves once the cache is full.
	if _, err := cache.get("b"); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.get("{{ .SiteName }}"); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.get("c"); err != nil {
		t.Fatal(err)
	}
	if _, ok := cache.entries["b"]; ok || cache.order.Len() != 2 {
		t.Fatalf("eviction kept %d entries, b present = %v", cache.order.Len(), ok)
	}
	if kept, _ := cache.get("{{ .SiteName }}"); kept != first {
		t.Fatal("the recently used template was evicted")
	}
}

// Concurrent fetches share parsed templates safely (run with -race).
func TestClientBuildConcurrently(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			client := &Client{
				ClientTemplate: `{{ range .Proxies }}{{ .Name }}:{{ .Port }};{{ end }}`,
				OutputFormat:   "text",
				Proxies:        []Proxy{{Name: fmt.Sprint(i), Port: 443}},
			}
			out, err := client.Build()
			if err != nil || string(out) != fmt.Sprintf("%d:443;", i) {
				t.Errorf("build %d = %q, %v", i, out, err)
			}
		}(i)
	}
	wg.Wait()
}

func TestProjectManifestNodesExcludesServerOnlyFields(t *testing.T) {
	proto := node.Protocol{
		Type: "vless", Port: 8443, Enable: true,
		Security: "reality", SNI: "cdn.example",
		RealityPublicKey: "reality-public-key", RealityShortId: "0123abcd",
		CertMode: "dns",
	}
	pv := reflect.ValueOf(&proto).Elem()
	pt := pv.Type()
	for i := 0; i < pt.NumField(); i++ {
		name := pt.Field(i).Name
		if serverOnlyFields[name] && pv.Field(i).Kind() == reflect.String && name != "Plugin" {
			pv.Field(i).SetString("SECRET:" + name)
		}
	}
	raw, err := json.Marshal([]node.Protocol{proto})
	if err != nil {
		t.Fatal(err)
	}
	nodes, notices := ProjectManifestNodes([]*node.Node{{
		Id: 10, Name: "Edge", Address: "edge.example", Port: 443, Protocol: "vless",
		Server: &node.Server{Id: 1, Country: "SG", City: "Singapore", Protocols: string(raw)},
	}}, "550e8400-e29b-41d4-a716-446655440000")
	if len(notices) != 0 {
		t.Fatalf("unexpected notices: %v", notices)
	}
	if len(nodes) != 1 {
		t.Fatalf("len(nodes) = %d, want 1", len(nodes))
	}
	if nodes[0].Port != 443 {
		t.Fatalf("manifest node port = %d, want 443 (node port, not server listening port 8443)", nodes[0].Port)
	}
	encoded, err := json.Marshal(nodes)
	if err != nil {
		t.Fatal(err)
	}
	rendered := string(encoded) + fmt.Sprintf("%+v", nodes)
	for name := range serverOnlyFields {
		if name == "Port" || name == "Enable" || name == "Plugin" || name == "PluginOptions" {
			continue
		}
		marker := "SECRET:" + name
		if strings.Contains(rendered, marker) {
			t.Errorf("ManifestNode leaked server-only field %s (%q)", name, marker)
		}
	}
	if strings.Contains(rendered, "8443") {
		t.Errorf("ManifestNode leaked server listening port 8443: %s", rendered)
	}
}

func TestProjectManifestNodesNormalizationAndMapping(t *testing.T) {
	const uuid = "550e8400-e29b-41d4-a716-446655440000"
	hyServer := &node.Server{Id: 1, Country: "JP", City: "Tokyo"}
	if err := hyServer.MarshalProtocols([]node.Protocol{{
		Type: "hysteria", Port: 443, Enable: true, Security: "tls", SNI: "hy.example",
		Obfs: "salamander", ObfsPassword: "secret", UpMbps: 100, DownMbps: 500,
		HopPorts: "20000-30000", HopInterval: 30, Ratio: 1.5,
	}}); err != nil {
		t.Fatal(err)
	}

	vlessServer := &node.Server{Id: 2, Country: "US", City: "LA"}
	if err := vlessServer.MarshalProtocols([]node.Protocol{{
		Type: "vless", Port: 443, Enable: true,
		Security: " NONE ", Encryption: " None ", Flow: " none ", Transport: " TCP ", Multiplex: " disabled ",
		Ratio: 0,
	}}); err != nil {
		t.Fatal(err)
	}

	tuicServer := &node.Server{Id: 3, Country: "SG", City: "Singapore"}
	if err := tuicServer.MarshalProtocols([]node.Protocol{{
		Type: "tuic", Port: 443, Enable: true, Security: "tls", SNI: "tuic.example",
		QUICCongestionControl: "bbr", ReduceRtt: true, Heartbeat: 10, UDPRelayMode: "native",
	}}); err != nil {
		t.Fatal(err)
	}

	nodes, notices := ProjectManifestNodes([]*node.Node{
		{Id: 20, Name: "VLESS", Sort: 2, Address: "vless.example", Port: 443, Protocol: "vless", Tags: " ,  ", Server: vlessServer},
		{Id: 10, Name: "HY2", Sort: 1, Address: "hy.example", Port: 443, Protocol: "hysteria2", Tags: " jp , iplc , jp , ", Server: hyServer},
		{Id: 15, Name: "TUIC", Sort: 2, Address: "tuic.example", Port: 443, Protocol: "tuic", Tags: "sg", Server: tuicServer},
	}, uuid)
	if len(notices) != 0 {
		t.Fatalf("unexpected notices: %v", notices)
	}
	if len(nodes) != 3 {
		t.Fatalf("len(nodes) = %d, want 3", len(nodes))
	}

	// Sort order: Sort 1 (Id 10), then Sort 2 Id 15, then Sort 2 Id 20.
	if nodes[0].Id != 10 || nodes[1].Id != 15 || nodes[2].Id != 20 {
		t.Fatalf("sort order ids = [%d,%d,%d], want [10,15,20]", nodes[0].Id, nodes[1].Id, nodes[2].Id)
	}

	hy := nodes[0]
	if hy.Protocol != "hysteria2" || hy.TagKey != "node-10-hysteria2-0" {
		t.Fatalf("hysteria mapping = %+v, want protocol=hysteria2 tag_key=node-10-hysteria2-0", hy)
	}
	if hy.Country != "JP" || hy.City != "Tokyo" || hy.Ratio != 1.5 {
		t.Fatalf("hysteria meta = %+v", hy)
	}
	if !reflect.DeepEqual(hy.Tags, []string{"jp", "iplc"}) {
		t.Fatalf("hysteria tags = %#v, want [jp iplc]", hy.Tags)
	}

	tuic := nodes[1]
	if tuic.CongestionController != "bbr" || !tuic.ReduceRtt || tuic.Heartbeat != 10 {
		t.Fatalf("tuic fallback = %+v, want congestion_controller=bbr", tuic)
	}

	vl := nodes[2]
	if vl.Security != "" || vl.Flow != "" || vl.Transport != "" || vl.Multiplex != "" {
		t.Fatalf("vless cleaned options = %+v, want empty security/flow/transport/multiplex", vl)
	}
	if vl.Ratio != 1 {
		t.Fatalf("vless ratio = %v, want fallback 1", vl.Ratio)
	}
	if vl.Tags != nil {
		t.Fatalf("vless blank tags = %#v, want nil", vl.Tags)
	}
}

func TestProjectManifestNodesSkipsUnsupportedAndInvalid(t *testing.T) {
	const uuid = "550e8400-e29b-41d4-a716-446655440000"
	makeNode := func(id int64, protoName string, address string, port uint16, p node.Protocol) *node.Node {
		raw, err := json.Marshal([]node.Protocol{p})
		if err != nil {
			t.Fatal(err)
		}
		return &node.Node{
			Id: id, Name: fmt.Sprintf("n%d", id), Address: address, Port: port, Protocol: protoName,
			Server: &node.Server{Id: id, Protocols: string(raw)},
		}
	}

	inputs := []*node.Node{
		makeNode(1, "vless", "a.example", 443, node.Protocol{Type: "vless", Port: 443, Enable: false}),
		makeNode(2, "shadowsocksr", "a.example", 443, node.Protocol{Type: "shadowsocksr", Port: 443, Enable: true, Cipher: "aes-256-cfb"}),
		makeNode(3, "mieru", "a.example", 443, node.Protocol{Type: "mieru", Port: 443, Enable: true}),
		makeNode(4, "naive", "a.example", 443, node.Protocol{Type: "naive", Port: 443, Enable: true, Security: "tls"}),
		makeNode(5, "snell", "a.example", 443, node.Protocol{Type: "snell", Port: 443, Enable: true}),
		makeNode(6, "nowhere", "a.example", 443, node.Protocol{Type: "nowhere", Port: 443, Enable: true, Security: "tls"}),
		makeNode(7, "shadowsocks", "a.example", 443, node.Protocol{Type: "shadowsocks", Port: 443, Enable: true, Cipher: "aes-256-gcm", Plugin: "obfs"}),
		makeNode(8, "vless", "a.example", 443, node.Protocol{Type: "vless", Port: 443, Enable: true, EchEnable: true}),
		makeNode(9, "vless", "a.example", 443, node.Protocol{Type: "vless", Port: 443, Enable: true, Encryption: "mlkem768x25519plus"}),
		makeNode(10, "vless", "a.example", 443, node.Protocol{Type: "vless", Port: 443, Enable: true, Transport: "xhttp"}),
		makeNode(11, "vless", "a.example", 443, node.Protocol{Type: "vless", Port: 443, Enable: true, Security: "reality"}),
		makeNode(12, "shadowsocks", "a.example", 443, node.Protocol{Type: "shadowsocks", Port: 443, Enable: true, Cipher: ""}),
		makeNode(13, "shadowsocks", "a.example", 443, node.Protocol{Type: "shadowsocks", Port: 443, Enable: true, Cipher: "aes-256-gcm", Security: "tls"}),
		makeNode(14, "shadowsocks", "a.example", 443, node.Protocol{Type: "shadowsocks", Port: 443, Enable: true, Cipher: "2022-blake3-aes-192-gcm", ServerKey: "0123456789abcdef01234567"}),
		makeNode(15, "vless", "", 443, node.Protocol{Type: "vless", Port: 443, Enable: true}),
		makeNode(16, "vless", "a.example", 0, node.Protocol{Type: "vless", Port: 443, Enable: true}),
		{Id: 17, Name: "missing-server", Address: "a.example", Port: 443, Protocol: "vless", Server: nil},
	}

	nodes, notices := ProjectManifestNodes(inputs, uuid)
	if len(nodes) != 0 {
		t.Fatalf("len(nodes) = %d, want 0; got %+v", len(nodes), nodes)
	}
	if len(notices) != len(inputs) {
		t.Fatalf("len(notices) = %d, want %d; notices=%v", len(notices), len(inputs), notices)
	}
}

func TestProjectManifestNodesCertPinAndAllowInsecure(t *testing.T) {
	const pin = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	srv := &node.Server{Id: 1}
	raw, err := json.Marshal([]node.Protocol{
		{Type: "vmess", Port: 443, Enable: true, Security: "tls", SNI: "self.example", CertMode: "self", AllowInsecure: true, CertPinSHA256: pin},
		{Type: "trojan", Port: 444, Enable: true, Security: "tls", SNI: "empty.example", CertMode: "", AllowInsecure: true, CertPinSHA256: pin},
		{Type: "anytls", Port: 445, Enable: true, Security: "tls", SNI: "http.example", CertMode: "http", AllowInsecure: true, CertPinSHA256: pin},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.Protocols = string(raw)

	nodes, notices := ProjectManifestNodes([]*node.Node{
		{Id: 1, Sort: 1, Name: "Self", Address: "a.example", Port: 443, Protocol: "vmess", Server: srv},
		{Id: 2, Sort: 2, Name: "EmptyMode", Address: "b.example", Port: 444, Protocol: "trojan", Server: srv},
		{Id: 3, Sort: 3, Name: "HttpMode", Address: "c.example", Port: 445, Protocol: "anytls", Server: srv},
	}, "550e8400-e29b-41d4-a716-446655440000")
	if len(notices) != 0 || len(nodes) != 3 {
		t.Fatalf("nodes=%d notices=%v", len(nodes), notices)
	}
	if nodes[0].CertPinSHA256 != pin || nodes[0].AllowInsecure {
		t.Fatalf("self cert_mode = %+v, want pin kept and AllowInsecure=false", nodes[0])
	}
	if nodes[1].CertPinSHA256 != pin || nodes[1].AllowInsecure {
		t.Fatalf("empty cert_mode = %+v, want pin kept and AllowInsecure=false", nodes[1])
	}
	if nodes[2].CertPinSHA256 != "" || !nodes[2].AllowInsecure {
		t.Fatalf("http cert_mode = %+v, want pin cleared and AllowInsecure=true", nodes[2])
	}
}

func TestProjectManifestNodesSS2022KeyDerivation(t *testing.T) {
	const (
		key16  = "0123456789abcdef"
		key32  = "0123456789abcdef0123456789abcdef"
		uuid36 = "550e8400-e29b-41d4-a716-446655440000"
	)

	makeNode := func(id int64, cipher, serverKey string) *node.Node {
		raw, err := json.Marshal([]node.Protocol{{
			Type: "shadowsocks", Port: 8388, Enable: true, Cipher: cipher, ServerKey: serverKey,
		}})
		if err != nil {
			t.Fatal(err)
		}
		return &node.Node{
			Id: id, Sort: int(id), Name: cipher, Address: "ss.example", Port: 8388, Protocol: "shadowsocks",
			Server: &node.Server{Id: id, Protocols: string(raw)},
		}
	}

	nodes, notices := ProjectManifestNodes([]*node.Node{
		makeNode(1, "2022-blake3-aes-128-gcm", key16),
		makeNode(2, "2022-blake3-aes-256-gcm", key32),
		makeNode(3, "2022-blake3-chacha20-poly1305", key32),
		makeNode(4, "2022-blake3-aes-128-gcm", "too-short"),
		makeNode(5, "2022-blake3-aes-256-gcm", key16),
	}, uuid36)
	if len(nodes) != 3 {
		t.Fatalf("len(nodes) = %d, want 3 (notices=%v)", len(nodes), notices)
	}
	if len(notices) != 2 {
		t.Fatalf("len(notices) = %d, want 2 (notices=%v)", len(notices), notices)
	}

	want := []struct {
		method string
		sKey   string
		uKey   string
	}{
		{"2022-blake3-aes-128-gcm", base64.StdEncoding.EncodeToString([]byte(key16)), base64.StdEncoding.EncodeToString([]byte(uuid36[:16]))},
		{"2022-blake3-aes-256-gcm", base64.StdEncoding.EncodeToString([]byte(key32)), base64.StdEncoding.EncodeToString([]byte(uuid36[:32]))},
		{"2022-blake3-chacha20-poly1305", base64.StdEncoding.EncodeToString([]byte(key32)), base64.StdEncoding.EncodeToString([]byte(uuid36[:32]))},
	}
	for i, w := range want {
		got := nodes[i]
		if got.Method != w.method || got.ServerKey != w.sKey || got.UserKey != w.uKey {
			t.Errorf("node[%d] = (%q, %q, %q), want (%q, %q, %q)", i, got.Method, got.ServerKey, got.UserKey, w.method, w.sKey, w.uKey)
		}
	}

	// Short userUUID must skip both 16-byte and 32-byte SS-2022 nodes without panicking.
	shortNodes, shortNotices := ProjectManifestNodes([]*node.Node{
		makeNode(1, "2022-blake3-aes-128-gcm", key16),
		makeNode(2, "2022-blake3-aes-256-gcm", key32),
	}, "short-uuid")
	if len(shortNodes) != 0 || len(shortNotices) != 2 {
		t.Fatalf("short uuid: nodes=%d notices=%v, want 0 nodes and 2 notices", len(shortNodes), shortNotices)
	}

	// Verify ToManifestNode nil guard.
	if _, reason, ok := ToManifestNode(nil, node.Protocol{}, 0, uuid36); ok || reason == "" {
		t.Fatalf("ToManifestNode(nil) = (%q, %v), want false with reason", reason, ok)
	}
	var _ = dto.ManifestNode{}
}

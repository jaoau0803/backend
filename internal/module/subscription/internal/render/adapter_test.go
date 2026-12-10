package render

import (
	"reflect"
	"testing"
	"time"

	"github.com/perfect-panel/server/internal/module/network/entity/node"
)

func TestAdapter_Client(t *testing.T) {
	servers := getServers()
	if len(servers) == 0 {
		t.Errorf("[Test] No servers found")
		return
	}
	a := NewAdapter(tpl, WithServers(servers), WithUserInfo(User{
		Password:     "test-password",
		ExpiredAt:    time.Now().AddDate(1, 0, 0),
		Download:     0,
		Upload:       0,
		Traffic:      1000,
		SubscribeURL: "https://example.com/subscribe",
	}))
	client, err := a.Client()
	if err != nil {
		t.Errorf("[Test] Failed to get client: %v", err.Error())
		return
	}
	bytes, err := client.Build()
	if err != nil {
		t.Errorf("[Test] Failed to build client config: %v", err.Error())
		return
	}
	t.Logf("[Test] Client config built successfully: %s", string(bytes))

}

func TestAdapterSkipsMalformedNowhereNodeAndCleansTags(t *testing.T) {
	badNowhere := &node.Server{
		Id:        1,
		Name:      "BadNowhere",
		Protocols: `[{"type":"nowhere","port":443,"version":99,"enable":true,"security":"tls","sni":"nw.example","cert_mode":"self"}]`,
	}
	goodTrojan := &node.Server{
		Id:        2,
		Name:      "GoodTrojan",
		Protocols: `[{"type":"trojan","port":443,"enable":true,"security":"tls","sni":"good.example"}]`,
	}

	proxies, err := NewAdapter(tpl).Proxies([]*node.Node{
		{Id: 1, Name: "BrokenNowhere", Address: "bad.example", Port: 443, Protocol: "nowhere", ServerId: 1, Server: badNowhere},
		{Id: 2, Name: "HealthyTrojan", Address: "good.example", Port: 443, Protocol: "trojan", Tags: " hk , , jp , hk ,  us ", ServerId: 2, Server: goodTrojan},
		{Id: 3, Name: "BlankTags", Address: "blank.example", Port: 443, Protocol: "trojan", Tags: " ,  ", ServerId: 2, Server: goodTrojan},
	})
	if err != nil {
		t.Fatalf("Proxies returned error for malformed nowhere node: %v", err)
	}
	if len(proxies) != 2 {
		t.Fatalf("len(proxies) = %d, want 2 (malformed nowhere skipped, healthy nodes kept)", len(proxies))
	}
	if proxies[0].Name != "HealthyTrojan" {
		t.Fatalf("proxies[0].Name = %q, want HealthyTrojan", proxies[0].Name)
	}
	if !reflect.DeepEqual(proxies[0].Tags, []string{"hk", "jp", "us"}) {
		t.Fatalf("proxies[0].Tags = %#v, want [hk jp us]", proxies[0].Tags)
	}
	if len(proxies[1].Tags) != 0 {
		t.Fatalf("proxies[1].Tags = %#v, want empty", proxies[1].Tags)
	}
}

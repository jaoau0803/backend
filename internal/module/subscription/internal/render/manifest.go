package render

import (
	"encoding/base64"
	"fmt"
	"sort"
	"strings"

	"github.com/perfect-panel/server/internal/module/network/entity/node"
	dto "github.com/perfect-panel/server/internal/module/subscription/contract"
)

type indexedManifestNode struct {
	node     dto.ManifestNode
	localIdx int
}

// ProjectManifestNodes projects nodes and their matching server protocols into
// whitelisted ManifestNode entries for first-party clients, skipping invalid or
// unsupported entries and recording human-readable reasons in notices.
func ProjectManifestNodes(servers []*node.Node, userUUID string) ([]dto.ManifestNode, []string) {
	indexed := make([]indexedManifestNode, 0, len(servers))
	notices := make([]string, 0)

	for _, item := range servers {
		if item == nil {
			notices = append(notices, "node entry is nil")
			continue
		}
		if item.Server == nil {
			notices = append(notices, fmt.Sprintf("node %s (%d) skipped: server is missing", item.Name, item.Id))
			continue
		}
		protocols, err := item.Server.UnmarshalProtocols()
		if err != nil {
			notices = append(notices, fmt.Sprintf("node %s (%d) skipped: invalid protocol definition", item.Name, item.Id))
			continue
		}

		itemProtocol := canonicalProtocolType(item.Protocol)
		localIdx := 0
		matched := false
		for _, proto := range protocols {
			if canonicalProtocolType(proto.Type) != itemProtocol {
				continue
			}
			matched = true
			idx := localIdx
			localIdx++

			projected, reason, ok := ToManifestNode(item, proto, idx, userUUID)
			if !ok {
				notices = append(notices, fmt.Sprintf("node %s (%d) skipped: %s", item.Name, item.Id, reason))
				continue
			}
			indexed = append(indexed, indexedManifestNode{node: projected, localIdx: idx})
		}
		if !matched {
			notices = append(notices, fmt.Sprintf("node %s (%d) skipped: matching protocol %q not found", item.Name, item.Id, item.Protocol))
		}
	}

	sort.SliceStable(indexed, func(i, j int) bool {
		if indexed[i].node.Sort != indexed[j].node.Sort {
			return indexed[i].node.Sort < indexed[j].node.Sort
		}
		if indexed[i].node.Id != indexed[j].node.Id {
			return indexed[i].node.Id < indexed[j].node.Id
		}
		return indexed[i].localIdx < indexed[j].localIdx
	})

	nodes := make([]dto.ManifestNode, len(indexed))
	for i, entry := range indexed {
		nodes[i] = entry.node
	}
	return nodes, notices
}

// ToManifestNode validates and projects one node/protocol pair into a
// ManifestNode. When the entry is unsupported or misconfigured, it returns
// (zero, reason, false).
func ToManifestNode(item *node.Node, proto node.Protocol, localIdx int, userUUID string) (dto.ManifestNode, string, bool) {
	if item == nil || item.Server == nil {
		return dto.ManifestNode{}, "node or server is missing", false
	}

	protoName := canonicalProtocolType(proto.Type)
	if protoName == "hysteria" {
		protoName = "hysteria2"
	}

	if !isSupportedManifestProtocol(protoName) {
		return dto.ManifestNode{}, fmt.Sprintf("unsupported protocol %q", protoName), false
	}
	if !proto.Enable {
		return dto.ManifestNode{}, "protocol is disabled", false
	}

	address := strings.TrimSpace(item.Address)
	if address == "" {
		return dto.ManifestNode{}, "server address is empty", false
	}
	if item.Port == 0 {
		return dto.ManifestNode{}, "server port is zero", false
	}

	encryption := cleanManifestOption(proto.Encryption)
	flow := cleanManifestOption(proto.Flow)
	transport := cleanManifestOption(proto.Transport)
	if transport == "tcp" {
		transport = ""
	}
	security := cleanManifestOption(proto.Security)
	multiplex := cleanManifestOption(proto.Multiplex)
	plugin := cleanManifestOption(proto.Plugin)
	obfs := cleanManifestOption(proto.Obfs)

	if protoName == "vless" && encryption != "" {
		return dto.ManifestNode{}, fmt.Sprintf("unsupported vless encryption %q", encryption), false
	}
	if plugin != "" {
		return dto.ManifestNode{}, fmt.Sprintf("unsupported plugin %q", plugin), false
	}
	if proto.EchEnable {
		return dto.ManifestNode{}, "ech is not supported", false
	}
	if !isSupportedManifestTransport(transport) {
		return dto.ManifestNode{}, fmt.Sprintf("unsupported transport %q", transport), false
	}
	if security == "reality" && strings.TrimSpace(proto.RealityPublicKey) == "" {
		return dto.ManifestNode{}, "reality public key is missing", false
	}

	var method, serverKey, userKey string
	if protoName == "shadowsocks" {
		cipher := strings.TrimSpace(proto.Cipher)
		if cipher == "" {
			return dto.ManifestNode{}, "shadowsocks cipher is missing", false
		}
		if security == "tls" {
			return dto.ManifestNode{}, "shadowsocks tls is not supported", false
		}
		lowerCipher := strings.ToLower(cipher)
		if strings.Contains(lowerCipher, "2022") {
			var keyLength int
			switch lowerCipher {
			case "2022-blake3-aes-128-gcm":
				keyLength = 16
			case "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
				keyLength = 32
			default:
				return dto.ManifestNode{}, fmt.Sprintf("unsupported shadowsocks 2022 cipher %q", cipher), false
			}
			if len(proto.ServerKey) != keyLength {
				return dto.ManifestNode{}, fmt.Sprintf("invalid shadowsocks 2022 server_key length %d (want %d)", len(proto.ServerKey), keyLength), false
			}
			if len(userUUID) < keyLength {
				return dto.ManifestNode{}, fmt.Sprintf("invalid shadowsocks 2022 user uuid length %d (need >= %d)", len(userUUID), keyLength), false
			}
			method = lowerCipher
			serverKey = base64.StdEncoding.EncodeToString([]byte(proto.ServerKey))
			userKey = base64.StdEncoding.EncodeToString([]byte(userUUID[:keyLength]))
		} else {
			method = cipher
		}
	}

	certMode := strings.ToLower(strings.TrimSpace(proto.CertMode))
	certPin := ""
	if certMode == "self" || certMode == "" {
		certPin = strings.TrimSpace(proto.CertPinSHA256)
	}
	allowInsecure := proto.AllowInsecure && certPin == ""

	ratio := proto.Ratio
	if ratio <= 0 {
		ratio = 1
	}

	congestionController := strings.TrimSpace(proto.CongestionController)
	if protoName == "tuic" && congestionController == "" {
		congestionController = strings.TrimSpace(proto.QUICCongestionControl)
	}

	var realityPublicKey, realityShortId string
	if security == "reality" {
		realityPublicKey = strings.TrimSpace(proto.RealityPublicKey)
		realityShortId = strings.TrimSpace(proto.RealityShortId)
	}

	var obfsPassword string
	if obfs != "" {
		obfsPassword = proto.ObfsPassword
	}

	return dto.ManifestNode{
		Id:                   item.Id,
		TagKey:               fmt.Sprintf("node-%d-%s-%d", item.Id, protoName, localIdx),
		Name:                 item.Name,
		Sort:                 item.Sort,
		Server:               address,
		Port:                 item.Port,
		Protocol:             protoName,
		Ratio:                ratio,
		Tags:                 cleanNodeTags(item.Tags),
		Country:              item.Server.Country,
		City:                 item.Server.City,
		Security:             security,
		SNI:                  proto.SNI,
		ALPN:                 cleanOptionalStrings(proto.ALPN),
		AllowInsecure:        allowInsecure,
		Fingerprint:          proto.Fingerprint,
		RealityPublicKey:     realityPublicKey,
		RealityShortId:       realityShortId,
		CertPinSHA256:        certPin,
		Transport:            transport,
		Host:                 proto.Host,
		Path:                 proto.Path,
		ServiceName:          proto.ServiceName,
		Flow:                 flow,
		Method:               method,
		ServerKey:            serverKey,
		UserKey:              userKey,
		Obfs:                 obfs,
		ObfsPassword:         obfsPassword,
		HopPorts:             proto.HopPorts,
		HopInterval:          proto.HopInterval,
		UpMbps:               proto.UpMbps,
		DownMbps:             proto.DownMbps,
		DisableSNI:           proto.DisableSNI,
		ReduceRtt:            proto.ReduceRtt,
		Heartbeat:            proto.Heartbeat,
		UDPRelayMode:         proto.UDPRelayMode,
		CongestionController: congestionController,
		UoT:                  proto.UoT,
		UoTVersion:           proto.UoTVersion,
		Multiplex:            multiplex,
	}, "", true
}

func isSupportedManifestProtocol(protoName string) bool {
	switch protoName {
	case "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "anytls":
		return true
	default:
		return false
	}
}

func isSupportedManifestTransport(transport string) bool {
	switch transport {
	case "", "ws", "grpc", "httpupgrade", "http":
		return true
	default:
		return false
	}
}

func cleanManifestOption(raw string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "none" || v == "disabled" {
		return ""
	}
	return v
}

func cleanOptionalStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	result := make([]string, 0, len(values))
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			result = append(result, trimmed)
		}
	}
	if len(result) == 0 {
		return nil
	}
	return result
}

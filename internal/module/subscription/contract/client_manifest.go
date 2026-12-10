package dto

// ClientManifestRequest requests the authenticated node manifest for one of the
// signed-in user's subscriptions.
type ClientManifestRequest struct {
	UserSubscribeId int64  `json:"user_subscribe_id" validate:"required,gt=0"`
	SchemaVersion   int    `json:"schema_version" validate:"required,eq=1"`
	AppVersion      string `json:"app_version,omitempty" validate:"omitempty,max=64"`
	Platform        string `json:"platform,omitempty" validate:"omitempty,max=64"`
	CoreVersion     string `json:"core_version,omitempty" validate:"omitempty,max=64"`
}

// ClientManifestResponse is the versioned node manifest delivered to
// first-party clients. Required slice fields (Nodes, Notices, and
// ControlPlane.BackupDomains) are always initialized as non-nil slices so they
// marshal as [] rather than null.
type ClientManifestResponse struct {
	SchemaVersion int                  `json:"schema_version"`
	Subscription  ManifestSubscription `json:"subscription"`
	Nodes         []ManifestNode       `json:"nodes"`
	Routing       ManifestRouting      `json:"routing"`
	ControlPlane  ManifestControlPlane `json:"control_plane"`
	Notices       []string             `json:"notices"`
}

// ManifestSubscription carries the subscription metadata and structured status.
type ManifestSubscription struct {
	Id           int64  `json:"id"`
	Name         string `json:"name"`
	Status       string `json:"status"`
	UUID         string `json:"uuid"`
	TrafficTotal int64  `json:"traffic_total"`
	Upload       int64  `json:"upload"`
	Download     int64  `json:"download"`
	ResetTime    int64  `json:"reset_time"`
	ExpireTime   int64  `json:"expire_time"`
}

// ManifestNode is a whitelisted client-facing projection of a node and one of
// its server protocols.
type ManifestNode struct {
	// Identification and location.
	Id       int64    `json:"id"`
	TagKey   string   `json:"tag_key"`
	Name     string   `json:"name"`
	Sort     int      `json:"sort"`
	Server   string   `json:"server"`
	Port     uint16   `json:"port"`
	Protocol string   `json:"protocol"`
	Ratio    float64  `json:"ratio"`
	Tags     []string `json:"tags,omitempty"`
	Country  string   `json:"country,omitempty"`
	City     string   `json:"city,omitempty"`

	// Security / TLS / REALITY.
	Security         string   `json:"security,omitempty"`
	SNI              string   `json:"sni,omitempty"`
	ALPN             []string `json:"alpn,omitempty"`
	AllowInsecure    bool     `json:"allow_insecure,omitempty"`
	Fingerprint      string   `json:"fingerprint,omitempty"`
	RealityPublicKey string   `json:"reality_public_key,omitempty"`
	RealityShortId   string   `json:"reality_short_id,omitempty"`
	CertPinSHA256    string   `json:"cert_pin_sha256,omitempty"`

	// Transport and flow.
	Transport   string `json:"transport,omitempty"`
	Host        string `json:"host,omitempty"`
	Path        string `json:"path,omitempty"`
	ServiceName string `json:"service_name,omitempty"`
	Flow        string `json:"flow,omitempty"`

	// Shadowsocks / SS-2022.
	Method    string `json:"method,omitempty"`
	ServerKey string `json:"server_key,omitempty"`
	UserKey   string `json:"user_key,omitempty"`

	// Hysteria2 / TUIC / AnyTLS / Mux.
	Obfs                 string `json:"obfs,omitempty"`
	ObfsPassword         string `json:"obfs_password,omitempty"`
	HopPorts             string `json:"hop_ports,omitempty"`
	HopInterval          int    `json:"hop_interval,omitempty"`
	UpMbps               int    `json:"up_mbps,omitempty"`
	DownMbps             int    `json:"down_mbps,omitempty"`
	DisableSNI           bool   `json:"disable_sni,omitempty"`
	ReduceRtt            bool   `json:"reduce_rtt,omitempty"`
	Heartbeat            int    `json:"heartbeat,omitempty"`
	UDPRelayMode         string `json:"udp_relay_mode,omitempty"`
	CongestionController string `json:"congestion_controller,omitempty"`
	UoT                  bool   `json:"uot,omitempty"`
	UoTVersion           int    `json:"uot_version,omitempty"`
	Multiplex            string `json:"multiplex,omitempty"`
}

// ManifestRouting carries client routing defaults and latency probe config.
type ManifestRouting struct {
	DefaultMode string `json:"default_mode"`
	ProbeURL    string `json:"probe_url"`
}

// ManifestControlPlane carries manifest refresh TTL and backup control-plane
// domains.
type ManifestControlPlane struct {
	ManifestTTLSec int64    `json:"manifest_ttl_sec"`
	BackupDomains  []string `json:"backup_domains"`
}

package delivery

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/perfect-panel/server/internal/auth/ratelimit"
	"github.com/perfect-panel/server/internal/module/identity/entity/user"
	"github.com/perfect-panel/server/internal/module/network/entity/node"
	"github.com/perfect-panel/server/internal/module/platform/entity/log"
	dto "github.com/perfect-panel/server/internal/module/subscription/contract"
	"github.com/perfect-panel/server/internal/module/subscription/entity/subscribe"
	"github.com/perfect-panel/server/internal/module/subscription/entity/usersub"
	"github.com/perfect-panel/server/internal/module/subscription/internal/period"
	"github.com/perfect-panel/server/internal/repository"
	"github.com/perfect-panel/server/pkg/timeutil"
	"github.com/perfect-panel/server/pkg/xerr"
	"gorm.io/gorm"
)

type stubAccountStateReader struct {
	state *user.AccountState
	err   error
	calls int
}

func (s *stubAccountStateReader) FindAccountState(context.Context, int64) (*user.AccountState, error) {
	s.calls++
	return s.state, s.err
}

type stubManifestNodeRepo struct {
	nodes []*node.Node
	err   error
	calls int
}

func (s *stubManifestNodeRepo) ListEnabledNodesByScope(context.Context, []int64, []string) ([]*node.Node, error) {
	s.calls++
	return s.nodes, s.err
}

type failingUserSubRepo struct {
	repository.UserSubscriptionRepo
	err error
}

func (r *failingUserSubRepo) FindOneSubscribe(context.Context, int64) (*usersub.Subscribe, error) {
	return nil, r.err
}

type failingPlanRepo struct {
	repository.SubscribeRepo
	err error
}

func (r *failingPlanRepo) FindOne(context.Context, int64) (*subscribe.Subscribe, error) {
	return nil, r.err
}

func withAuthUser(userID int64) context.Context {
	return user.NewContext(context.Background(), &user.User{Id: userID})
}

func TestClientManifestSuccessHysteriaMappingAndDefaults(t *testing.T) {
	f := newDeliveryFixture(t)
	plan := f.Plan(t, subscribe.Subscribe{
		Id: 1, Name: "Pro Plan", Nodes: "5", Traffic: 1000, ResetCycle: int64(period.CycleMonthly),
	})
	start := time.Date(2026, time.January, 15, 0, 0, 0, 0, timeutil.Location())
	expire := time.Now().Add(48 * time.Hour)
	// User subscription traffic deliberately differs from plan.Traffic to verify TrafficTotal reads userSub.Traffic.
	sub := f.Subscription(t, usersub.Subscribe{
		UserId:      7,
		SubscribeId: plan.Id,
		StartTime:   start,
		ExpireTime:  expire,
		Traffic:     5555,
		Upload:      100,
		Download:    200,
		Status:      usersub.SubscribeStatusActive,
		UUID:        "550e8400-e29b-41d4-a716-446655440000",
	})

	manifestLimiter := &fetchLimiter{state: ratelimit.Allowed}
	nodes := &stubManifestNodeRepo{
		nodes: []*node.Node{{
			Id: 5, Name: "JP-HY2", Sort: 1, Address: "hy.example.com", Port: 443, Protocol: "hysteria2", Tags: "jp, iplc, jp",
			Server: &node.Server{
				Id: 1, Country: "JP", City: "Tokyo",
				Protocols: `[{"type":"hysteria","port":443,"enable":true,"security":"tls","sni":"hy.example.com","ratio":2}]`,
			},
		}},
	}
	f.svc.deps.Nodes = nodes
	f.svc.deps.ManifestLimiter = manifestLimiter

	resp, err := f.svc.ClientManifest(withAuthUser(7), &dto.ClientManifestRequest{
		UserSubscribeId: sub.Id,
		SchemaVersion:   1,
	})
	if err != nil {
		t.Fatalf("ClientManifest failed: %v", err)
	}
	if resp.SchemaVersion != 1 {
		t.Fatalf("schema_version = %d, want 1", resp.SchemaVersion)
	}
	if resp.Subscription.Id != sub.Id || resp.Subscription.Name != "Pro Plan" || resp.Subscription.Status != "active" {
		t.Fatalf("subscription = %+v", resp.Subscription)
	}
	if resp.Subscription.TrafficTotal != 5555 {
		t.Fatalf("traffic_total = %d, want 5555 (userSub.Traffic, not plan.Traffic)", resp.Subscription.TrafficTotal)
	}
	if resp.Subscription.Upload != 100 || resp.Subscription.Download != 200 || resp.Subscription.UUID != sub.UUID {
		t.Fatalf("subscription counters/uuid = %+v", resp.Subscription)
	}
	if resp.Subscription.ResetTime <= 0 {
		t.Fatalf("reset_time = %d, want positive unix millis", resp.Subscription.ResetTime)
	}
	if resp.Subscription.ExpireTime != expire.UnixMilli() {
		t.Fatalf("expire_time = %d, want %d", resp.Subscription.ExpireTime, expire.UnixMilli())
	}
	if resp.Routing.DefaultMode != "rule" || resp.Routing.ProbeURL != defaultManifestProbeURL {
		t.Fatalf("routing = %+v, want default rule and probe url", resp.Routing)
	}
	if resp.ControlPlane.ManifestTTLSec != 900 || resp.ControlPlane.BackupDomains == nil {
		t.Fatalf("control_plane = %+v, want ttl=900 and non-nil backup_domains", resp.ControlPlane)
	}
	if len(resp.Nodes) != 1 || resp.Nodes[0].Protocol != "hysteria2" || resp.Nodes[0].TagKey != "node-5-hysteria2-0" {
		t.Fatalf("nodes = %+v, want hysteria->hysteria2 projection", resp.Nodes)
	}
	if len(manifestLimiter.keys) != 1 || manifestLimiter.keys[0] != "7" {
		t.Fatalf("manifest limiter keys = %v, want [7]", manifestLimiter.keys)
	}
	if len(f.limiter.keys) != 0 {
		t.Fatalf("anonymous delivery limiter was touched: %v", f.limiter.keys)
	}
	// Must NOT write to system_logs.
	if rows := f.Logs(t, log.TypeSubscribe); len(rows) != 0 {
		t.Fatalf("ClientManifest wrote %d system_logs rows, want 0", len(rows))
	}
	// Required slices must serialize as [] instead of null.
	raw, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"notices":[]`) || !strings.Contains(string(raw), `"backup_domains":[]`) {
		t.Fatalf("expected non-null empty arrays in JSON: %s", raw)
	}
}

func TestClientManifestOwnershipMissingAndDBErrors(t *testing.T) {
	f := newDeliveryFixture(t)
	f.Plan(t, subscribe.Subscribe{Id: 1, Name: "gold", Nodes: "5"})
	sub := f.active(t, 1) // owned by user 7

	// Missing user in context -> 40005.
	if _, err := f.svc.ClientManifest(context.Background(), &dto.ClientManifestRequest{UserSubscribeId: sub.Id, SchemaVersion: 1}); xerr.CodeOf(err) != xerr.InvalidAccess {
		t.Fatalf("missing user code = %d, want %d", xerr.CodeOf(err), xerr.InvalidAccess)
	}
	// Invalid schema version -> 400.
	if _, err := f.svc.ClientManifest(withAuthUser(7), &dto.ClientManifestRequest{UserSubscribeId: sub.Id, SchemaVersion: 2}); xerr.CodeOf(err) != xerr.InvalidParams {
		t.Fatalf("bad schema code = %d, want %d", xerr.CodeOf(err), xerr.InvalidParams)
	}
	// Cross-user access -> 60002.
	if _, err := f.svc.ClientManifest(withAuthUser(99), &dto.ClientManifestRequest{UserSubscribeId: sub.Id, SchemaVersion: 1}); xerr.CodeOf(err) != xerr.SubscribeNotAvailable {
		t.Fatalf("cross-user code = %d, want %d", xerr.CodeOf(err), xerr.SubscribeNotAvailable)
	}
	// Non-existent subscription -> 60002.
	if _, err := f.svc.ClientManifest(withAuthUser(7), &dto.ClientManifestRequest{UserSubscribeId: 999999, SchemaVersion: 1}); xerr.CodeOf(err) != xerr.SubscribeNotAvailable {
		t.Fatalf("missing sub code = %d, want %d", xerr.CodeOf(err), xerr.SubscribeNotAvailable)
	}

	// Underlying DB errors -> 10001.
	dbErr := errors.New("connection refused")
	t.Run("userSub-db-error", func(t *testing.T) {
		svc := NewService(f.svc.deps)
		svc.deps.UserSubs = &failingUserSubRepo{UserSubscriptionRepo: f.svc.deps.UserSubs, err: dbErr}
		if _, err := svc.ClientManifest(withAuthUser(7), &dto.ClientManifestRequest{UserSubscribeId: sub.Id, SchemaVersion: 1}); xerr.CodeOf(err) != xerr.DatabaseQueryError {
			t.Fatalf("code = %d, want %d", xerr.CodeOf(err), xerr.DatabaseQueryError)
		}
	})
	t.Run("account-db-error", func(t *testing.T) {
		svc := NewService(f.svc.deps)
		svc.deps.Users = &stubAccountStateReader{err: dbErr}
		if _, err := svc.ClientManifest(withAuthUser(7), &dto.ClientManifestRequest{UserSubscribeId: sub.Id, SchemaVersion: 1}); xerr.CodeOf(err) != xerr.DatabaseQueryError {
			t.Fatalf("code = %d, want %d", xerr.CodeOf(err), xerr.DatabaseQueryError)
		}
	})
	t.Run("plan-db-error", func(t *testing.T) {
		svc := NewService(f.svc.deps)
		svc.deps.Plans = &failingPlanRepo{SubscribeRepo: f.svc.deps.Plans, err: dbErr}
		if _, err := svc.ClientManifest(withAuthUser(7), &dto.ClientManifestRequest{UserSubscribeId: sub.Id, SchemaVersion: 1}); xerr.CodeOf(err) != xerr.DatabaseQueryError {
			t.Fatalf("code = %d, want %d", xerr.CodeOf(err), xerr.DatabaseQueryError)
		}
	})
	t.Run("nodes-db-error", func(t *testing.T) {
		svc := NewService(f.svc.deps)
		svc.deps.Nodes = &stubManifestNodeRepo{err: dbErr}
		if _, err := svc.ClientManifest(withAuthUser(7), &dto.ClientManifestRequest{UserSubscribeId: sub.Id, SchemaVersion: 1}); xerr.CodeOf(err) != xerr.DatabaseQueryError {
			t.Fatalf("code = %d, want %d", xerr.CodeOf(err), xerr.DatabaseQueryError)
		}
	})
}

func TestClientManifestAccountStateGates(t *testing.T) {
	f := newDeliveryFixture(t)
	f.Plan(t, subscribe.Subscribe{Id: 1, Name: "gold", Nodes: "5"})
	sub := f.active(t, 1)

	disabled := false
	enabled := true
	cases := []struct {
		name     string
		reader   *stubAccountStateReader
		wantCode uint32
	}{
		{name: "not-found", reader: &stubAccountStateReader{err: gorm.ErrRecordNotFound}, wantCode: xerr.UserNotExist},
		{name: "nil-state", reader: &stubAccountStateReader{state: nil}, wantCode: xerr.UserNotExist},
		{name: "deleted", reader: &stubAccountStateReader{state: &user.AccountState{Id: 7, Enable: &enabled, DeletedAt: gorm.DeletedAt{Time: time.Now(), Valid: true}}}, wantCode: xerr.UserNotExist},
		{name: "disabled", reader: &stubAccountStateReader{state: &user.AccountState{Id: 7, Enable: &disabled}}, wantCode: xerr.UserDisabled},
		{name: "enable-nil", reader: &stubAccountStateReader{state: &user.AccountState{Id: 7, Enable: nil}}, wantCode: xerr.UserDisabled},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := NewService(f.svc.deps)
			svc.deps.Users = tc.reader
			if _, err := svc.ClientManifest(withAuthUser(7), &dto.ClientManifestRequest{UserSubscribeId: sub.Id, SchemaVersion: 1}); xerr.CodeOf(err) != tc.wantCode {
				t.Fatalf("code = %d, want %d", xerr.CodeOf(err), tc.wantCode)
			}
		})
	}
}

func TestClientManifestPlanNilAndUnavailableStatusesHaveNoNoticeServers(t *testing.T) {
	f := newDeliveryFixture(t)
	plan := f.Plan(t, subscribe.Subscribe{Id: 1, Name: "gold", Nodes: "5"})
	future := time.Now().Add(24 * time.Hour)

	cases := []struct {
		name       string
		sub        usersub.Subscribe
		wantStatus string
		wantName   string
		wantExpire int64
	}{
		{
			name:       "deleted-plan-nil-guard",
			sub:        usersub.Subscribe{UserId: 7, SubscribeId: 999, Status: usersub.SubscribeStatusActive, ExpireTime: future, Traffic: 100},
			wantStatus: "stopped",
			wantName:   "",
			wantExpire: future.UnixMilli(),
		},
		{
			name:       "expired",
			sub:        usersub.Subscribe{UserId: 7, SubscribeId: plan.Id, Status: usersub.SubscribeStatusExpired, ExpireTime: time.Now().Add(-time.Hour)},
			wantStatus: "expired",
			wantName:   "gold",
			wantExpire: -1, // checked non-zero
		},
		{
			name:       "traffic-exhausted",
			sub:        usersub.Subscribe{UserId: 7, SubscribeId: plan.Id, Status: usersub.SubscribeStatusActive, ExpireTime: future, Traffic: 100, Upload: 60, Download: 40},
			wantStatus: "traffic_exhausted",
			wantName:   "gold",
			wantExpire: future.UnixMilli(),
		},
		{
			name:       "refunded",
			sub:        usersub.Subscribe{UserId: 7, SubscribeId: plan.Id, Status: usersub.SubscribeStatusDeducted, ExpireTime: future},
			wantStatus: "stopped",
			wantName:   "gold",
			wantExpire: future.UnixMilli(),
		},
		{
			name:       "stopped-no-expiry",
			sub:        usersub.Subscribe{UserId: 7, SubscribeId: plan.Id, Status: usersub.SubscribeStatusStopped, ExpireTime: usersub.NoLimitExpiry()},
			wantStatus: "stopped",
			wantName:   "gold",
			wantExpire: 0,
		},
		{
			name:       "inactive-unknown-status",
			sub:        usersub.Subscribe{UserId: 7, SubscribeId: plan.Id, Status: 99, ExpireTime: future},
			wantStatus: "stopped",
			wantName:   "gold",
			wantExpire: future.UnixMilli(),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f.nodes.calls = 0
			sub := f.Subscription(t, tc.sub)
			resp, err := f.svc.ClientManifest(withAuthUser(7), &dto.ClientManifestRequest{UserSubscribeId: sub.Id, SchemaVersion: 1})
			if err != nil {
				t.Fatalf("ClientManifest error: %v", err)
			}
			if resp.Subscription.Status != tc.wantStatus {
				t.Fatalf("status = %q, want %q", resp.Subscription.Status, tc.wantStatus)
			}
			if resp.Subscription.Name != tc.wantName {
				t.Fatalf("name = %q, want %q", resp.Subscription.Name, tc.wantName)
			}
			if tc.name == "deleted-plan-nil-guard" && resp.Subscription.ResetTime != 0 {
				t.Fatalf("reset_time for nil plan = %d, want 0", resp.Subscription.ResetTime)
			}
			if tc.wantExpire >= 0 && resp.Subscription.ExpireTime != tc.wantExpire {
				t.Fatalf("expire_time = %d, want %d", resp.Subscription.ExpireTime, tc.wantExpire)
			}
			if resp.Nodes == nil || len(resp.Nodes) != 0 {
				t.Fatalf("nodes = %#v, want empty non-nil slice (no notice placeholders)", resp.Nodes)
			}
			if f.nodes.calls != 0 {
				t.Fatalf("nodes repo was called %d times for status %q", f.nodes.calls, tc.wantStatus)
			}
			raw, err := json.Marshal(resp)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(raw), `"nodes":[]`) {
				t.Fatalf("expected nodes:[] in JSON: %s", raw)
			}
		})
	}
}

func TestClientManifestEmptyNodeScopeDoesNotQueryNodes(t *testing.T) {
	f := newDeliveryFixture(t)
	plan := f.Plan(t, subscribe.Subscribe{Id: 10, Name: "EmptyScope", Nodes: "", NodeTags: " , "})
	sub := f.active(t, plan.Id)

	resp, err := f.svc.ClientManifest(withAuthUser(7), &dto.ClientManifestRequest{UserSubscribeId: sub.Id, SchemaVersion: 1})
	if err != nil {
		t.Fatalf("ClientManifest error: %v", err)
	}
	if resp.Subscription.Status != "active" {
		t.Fatalf("status = %q, want active", resp.Subscription.Status)
	}
	if resp.Nodes == nil || len(resp.Nodes) != 0 {
		t.Fatalf("nodes = %#v, want empty non-nil slice", resp.Nodes)
	}
	if f.nodes.calls != 0 {
		t.Fatalf("ListEnabledNodesByScope called %d times on empty scope, want 0", f.nodes.calls)
	}
}

func TestClientManifestStartTimeZeroFallsBackToExpireTime(t *testing.T) {
	f := newDeliveryFixture(t)
	plan := f.Plan(t, subscribe.Subscribe{Id: 11, Name: "Monthly", Nodes: "5", ResetCycle: int64(period.CycleMonthly)})
	expire := time.Now().Add(40 * 24 * time.Hour).Truncate(time.Second)

	// Insert directly with zero StartTime (subtest.Fixture.Subscription fills StartTime if zero).
	sub := &usersub.Subscribe{
		UserId:      7,
		SubscribeId: plan.Id,
		StartTime:   time.Time{},
		ExpireTime:  expire,
		Status:      usersub.SubscribeStatusActive,
		Token:       usersub.NewToken(),
		UUID:        "550e8400-e29b-41d4-a716-446655440099",
	}
	if err := f.DB.Create(sub).Error; err != nil {
		t.Fatal(err)
	}

	resp, err := f.svc.ClientManifest(withAuthUser(7), &dto.ClientManifestRequest{UserSubscribeId: sub.Id, SchemaVersion: 1})
	if err != nil {
		t.Fatalf("ClientManifest error: %v", err)
	}
	wantNext, ok := period.App().NextReset(period.CycleMonthly, expire, timeutil.Now())
	if !ok {
		t.Fatal("expected NextReset ok")
	}
	if resp.Subscription.ResetTime != wantNext.UnixMilli() {
		t.Fatalf("reset_time = %d, want %d (fallback to ExpireTime)", resp.Subscription.ResetTime, wantNext.UnixMilli())
	}
}

func TestClientManifestRateLimitingAndNilLimiter(t *testing.T) {
	f := newDeliveryFixture(t)
	f.Plan(t, subscribe.Subscribe{Id: 1, Name: "gold", Nodes: "5"})
	sub := f.active(t, 1)

	// nil ManifestLimiter admits safely.
	f.svc.deps.ManifestLimiter = nil
	if _, err := f.svc.ClientManifest(withAuthUser(7), &dto.ClientManifestRequest{UserSubscribeId: sub.Id, SchemaVersion: 1}); err != nil {
		t.Fatalf("nil ManifestLimiter failed: %v", err)
	}

	// OverQuota -> TooManyRequests (401) before DB lookup.
	limiter := &fetchLimiter{state: ratelimit.OverQuota}
	f.svc.deps.ManifestLimiter = limiter
	f.accounts.calls = 0
	if _, err := f.svc.ClientManifest(withAuthUser(7), &dto.ClientManifestRequest{UserSubscribeId: sub.Id, SchemaVersion: 1}); xerr.CodeOf(err) != xerr.TooManyRequests {
		t.Fatalf("over quota code = %d, want %d", xerr.CodeOf(err), xerr.TooManyRequests)
	}
	if f.accounts.calls != 0 {
		t.Fatalf("rate-limited request queried accounts %d times", f.accounts.calls)
	}

	// Redis error -> fail-open admits fetch.
	limiter.state, limiter.err = ratelimit.Unknown, errors.New("redis down")
	if _, err := f.svc.ClientManifest(withAuthUser(7), &dto.ClientManifestRequest{UserSubscribeId: sub.Id, SchemaVersion: 1}); err != nil {
		t.Fatalf("limiter error did not fail open: %v", err)
	}
	if len(limiter.keys) != 2 || limiter.keys[0] != "7" || limiter.keys[1] != "7" {
		t.Fatalf("limiter keys = %v, want [7 7]", limiter.keys)
	}
}

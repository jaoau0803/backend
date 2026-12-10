package delivery

import (
	"context"
	"errors"
	"strings"

	"github.com/perfect-panel/server/internal/module/identity/entity/user"
	dto "github.com/perfect-panel/server/internal/module/subscription/contract"
	"github.com/perfect-panel/server/internal/module/subscription/entity/usersub"
	"github.com/perfect-panel/server/internal/module/subscription/internal/period"
	"github.com/perfect-panel/server/internal/module/subscription/internal/render"
	"github.com/perfect-panel/server/pkg/logger"
	"github.com/perfect-panel/server/pkg/timeutil"
	"github.com/perfect-panel/server/pkg/xerr"
	"gorm.io/gorm"
)

const (
	defaultManifestProbeURL = "https://cp.cloudflare.com/generate_204"
	defaultManifestTTLSec   = int64(900)
	defaultManifestMode     = "rule"
)

// ClientManifest builds the versioned node manifest for a signed-in user's
// subscription. Unlike anonymous token delivery, it returns structured
// subscription status without placeholder notice nodes and does not write to
// the subscribe audit log table.
func (s *Service) ClientManifest(ctx context.Context, req *dto.ClientManifestRequest) (*dto.ClientManifestResponse, error) {
	lg := logger.WithContext(ctx)
	u, ok := user.FromContext(ctx)
	if !ok || u == nil {
		return nil, xerr.NewErrCode(xerr.InvalidAccess)
	}
	if req == nil || req.SchemaVersion != 1 || req.UserSubscribeId <= 0 {
		return nil, xerr.Errorf(xerr.InvalidParams, "invalid manifest request")
	}
	if err := s.admitUserManifestFetch(ctx, u.Id); err != nil {
		return nil, err
	}

	cfg := s.deps.config()
	probeURL := strings.TrimSpace(cfg.ProbeURL)
	if probeURL == "" {
		probeURL = defaultManifestProbeURL
	}
	manifestTTLSec := cfg.ManifestTTLSec
	if manifestTTLSec <= 0 {
		manifestTTLSec = defaultManifestTTLSec
	}
	backupDomains := make([]string, 0, len(cfg.BackupDomains))
	for _, domain := range cfg.BackupDomains {
		if trimmed := strings.TrimSpace(domain); trimmed != "" {
			backupDomains = append(backupDomains, trimmed)
		}
	}

	userSub, err := s.deps.UserSubs.FindOneSubscribe(ctx, req.UserSubscribeId)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, xerr.NewErrCode(xerr.SubscribeNotAvailable)
		}
		lg.Errorw("[ClientManifest] Find user subscribe failed",
			logger.Field("error", err.Error()),
			logger.Field("user_subscribe_id", req.UserSubscribeId),
		)
		return nil, xerr.Wrapf(err, xerr.DatabaseQueryError, "find user subscribe %d", req.UserSubscribeId)
	}
	if userSub == nil || userSub.UserId != u.Id {
		return nil, xerr.NewErrCode(xerr.SubscribeNotAvailable)
	}

	userInfo, err := s.deps.Users.FindAccountState(ctx, u.Id)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, xerr.NewErrCode(xerr.UserNotExist)
		}
		lg.Errorw("[ClientManifest] Find account state failed",
			logger.Field("error", err.Error()),
			logger.Field("user_id", u.Id),
		)
		return nil, xerr.Wrapf(err, xerr.DatabaseQueryError, "find account state for user %d", u.Id)
	}
	if userInfo == nil || userInfo.DeletedAt.Valid {
		return nil, xerr.NewErrCode(xerr.UserNotExist)
	}
	if userInfo.Enable == nil || !*userInfo.Enable {
		return nil, xerr.NewErrCode(xerr.UserDisabled)
	}

	plan, err := s.deps.Plans.FindOne(ctx, userSub.SubscribeId)
	if err != nil {
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			lg.Errorw("[ClientManifest] Find subscribe plan failed",
				logger.Field("error", err.Error()),
				logger.Field("subscribe_id", userSub.SubscribeId),
			)
			return nil, xerr.Wrapf(err, xerr.DatabaseQueryError, "find subscribe plan %d", userSub.SubscribeId)
		}
		plan = nil
	}

	now := timeutil.Now()
	var (
		status    string
		name      string
		resetTime int64
	)
	if plan == nil {
		status = "stopped"
		name = ""
		resetTime = 0
	} else {
		name = plan.Name
		switch userSub.AvailabilityAt(now) {
		case usersub.Available:
			status = "active"
		case usersub.Expired:
			status = "expired"
		case usersub.TrafficExhausted:
			status = "traffic_exhausted"
		default:
			// Refunded, Stopped, Inactive.
			status = "stopped"
		}
		base := userSub.StartTime
		if base.IsZero() {
			base = userSub.ExpireTime
		}
		if next, ok := period.App().NextReset(period.Cycle(plan.ResetCycle), base, now); ok {
			resetTime = next.UnixMilli()
		}
	}

	var expireTime int64
	if !usersub.NoExpiry(userSub.ExpireTime) {
		expireTime = userSub.ExpireTime.UnixMilli()
	}

	nodes := make([]dto.ManifestNode, 0)
	notices := make([]string, 0)
	if status == "active" {
		nodeIDs, tags, err := plan.NodeScope()
		if err != nil {
			return nil, xerr.Wrapf(err, xerr.ERROR, "plan nodes: %v", err)
		}
		if len(nodeIDs) > 0 || len(tags) > 0 {
			rawNodes, err := s.deps.Nodes.ListEnabledNodesByScope(ctx, nodeIDs, tags)
			if err != nil {
				lg.Errorw("[ClientManifest] List plan nodes failed",
					logger.Field("error", err.Error()),
					logger.Field("subscribe_id", plan.Id),
				)
				return nil, xerr.Wrapf(err, xerr.DatabaseQueryError, "list nodes of plan %d", plan.Id)
			}
			nodes, notices = render.ProjectManifestNodes(rawNodes, userSub.UUID)
		}
	}

	return &dto.ClientManifestResponse{
		SchemaVersion: 1,
		Subscription: dto.ManifestSubscription{
			Id:           userSub.Id,
			Name:         name,
			Status:       status,
			UUID:         userSub.UUID,
			TrafficTotal: userSub.Traffic,
			Upload:       userSub.Upload,
			Download:     userSub.Download,
			ResetTime:    resetTime,
			ExpireTime:   expireTime,
		},
		Nodes: nodes,
		Routing: dto.ManifestRouting{
			DefaultMode: defaultManifestMode,
			ProbeURL:    probeURL,
		},
		ControlPlane: dto.ManifestControlPlane{
			ManifestTTLSec: manifestTTLSec,
			BackupDomains:  backupDomains,
		},
		Notices: notices,
	}, nil
}

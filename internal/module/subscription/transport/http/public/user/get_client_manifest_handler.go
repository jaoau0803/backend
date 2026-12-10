package user

import (
	"context"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/perfect-panel/server/internal/module/subscription"
	dto "github.com/perfect-panel/server/internal/module/subscription/contract"
	"github.com/perfect-panel/server/internal/transport/http/validation"
	"github.com/perfect-panel/server/pkg/httpx"
)

// GetClientManifestHandler documents GetClientManifest.
//
// @Summary Get client node manifest
// @Tags user
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param request body dto.ClientManifestRequest true "Request parameters"
// @Success 200 {object} httpx.ResponseSuccessBean{data=dto.ClientManifestResponse}
// @Router /v1/public/user/subscribe/manifest [post]
func GetClientManifestHandler(service subscription.Service) app.HandlerFunc {
	return func(c context.Context, ctx *app.RequestContext) {
		var req dto.ClientManifestRequest
		if err := httpx.ShouldBind(ctx, &req); err != nil {
			httpx.ParamErrorResult(ctx, err)
			return
		}
		validateErr := validation.Validate(&req)
		if validateErr != nil {
			httpx.ParamErrorResult(ctx, validateErr)
			return
		}

		resp, err := service.ClientManifest(c, &req)
		httpx.HttpResult(ctx, resp, err)
	}
}

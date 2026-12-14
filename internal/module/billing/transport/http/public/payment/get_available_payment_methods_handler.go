// Package payment holds the HTTP handler listing the payment methods a
// signed-in user can pay with.
package payment

import (
	"context"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/perfect-panel/server/internal/module/billing"
	dto "github.com/perfect-panel/server/internal/module/billing/contract"
	"github.com/perfect-panel/server/pkg/httpx"
)

var _ dto.GetAvailablePaymentMethodsResponse

// GetAvailablePaymentMethodsHandler documents Get available payment methods.
//
// @Summary Get available payment methods
// @Tags user
// @Produce json
// @Security BearerAuth
// @Param scene query string false "Payment scene (e.g. recharge, purchase)"
// @Success 200 {object} httpx.ResponseSuccessBean{data=dto.GetAvailablePaymentMethodsResponse}
// @Router /v1/public/payment/methods [get]
func GetAvailablePaymentMethodsHandler(service billing.Service) app.HandlerFunc {
	return func(c context.Context, ctx *app.RequestContext) {
		scene := string(ctx.QueryArgs().Peek("scene"))
		resp, err := service.GetAvailablePaymentMethods(c, scene)
		httpx.HttpResult(ctx, resp, err)
	}
}

// Package portal holds the HTTP handlers of the guest storefront API: plans,
// payment methods, guest orders, their checkout and status; they adapt
// requests to the billing facade.
package portal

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
// @Param scene query string false "Payment scene (e.g. recharge, purchase)"
// @Success 200 {object} httpx.ResponseSuccessBean{data=dto.GetAvailablePaymentMethodsResponse}
// @Router /v1/public/portal/payment-method [get]
func GetAvailablePaymentMethodsHandler(service billing.Service) app.HandlerFunc {
	return func(c context.Context, ctx *app.RequestContext) {
		scene := string(ctx.QueryArgs().Peek("scene"))
		resp, err := service.GetAvailablePaymentMethods(c, scene)
		httpx.HttpResult(ctx, resp, err)
	}
}

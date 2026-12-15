package portal

import (
	"context"
	"strings"

	dto "github.com/perfect-panel/server/internal/module/billing/contract"
	"github.com/perfect-panel/server/internal/module/billing/entity/payment"
	paymentpkg "github.com/perfect-panel/server/internal/module/billing/internal/payment"
	"github.com/perfect-panel/server/pkg/xerr"
)

// GetAvailablePaymentMethods lists the payment methods enabled for checkout.
// When scene is "recharge", methods that disallow balance top-ups are omitted.
func (s *Service) GetAvailablePaymentMethods(ctx context.Context, scene string) (*dto.GetAvailablePaymentMethodsResponse, error) {
	data, err := s.deps.Payments.FindAvailableMethods(ctx)
	if err != nil {
		return nil, xerr.Wrapf(err, xerr.DatabaseQueryError, "list available payment methods")
	}
	isRecharge := strings.EqualFold(strings.TrimSpace(scene), "recharge")
	resp := &dto.GetAvailablePaymentMethodsResponse{
		List: make([]dto.PaymentMethod, 0, len(data)),
	}
	currency := s.currencyUnit()
	for _, method := range data {
		item := paymentMethodDTO(method, currency)
		if isRecharge && item.DisallowRecharge {
			continue
		}
		resp.List = append(resp.List, item)
	}
	return resp, nil
}

// paymentMethodDTO describes a payment method to a buyer: what it is called
// and what it charges, never its configuration, domain or notify token.
func paymentMethodDTO(method *payment.Payment, currencyUnit string) dto.PaymentMethod {
	if method == nil {
		return dto.PaymentMethod{}
	}
	platform := paymentpkg.ParsePlatform(method.Platform)
	return dto.PaymentMethod{
		Id:               method.Id,
		Name:             method.Name,
		Platform:         method.Platform,
		Description:      method.Description,
		Icon:             method.Icon,
		FeeMode:          method.FeeMode,
		FeePercent:       method.FeePercent,
		FeeAmount:        method.FeeAmount,
		Sort:             method.Sort,
		DisallowRecharge: !paymentpkg.SupportsRecharge(platform),
		MinAmount:        methodMinAmount(method, platform, currencyUnit),
	}
}

func methodMinAmount(method *payment.Payment, platform paymentpkg.Platform, currencyUnit string) int64 {
	if platform != paymentpkg.USDTGateway {
		return 0
	}
	var cfg payment.USDTGatewayConfig
	if err := cfg.Unmarshal([]byte(method.Config)); err == nil && cfg.MinAmount > 0 {
		return cfg.MinAmount
	}
	return payment.DefaultUSDTGatewayMinAmountForCurrency(currencyUnit)
}

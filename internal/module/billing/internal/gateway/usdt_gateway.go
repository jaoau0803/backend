package gateway

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	dto "github.com/perfect-panel/server/internal/module/billing/contract"
	"github.com/perfect-panel/server/internal/module/billing/entity/order"
	paymentEntity "github.com/perfect-panel/server/internal/module/billing/entity/payment"
	"github.com/perfect-panel/server/internal/module/billing/internal/payment"
	"github.com/perfect-panel/server/internal/module/billing/internal/payment/usdtgateway"
	"github.com/perfect-panel/server/internal/module/billing/internal/settle"
	"github.com/perfect-panel/server/pkg/logger"
	"github.com/perfect-panel/server/pkg/xerr"
)

const minUSDTCreateRemainingTTL = 5 * time.Minute

type usdtGateway struct {
	client    *usdtgateway.Client
	paymentID int64
	minAmount int64
	now       func() time.Time
}

func openUSDTGateway(r *Registry, method *paymentEntity.Payment) (Gateway, error) {
	var cfg paymentEntity.USDTGatewayConfig
	if err := cfg.Unmarshal([]byte(method.Config)); err != nil {
		return nil, fmt.Errorf("decode USDTGateway configuration: %w", err)
	}
	cfg.GatewayURL = strings.TrimSpace(cfg.GatewayURL)
	cfg.AppId = strings.TrimSpace(cfg.AppId)
	cfg.SecretKey = strings.TrimSpace(cfg.SecretKey)
	if cfg.MinAmount < 0 {
		return nil, errors.New("min_amount must not be negative")
	}

	var opts []usdtgateway.ClientOption
	if r.httpClient != nil {
		opts = append(opts, usdtgateway.WithHTTPClient(r.httpClient))
	}
	client, err := usdtgateway.NewClient(cfg.GatewayURL, cfg.AppId, cfg.SecretKey, r.allowPrivatePaymentHosts, opts...)
	if err != nil {
		return nil, err
	}
	return &usdtGateway{
		client:    client,
		paymentID: method.Id,
		minAmount: cfg.MinAmount,
		now:       time.Now,
	}, nil
}

func normalizeUSDTGateway(r *Registry, raw []byte) (string, error) {
	var cfg paymentEntity.USDTGatewayConfig
	if err := cfg.Unmarshal(raw); err != nil {
		return "", err
	}
	allowPrivate := r != nil && r.allowPrivatePaymentHosts
	normalizedURL, err := usdtgateway.ValidateGatewayURLWithOptions(cfg.GatewayURL, allowPrivate)
	if err != nil {
		return "", err
	}
	cfg.GatewayURL = normalizedURL
	cfg.AppId = strings.TrimSpace(cfg.AppId)
	cfg.SecretKey = strings.TrimSpace(cfg.SecretKey)
	if cfg.MinAmount < 0 {
		return "", errors.New("min_amount must not be negative")
	}
	if _, err := usdtgateway.NewClient(cfg.GatewayURL, cfg.AppId, cfg.SecretKey, allowPrivate); err != nil {
		return "", err
	}
	content, err := cfg.Marshal()
	return string(content), err
}

func isSupportedUSDTCurrency(currency string) bool {
	switch strings.ToUpper(strings.TrimSpace(currency)) {
	case "USDT", "USD", "CNY":
		return true
	default:
		return false
	}
}

func (g *usdtGateway) Platform() payment.Platform { return payment.USDTGateway }

// ChargeCurrency returns "" so the gateway collects in the site's native
// currency without external FX conversion (USD/USDT map 1:1 on the gateway;
// CNY uses the gateway's fixed CNY/USDT rate).
func (g *usdtGateway) ChargeCurrency() string { return "" }

func (g *usdtGateway) NeedsNotifyURL(o *order.Order) bool { return o.TradeNo == "" }

func (g *usdtGateway) StartPayment(ctx context.Context, c Checkout) (*dto.CheckoutOrderResponse, error) {
	currency := strings.ToUpper(strings.TrimSpace(c.Charge.Currency))
	if !isSupportedUSDTCurrency(currency) {
		return nil, xerr.NewErrCode(xerr.PaymentCurrencyMustBeCNY)
	}
	if c.Order.TradeNo != "" {
		resp, err := g.client.QueryOrder(ctx, usdtgateway.QueryOrderRequest{
			GatewayOrderID:  c.Order.TradeNo,
			MerchantOrderNo: c.Order.OrderNo,
		})
		if err != nil {
			return nil, fmt.Errorf("query USDT gateway order: %w", err)
		}
		return validateUSDTQueryCheckout(resp, c.Order)
	}

	expireAt := c.Order.CreatedAt.Add(payment.PaymentWindow(payment.USDTGateway))
	if expireAt.Sub(g.now()) < minUSDTCreateRemainingTTL {
		return nil, fmt.Errorf("remaining USDT payment window under 5m: %w", usdtgateway.ErrOrderExpireTooSoon)
	}

	var gatewayOrderID, checkoutURL string
	createResp, err := g.client.CreateOrder(ctx, usdtgateway.CreateOrderRequest{
		MerchantOrderNo: c.Order.OrderNo,
		FiatAmountFen:   c.Charge.Amount,
		FiatCurrency:    currency,
		ExpireAt:        expireAt.Unix(),
		NotifyURL:       c.NotifyURL,
		ReturnURL:       c.ReturnURL,
		Lang:            c.Lang,
	})
	if err != nil {
		if errors.Is(err, usdtgateway.ErrAmountBelowMinimum) {
			localMin := g.minAmount
			if localMin <= 0 {
				localMin = paymentEntity.DefaultUSDTGatewayMinAmountForCurrency(currency)
			}
			var apiErr *usdtgateway.APIError
			if errors.As(err, &apiErr) && apiErr.MinFiatFen > localMin {
				logger.WithContext(ctx).Sloww("USDT gateway min_amount drift detected",
					logger.Field("alert_code", "MIN_AMOUNT_DRIFT"),
					logger.Field("payment_id", g.paymentID),
					logger.Field("local_min_amount", localMin),
					logger.Field("gateway_min_fiat_fen", apiErr.MinFiatFen),
					logger.Field("gateway_rate_scaled", apiErr.RateScaled),
				)
			}
			return nil, err
		}
		if isTerminalUSDTCreateError(err) {
			return nil, err
		}
		existing, queryErr := g.client.QueryOrder(ctx, usdtgateway.QueryOrderRequest{
			MerchantOrderNo: c.Order.OrderNo,
		})
		if queryErr != nil {
			return nil, fmt.Errorf("create USDT gateway order: %w", err)
		}
		if _, valErr := validateUSDTQueryCheckout(existing, c.Order); valErr != nil {
			return nil, valErr
		}
		gatewayOrderID = existing.GatewayOrderID
		checkoutURL = existing.CheckoutURL
	} else {
		if createResp.GatewayOrderID == "" || createResp.CheckoutURL == "" {
			return nil, errors.New("usdt gateway create response missing order id or checkout url")
		}
		if createResp.FiatAmountFen != c.Charge.Amount || !strings.EqualFold(createResp.FiatCurrency, currency) {
			return nil, errors.New("usdt gateway create response does not match charge")
		}
		gatewayOrderID = createResp.GatewayOrderID
		checkoutURL = createResp.CheckoutURL
	}

	winner, err := c.Claim(ctx, gatewayOrderID)
	if err != nil {
		return nil, err
	}
	if winner != gatewayOrderID {
		existing, queryErr := g.client.QueryOrder(ctx, usdtgateway.QueryOrderRequest{
			GatewayOrderID:  winner,
			MerchantOrderNo: c.Order.OrderNo,
		})
		if queryErr != nil {
			return nil, fmt.Errorf("query claimed USDT gateway order: %w", queryErr)
		}
		return validateUSDTQueryCheckout(existing, c.Order)
	}
	return &dto.CheckoutOrderResponse{Type: "url", CheckoutUrl: checkoutURL}, nil
}

func isTerminalUSDTCreateError(err error) bool {
	return errors.Is(err, usdtgateway.ErrSuffixPoolExhausted) ||
		errors.Is(err, usdtgateway.ErrScannerLagging) ||
		errors.Is(err, usdtgateway.ErrOrderExpired) ||
		errors.Is(err, usdtgateway.ErrOrderExpireTooSoon) ||
		errors.Is(err, usdtgateway.ErrAmountMismatch) ||
		errors.Is(err, usdtgateway.ErrAppDisabled)
}

func validateUSDTQueryCheckout(resp *usdtgateway.QueryOrderResponse, o *order.Order) (*dto.CheckoutOrderResponse, error) {
	if resp == nil {
		return nil, errors.New("usdt gateway order response is empty")
	}
	if resp.MerchantOrderNo != o.OrderNo {
		return nil, errors.New("usdt gateway order number mismatch")
	}
	if resp.FiatAmountFen != o.PaymentAmount || !strings.EqualFold(resp.FiatCurrency, o.PaymentCurrency) {
		return nil, errors.New("usdt gateway order does not match payment expectation")
	}
	if resp.CheckoutURL == "" {
		return nil, errors.New("usdt gateway order has no checkout URL")
	}
	return &dto.CheckoutOrderResponse{Type: "url", CheckoutUrl: resp.CheckoutURL}, nil
}

func (g *usdtGateway) Reconcile(ctx context.Context, req CloseRequest) (Reconciliation, error) {
	o := req.Order
	if o.PaymentCurrency == "" && o.TradeNo == "" {
		return Reconciliation{RequireStableCheckout: true}, nil
	}

	resp, err := g.client.QueryOrder(ctx, usdtgateway.QueryOrderRequest{
		GatewayOrderID:  o.TradeNo,
		MerchantOrderNo: o.OrderNo,
	})
	if err != nil {
		if errors.Is(err, usdtgateway.ErrOrderNotFound) {
			if o.TradeNo == "" {
				return Reconciliation{RequireStableCheckout: true}, nil
			}
			logger.WithContext(ctx).Errorw("USDT gateway remote order missing for claimed trade",
				logger.Field("alert_code", "RECONCILE_REMOTE_ORDER_MISSING"),
				logger.Field("order_no", o.OrderNo),
				logger.Field("trade_no", o.TradeNo),
				logger.Field("payment_id", g.paymentID),
				logger.Field("order_created_at", o.CreatedAt.Unix()),
				logger.Field("gateway_host", g.client.GatewayHost()),
			)
			if req.ByAdmin {
				return Reconciliation{RequireStableCheckout: true}, nil
			}
			return Reconciliation{}, fmt.Errorf("usdt gateway order %s missing remotely: %w", o.OrderNo, ErrUnconfirmed)
		}
		if req.ByAdmin {
			return Reconciliation{RequireStableCheckout: true}, nil
		}
		return Reconciliation{}, fmt.Errorf("cannot safely expire USDT order %s: %w: %w", o.OrderNo, err, ErrUnconfirmed)
	}

	if resp.MerchantOrderNo != o.OrderNo ||
		(o.TradeNo != "" && resp.GatewayOrderID != o.TradeNo) ||
		resp.FiatAmountFen != o.PaymentAmount ||
		!strings.EqualFold(resp.FiatCurrency, o.PaymentCurrency) {
		if req.ByAdmin {
			return Reconciliation{RequireStableCheckout: true}, nil
		}
		return Reconciliation{}, fmt.Errorf("usdt gateway order %s query does not match payment expectation: %w", o.OrderNo, ErrUnconfirmed)
	}

	switch resp.Status {
	case usdtgateway.OrderStatusPaid:
		return Reconciliation{TradeNo: resp.GatewayOrderID}, nil
	case usdtgateway.OrderStatusExpired:
		return Reconciliation{RequireStableCheckout: true}, nil
	default:
		if req.ByAdmin {
			return Reconciliation{RequireStableCheckout: true}, nil
		}
		return Reconciliation{}, fmt.Errorf("cannot safely expire USDT order %s with status %q: %w", o.OrderNo, resp.Status, ErrUnconfirmed)
	}
}

func (g *usdtGateway) ParseCallback(_ context.Context, n Notification) (*Notice, error) {
	payload, err := g.client.VerifyWebhook(n.Body)
	if err != nil {
		return nil, InvalidCallback(err)
	}
	if payload.MerchantOrderNo == "" || len(payload.MerchantOrderNo) > 255 || strings.TrimSpace(payload.MerchantOrderNo) != payload.MerchantOrderNo {
		return nil, InvalidCallback(errors.New("invalid order number"))
	}
	if err := settle.ValidateTradeNo(payload.GatewayOrderID); err != nil {
		return nil, InvalidCallback(err)
	}
	currency := strings.ToUpper(strings.TrimSpace(payload.FiatCurrency))
	if !isSupportedUSDTCurrency(currency) {
		return nil, InvalidCallback(errors.New("invalid callback currency"))
	}
	if payload.FiatAmountFen <= 0 {
		return nil, InvalidCallback(errors.New("invalid callback amount"))
	}
	if payload.Status != usdtgateway.OrderStatusPaid {
		return nil, InvalidCallback(fmt.Errorf("unexpected webhook status %q", payload.Status))
	}

	return &Notice{
		OrderNo:  payload.MerchantOrderNo,
		TradeNo:  payload.GatewayOrderID,
		Amount:   payload.FiatAmountFen,
		Currency: currency,
		Paid:     true,
		Status:   payload.Status,
		Fields: []logger.LogField{
			logger.Field("tx_hash", payload.TxHash),
			logger.Field("usdt_amount_micro", payload.ExpectedUSDTMicro),
		},
	}, nil
}

func (g *usdtGateway) CheckOrder(o *order.Order, notice *Notice) error {
	if o.TradeNo != "" && o.TradeNo != notice.TradeNo {
		return errors.New("order trade number mismatch")
	}
	return nil
}

// ConfirmPayment is an intentional HMAC no-op: ParseCallback already verified
// the action-bound HMAC envelope, avoiding a reverse callback deadlock during
// usdt-gateway graceful shutdown. Active reconciliation still queries the
// gateway via Reconcile.
func (g *usdtGateway) ConfirmPayment(_ context.Context, _ *order.Order, _ *Notice) error {
	return nil
}

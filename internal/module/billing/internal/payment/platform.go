// Package payment holds what every payment gateway protocol shares: the
// supported platforms and their names, and the money conversions between
// the minor units orders count and the decimal amounts gateways exchange.
package payment

import (
	"time"

	"github.com/perfect-panel/server/internal/infra/integration"
	orderentity "github.com/perfect-panel/server/internal/module/billing/entity/order"
)

type Platform int

const (
	Stripe Platform = iota
	AlipayF2F
	EPay
	Balance
	Cryptomus
	USDTGateway
	UNSUPPORTED Platform = -1
)

var platformNames = map[string]Platform{
	"Stripe":       Stripe,
	"AlipayF2F":    AlipayF2F,
	"EPay":         EPay,
	"balance":      Balance,
	"Cryptomus":    Cryptomus,
	"usdt_gateway": USDTGateway,
	"unsupported":  UNSUPPORTED,
}

func (p Platform) String() string {
	for k, v := range platformNames {
		if v == p {
			return k
		}
	}
	return "unsupported"
}

func ParsePlatform(s string) Platform {
	if p, ok := platformNames[s]; ok {
		return p
	}
	return UNSUPPORTED
}

// SupportsRecharge reports whether a platform may be used for account balance
// top-ups (TypeRecharge). Balance and USDTGateway are disallowed.
func SupportsRecharge(p Platform) bool {
	return p != Balance && p != USDTGateway && p != UNSUPPORTED
}

// PaymentWindow returns how long a pending order waits for payment on platform.
func PaymentWindow(p Platform) time.Duration {
	if p == USDTGateway {
		return 30 * time.Minute
	}
	return orderentity.PaymentWindow
}

// SupportedPlatformNames lists every platform that may be exposed for a new
// checkout. Keep this separate from GetSupportedPlatforms because balance is
// an internal checkout method rather than an administrator-configurable
// gateway.
func SupportedPlatformNames() []string {
	return []string{Stripe.String(), AlipayF2F.String(), EPay.String(), Balance.String(), Cryptomus.String(), USDTGateway.String()}
}

func GetSupportedPlatforms() []integration.Info {
	return []integration.Info{
		{
			Platform:    Stripe.String(),
			PlatformURL: "https://stripe.com",
			PlatformFieldDescription: map[string]string{
				"public_key":     "Publishable key",
				"secret_key":     "Secret key",
				"webhook_secret": "Webhook secret",
				"payment":        "Payment Method, only supported card/alipay/wechat_pay",
			},
		},
		{
			Platform:    AlipayF2F.String(),
			PlatformURL: "https://alipay.com",
			PlatformFieldDescription: map[string]string{
				"app_id":       "App ID",
				"private_key":  "Private Key",
				"public_key":   "Public Key",
				"invoice_name": "Invoice Name",
				"sandbox":      "Sandbox Mode",
			},
		},
		{
			Platform:    EPay.String(),
			PlatformURL: "",
			PlatformFieldDescription: map[string]string{
				"pid":           "Merchant ID",
				"url":           "Gateway URL",
				"key":           "V1 merchant key",
				"type":          "Payment type (empty for page cashier)",
				"version":       "Protocol: v1 (default) or v2",
				"checkout_mode": "Checkout: page (default) or api",
				"private_key":   "V2 merchant RSA private key",
				"public_key":    "V2 platform RSA public key",
			},
		},
		{
			Platform:    Cryptomus.String(),
			PlatformURL: "https://cryptomus.com",
			PlatformFieldDescription: map[string]string{
				"merchant_id": "Merchant UUID",
				"api_key":     "Payment API Key",
			},
		},
		{
			Platform:    USDTGateway.String(),
			PlatformURL: "",
			PlatformFieldDescription: map[string]string{
				"gateway_url": "USDT Gateway URL (https://..., or http://... when AllowPrivatePaymentHosts is enabled)",
				"app_id":      "App ID",
				"secret_key":  "Secret Key",
				"min_amount":  "Minimum order amount in minor units (optional; default 100 for USD/USDT, 700 for CNY)",
			},
		},
	}
}

package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/perfect-panel/server/internal/module/billing/entity/order"
	paymentEntity "github.com/perfect-panel/server/internal/module/billing/entity/payment"
	"github.com/perfect-panel/server/internal/module/billing/internal/payment"
	"github.com/perfect-panel/server/internal/module/billing/internal/payment/usdtgateway"
	"github.com/perfect-panel/server/pkg/xerr"
)

func newTestUSDTGateway(t *testing.T, handler http.HandlerFunc, now time.Time) *usdtGateway {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)

	reg := NewRegistry(WithHTTPClient(srv.Client()), WithAllowPrivatePaymentHosts(true))
	cfgJSON, err := json.Marshal(map[string]any{
		"gateway_url": srv.URL,
		"app_id":      "ppanel_prod",
		"secret_key":  "secret-123",
		"min_amount":  700,
	})
	if err != nil {
		t.Fatal(err)
	}
	gw, err := reg.Open(&paymentEntity.Payment{
		Id:       9,
		Platform: payment.USDTGateway.String(),
		Config:   string(cfgJSON),
	})
	if err != nil {
		t.Fatalf("Open USDTGateway: %v", err)
	}
	ug := gw.(*usdtGateway)
	ug.now = func() time.Time { return now }
	ug.client, err = usdtgateway.NewClient(srv.URL, "ppanel_prod", "secret-123", true,
		usdtgateway.WithHTTPClient(srv.Client()),
		usdtgateway.WithNow(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return ug
}

func TestUSDTGatewayNormalizeAndOpen(t *testing.T) {
	reg := NewRegistry()
	norm, err := reg.NormalizeConfig("usdt_gateway", map[string]any{
		"gateway_url": "https://pay.example.com/",
		"app_id":      "app_1",
		"secret_key":  "sec_1",
		"min_amount":  "850",
	})
	if err != nil {
		t.Fatalf("NormalizeConfig failed: %v", err)
	}
	var cfg paymentEntity.USDTGatewayConfig
	if err := cfg.Unmarshal([]byte(norm)); err != nil {
		t.Fatalf("Unmarshal normalized config: %v", err)
	}
	if cfg.GatewayURL != "https://pay.example.com" || cfg.MinAmount != 850 {
		t.Fatalf("unexpected normalized config: %+v", cfg)
	}

	if _, err := reg.NormalizeConfig("usdt_gateway", map[string]any{
		"gateway_url": "https://pay.example.com",
		"app_id":      "app_1",
		"secret_key":  "sec_1",
		"min_amount":  -10,
	}); err == nil {
		t.Fatal("expected negative min_amount to fail")
	}

	if _, err := reg.NormalizeConfig("usdt_gateway", map[string]any{
		"gateway_url": "https://pay.example.com",
		"app_id":      "app_1",
		"secret_key":  "sec_1",
		"min_amount":  "not-a-number",
	}); err == nil {
		t.Fatal("expected invalid min_amount string to fail")
	}

	if _, err := reg.NormalizeConfig("usdt_gateway", map[string]any{
		"gateway_url": "http://usdt-gateway:8090",
		"app_id":      "app_1",
		"secret_key":  "sec_1",
	}); err == nil {
		t.Fatal("expected http gateway_url to fail without AllowPrivatePaymentHosts")
	}

	privateReg := NewRegistry(WithAllowPrivatePaymentHosts(true))
	privateNorm, err := privateReg.NormalizeConfig("usdt_gateway", map[string]any{
		"gateway_url": "http://usdt-gateway:8090/",
		"app_id":      "app_1",
		"secret_key":  "sec_1",
	})
	if err != nil {
		t.Fatalf("expected private http NormalizeConfig to succeed: %v", err)
	}
	if err := cfg.Unmarshal([]byte(privateNorm)); err != nil {
		t.Fatalf("Unmarshal private normalized config: %v", err)
	}
	if cfg.GatewayURL != "http://usdt-gateway:8090" {
		t.Fatalf("unexpected private gateway_url: %q", cfg.GatewayURL)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	if _, err := privateReg.Open(&paymentEntity.Payment{
		Id:       10,
		Platform: payment.USDTGateway.String(),
		Config:   `{"gateway_url":"` + srv.URL + `","app_id":"app_1","secret_key":"sec_1"}`,
	}); err != nil {
		t.Fatalf("expected privateReg.Open(%s) to succeed: %v", srv.URL, err)
	}
}

func TestUSDTGatewayStartPaymentFlows(t *testing.T) {
	now := time.Unix(1797168000, 0)

	t.Run("fresh order create and claim", func(t *testing.T) {
		ug := newTestUSDTGateway(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/v1/orders/create" {
				t.Fatalf("unexpected path %s", r.URL.Path)
			}
			body, _ := io.ReadAll(r.Body)
			var req usdtgateway.CreateOrderRequest
			if _, err := usdtgateway.Verify(body, usdtgateway.ActionOrderCreate, "ppanel_prod", "secret-123", now, &req); err != nil {
				t.Fatalf("verify create: %v", err)
			}
			if req.Lang != "en-US" || req.FiatCurrency != "CNY" {
				t.Fatalf("unexpected create req: %+v", req)
			}
			_ = json.NewEncoder(w).Encode(usdtgateway.CreateOrderResponse{
				GatewayOrderID: "gw_100",
				Status:         usdtgateway.OrderStatusPending,
				FiatAmountFen:  1000,
				FiatCurrency:   "CNY",
				CheckoutURL:    "https://pay.example.com/pay/tok100",
			})
		}, now)

		if ug.Platform() != payment.USDTGateway || ug.ChargeCurrency() != "" {
			t.Fatalf("unexpected metadata: platform=%v chargeCurrency=%q", ug.Platform(), ug.ChargeCurrency())
		}
		o := &order.Order{OrderNo: "ORD-100", CreatedAt: now, PaymentAmount: 1000, PaymentCurrency: "CNY"}
		if !ug.NeedsNotifyURL(o) {
			t.Fatal("expected NeedsNotifyURL=true when TradeNo empty")
		}
		var claimed string
		resp, err := ug.StartPayment(context.Background(), Checkout{
			Order:     o,
			Charge:    Charge{Amount: 1000, Currency: "CNY"},
			NotifyURL: "https://panel.example.com/v1/notify/usdt_gateway/tok",
			ReturnURL: "https://panel.example.com/order",
			Lang:      "en-US",
			Claim: func(_ context.Context, tradeNo string) (string, error) {
				claimed = tradeNo
				return tradeNo, nil
			},
		})
		if err != nil {
			t.Fatalf("StartPayment failed: %v", err)
		}
		if claimed != "gw_100" || resp.Type != "url" || resp.CheckoutUrl != "https://pay.example.com/pay/tok100" {
			t.Fatalf("unexpected result: claimed=%q resp=%+v", claimed, resp)
		}
	})

	t.Run("unsupported currency rejected", func(t *testing.T) {
		ug := newTestUSDTGateway(t, func(w http.ResponseWriter, _ *http.Request) {
			t.Fatal("gateway should not be called for unsupported currency")
		}, now)
		_, err := ug.StartPayment(context.Background(), Checkout{
			Order:  &order.Order{OrderNo: "ORD-EUR", CreatedAt: now},
			Charge: Charge{Amount: 1000, Currency: "EUR"},
		})
		if xerr.CodeOf(err) != xerr.PaymentCurrencyMustBeCNY {
			t.Fatalf("expected PaymentCurrencyMustBeCNY, got %v", err)
		}
	})

	for _, directCur := range []string{"USDT", "USD"} {
		directCur := directCur
		t.Run("direct 1:1 "+directCur+" start and callback", func(t *testing.T) {
			ug := newTestUSDTGateway(t, func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				var req usdtgateway.CreateOrderRequest
				if _, err := usdtgateway.Verify(body, usdtgateway.ActionOrderCreate, "ppanel_prod", "secret-123", now, &req); err != nil {
					t.Fatalf("verify create: %v", err)
				}
				if req.FiatCurrency != directCur || req.FiatAmountFen != 1250 {
					t.Fatalf("unexpected create req: %+v", req)
				}
				_ = json.NewEncoder(w).Encode(usdtgateway.CreateOrderResponse{
					GatewayOrderID: "gw_" + directCur,
					Status:         usdtgateway.OrderStatusPending,
					FiatAmountFen:  1250,
					FiatCurrency:   directCur,
					CheckoutURL:    "https://pay.example.com/pay/" + directCur,
				})
			}, now)

			o := &order.Order{OrderNo: "ORD-" + directCur, CreatedAt: now, PaymentAmount: 1250, PaymentCurrency: directCur}
			resp, err := ug.StartPayment(context.Background(), Checkout{
				Order:     o,
				Charge:    Charge{Amount: 1250, Currency: directCur},
				NotifyURL: "https://panel.example.com/v1/notify/usdt_gateway/tok",
				Claim:     func(_ context.Context, tradeNo string) (string, error) { return tradeNo, nil },
			})
			if err != nil || resp.CheckoutUrl != "https://pay.example.com/pay/"+directCur {
				t.Fatalf("StartPayment(%s) failed: (%+v, %v)", directCur, resp, err)
			}

			env, err := usdtgateway.Sign(usdtgateway.ActionWebhookOrderPaid, "ppanel_prod", "secret-123", usdtgateway.WebhookOrderPaidPayload{
				EventID:         "evt_" + directCur,
				GatewayOrderID:  "gw_" + directCur,
				MerchantOrderNo: o.OrderNo,
				Status:          usdtgateway.OrderStatusPaid,
				FiatAmountFen:   1250,
				FiatCurrency:    directCur,
				TxHash:          "tx_" + directCur,
				PaidAt:          now.Unix(),
			}, now, "")
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(env)
			notice, err := ug.ParseCallback(context.Background(), Notification{Body: raw})
			if err != nil || !notice.Paid || notice.Amount != 1250 || notice.Currency != directCur {
				t.Fatalf("ParseCallback(%s) = (%+v, %v)", directCur, notice, err)
			}
		})
	}

	t.Run("existing tradeNo recovers via query", func(t *testing.T) {
		ug := newTestUSDTGateway(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/v1/orders/query" {
				t.Fatalf("expected query path, got %s", r.URL.Path)
			}
			_ = json.NewEncoder(w).Encode(usdtgateway.QueryOrderResponse{
				GatewayOrderID:  "gw_200",
				MerchantOrderNo: "ORD-200",
				Status:          usdtgateway.OrderStatusPending,
				FiatAmountFen:   1000,
				FiatCurrency:    "CNY",
				CheckoutURL:     "https://pay.example.com/pay/tok200",
			})
		}, now)

		o := &order.Order{OrderNo: "ORD-200", TradeNo: "gw_200", CreatedAt: now.Add(-28 * time.Minute), PaymentAmount: 1000, PaymentCurrency: "CNY"}
		if ug.NeedsNotifyURL(o) {
			t.Fatal("expected NeedsNotifyURL=false when TradeNo set")
		}
		resp, err := ug.StartPayment(context.Background(), Checkout{
			Order:  o,
			Charge: Charge{Amount: 1000, Currency: "CNY"},
		})
		if err != nil || resp.CheckoutUrl != "https://pay.example.com/pay/tok200" {
			t.Fatalf("expected recovery checkout url, got %+v, %v", resp, err)
		}
	})

	t.Run("remaining TTL under 5m rejected", func(t *testing.T) {
		ug := newTestUSDTGateway(t, func(w http.ResponseWriter, _ *http.Request) {
			t.Fatal("should not call create when <5m remains")
		}, now)
		_, err := ug.StartPayment(context.Background(), Checkout{
			Order:  &order.Order{OrderNo: "ORD-SOON", CreatedAt: now.Add(-26 * time.Minute)},
			Charge: Charge{Amount: 1000, Currency: "CNY"},
		})
		if !errors.Is(err, usdtgateway.ErrOrderExpireTooSoon) {
			t.Fatalf("expected ErrOrderExpireTooSoon, got %v", err)
		}
	})

	t.Run("amount below minimum drift and claim race recovery", func(t *testing.T) {
		ug := newTestUSDTGateway(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"code":"AMOUNT_BELOW_MINIMUM","message":"too small","min_fiat_fen":750,"rate_scaled":75000}`))
		}, now)
		_, err := ug.StartPayment(context.Background(), Checkout{
			Order:  &order.Order{OrderNo: "ORD-MIN", CreatedAt: now},
			Charge: Charge{Amount: 720, Currency: "CNY"},
		})
		if !errors.Is(err, usdtgateway.ErrAmountBelowMinimum) {
			t.Fatalf("expected ErrAmountBelowMinimum, got %v", err)
		}

		ugRace := newTestUSDTGateway(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v1/orders/create" {
				_ = json.NewEncoder(w).Encode(usdtgateway.CreateOrderResponse{
					GatewayOrderID: "gw_loser",
					FiatAmountFen:  1000,
					FiatCurrency:   "CNY",
					CheckoutURL:    "https://pay.example.com/pay/loser",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(usdtgateway.QueryOrderResponse{
				GatewayOrderID:  "gw_winner",
				MerchantOrderNo: "ORD-RACE",
				Status:          usdtgateway.OrderStatusPending,
				FiatAmountFen:   1000,
				FiatCurrency:    "CNY",
				CheckoutURL:     "https://pay.example.com/pay/winner",
			})
		}, now)
		resp, err := ugRace.StartPayment(context.Background(), Checkout{
			Order:  &order.Order{OrderNo: "ORD-RACE", CreatedAt: now, PaymentAmount: 1000, PaymentCurrency: "CNY"},
			Charge: Charge{Amount: 1000, Currency: "CNY"},
			Claim:  func(_ context.Context, _ string) (string, error) { return "gw_winner", nil },
		})
		if err != nil || resp.CheckoutUrl != "https://pay.example.com/pay/winner" {
			t.Fatalf("expected winner url, got %+v, %v", resp, err)
		}
	})
}

func TestUSDTGatewayWebhookAndConfirm(t *testing.T) {
	now := time.Unix(1797168000, 0)
	ug := newTestUSDTGateway(t, func(w http.ResponseWriter, _ *http.Request) {
		t.Fatal("ConfirmPayment must be a no-op and never call gateway")
	}, now)

	env, err := usdtgateway.Sign(usdtgateway.ActionWebhookOrderPaid, "ppanel_prod", "secret-123", usdtgateway.WebhookOrderPaidPayload{
		EventID:           "evt_1",
		GatewayOrderID:    "gw_123",
		MerchantOrderNo:   "ORD-123",
		Status:            usdtgateway.OrderStatusPaid,
		FiatAmountFen:     1000,
		FiatCurrency:      "CNY",
		ExpectedUSDTMicro: 1480000,
		ReceivingAddress:  "TAddr",
		TxHash:            "tx_999",
		PaidAt:            now.Unix(),
	}, now, "")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(env)

	notice, err := ug.ParseCallback(context.Background(), Notification{Body: raw})
	if err != nil {
		t.Fatalf("ParseCallback failed: %v", err)
	}
	if !notice.Paid || notice.OrderNo != "ORD-123" || notice.TradeNo != "gw_123" || notice.Amount != 1000 || notice.Currency != "CNY" {
		t.Fatalf("unexpected notice: %+v", notice)
	}

	if err := ug.CheckOrder(&order.Order{OrderNo: "ORD-123", TradeNo: "gw_123"}, notice); err != nil {
		t.Fatalf("CheckOrder matched tradeNo failed: %v", err)
	}
	if err := ug.CheckOrder(&order.Order{OrderNo: "ORD-123", TradeNo: "gw_other"}, notice); err == nil {
		t.Fatal("expected CheckOrder mismatch error")
	}
	if err := ug.ConfirmPayment(context.Background(), &order.Order{OrderNo: "ORD-123"}, notice); err != nil {
		t.Fatalf("ConfirmPayment no-op failed: %v", err)
	}

	if _, err := ug.ParseCallback(context.Background(), Notification{Body: []byte(`{"bad":true}`)}); !errors.Is(err, ErrInvalidCallback) {
		t.Fatalf("expected ErrInvalidCallback, got %v", err)
	}
}

func TestUSDTGatewayReconcileMatrix(t *testing.T) {
	now := time.Unix(1797168000, 0)
	baseOrder := func(tradeNo string) *order.Order {
		return &order.Order{
			OrderNo:         "ORD-REC",
			TradeNo:         tradeNo,
			PaymentAmount:   1000,
			PaymentCurrency: "CNY",
			CreatedAt:       now.Add(-31 * time.Minute),
		}
	}

	t.Run("remote PAID settles even when ByAdmin", func(t *testing.T) {
		ug := newTestUSDTGateway(t, func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(usdtgateway.QueryOrderResponse{
				GatewayOrderID:  "gw_1",
				MerchantOrderNo: "ORD-REC",
				Status:          usdtgateway.OrderStatusPaid,
				FiatAmountFen:   1000,
				FiatCurrency:    "CNY",
			})
		}, now)
		rec, err := ug.Reconcile(context.Background(), CloseRequest{Order: baseOrder("gw_1"), Explicit: true, ByAdmin: true})
		if err != nil || rec.TradeNo != "gw_1" {
			t.Fatalf("expected settle with gw_1, got (%+v, %v)", rec, err)
		}
	})

	t.Run("remote EXPIRED allows close", func(t *testing.T) {
		ug := newTestUSDTGateway(t, func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(usdtgateway.QueryOrderResponse{
				GatewayOrderID:  "gw_1",
				MerchantOrderNo: "ORD-REC",
				Status:          usdtgateway.OrderStatusExpired,
				FiatAmountFen:   1000,
				FiatCurrency:    "CNY",
			})
		}, now)
		rec, err := ug.Reconcile(context.Background(), CloseRequest{Order: baseOrder("gw_1")})
		if err != nil || !rec.RequireStableCheckout || rec.TradeNo != "" {
			t.Fatalf("expected RequireStableCheckout close, got (%+v, %v)", rec, err)
		}
	})

	t.Run("remote PENDING rejects user Explicit but allows ByAdmin", func(t *testing.T) {
		ug := newTestUSDTGateway(t, func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(usdtgateway.QueryOrderResponse{
				GatewayOrderID:  "gw_1",
				MerchantOrderNo: "ORD-REC",
				Status:          usdtgateway.OrderStatusPending,
				FiatAmountFen:   1000,
				FiatCurrency:    "CNY",
			})
		}, now)
		if _, err := ug.Reconcile(context.Background(), CloseRequest{Order: baseOrder("gw_1"), Explicit: true, ByAdmin: false}); !errors.Is(err, ErrUnconfirmed) {
			t.Fatalf("expected ErrUnconfirmed for user cancel on PENDING, got %v", err)
		}
		rec, err := ug.Reconcile(context.Background(), CloseRequest{Order: baseOrder("gw_1"), Explicit: true, ByAdmin: true})
		if err != nil || !rec.RequireStableCheckout {
			t.Fatalf("expected ByAdmin override close, got (%+v, %v)", rec, err)
		}
	})

	t.Run("remote 404 with empty TradeNo allows close with RequireStableCheckout", func(t *testing.T) {
		ug := newTestUSDTGateway(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"code":"ORDER_NOT_FOUND","message":"missing"}`))
		}, now)
		rec, err := ug.Reconcile(context.Background(), CloseRequest{Order: baseOrder("")})
		if err != nil || !rec.RequireStableCheckout {
			t.Fatalf("expected RequireStableCheckout close for empty TradeNo + 404, got (%+v, %v)", rec, err)
		}
	})

	t.Run("remote 404 with claimed TradeNo returns ErrUnconfirmed unless ByAdmin", func(t *testing.T) {
		ug := newTestUSDTGateway(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"code":"ORDER_NOT_FOUND","message":"missing"}`))
		}, now)
		if _, err := ug.Reconcile(context.Background(), CloseRequest{Order: baseOrder("gw_missing")}); !errors.Is(err, ErrUnconfirmed) {
			t.Fatalf("expected ErrUnconfirmed for claimed TradeNo + 404, got %v", err)
		}
		rec, err := ug.Reconcile(context.Background(), CloseRequest{Order: baseOrder("gw_missing"), Explicit: true, ByAdmin: true})
		if err != nil || !rec.RequireStableCheckout {
			t.Fatalf("expected ByAdmin override on missing remote order, got (%+v, %v)", rec, err)
		}
	})

	t.Run("network error and mismatch honor ByAdmin", func(t *testing.T) {
		ugErr := newTestUSDTGateway(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}, now)
		if _, err := ugErr.Reconcile(context.Background(), CloseRequest{Order: baseOrder("gw_1")}); !errors.Is(err, ErrUnconfirmed) {
			t.Fatalf("expected ErrUnconfirmed on 500, got %v", err)
		}
		if rec, err := ugErr.Reconcile(context.Background(), CloseRequest{Order: baseOrder("gw_1"), ByAdmin: true}); err != nil || !rec.RequireStableCheckout {
			t.Fatalf("expected ByAdmin override on 500, got (%+v, %v)", rec, err)
		}

		ugMismatch := newTestUSDTGateway(t, func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(usdtgateway.QueryOrderResponse{
				GatewayOrderID:  "gw_1",
				MerchantOrderNo: "OTHER",
				Status:          usdtgateway.OrderStatusPaid,
				FiatAmountFen:   1000,
				FiatCurrency:    "CNY",
			})
		}, now)
		if _, err := ugMismatch.Reconcile(context.Background(), CloseRequest{Order: baseOrder("gw_1")}); !errors.Is(err, ErrUnconfirmed) {
			t.Fatalf("expected ErrUnconfirmed on mismatch, got %v", err)
		}
		if rec, err := ugMismatch.Reconcile(context.Background(), CloseRequest{Order: baseOrder("gw_1"), ByAdmin: true}); err != nil || !rec.RequireStableCheckout {
			t.Fatalf("expected ByAdmin override on mismatch, got (%+v, %v)", rec, err)
		}
	})
}

func TestUSDTGatewayErrorAndRecoveryBranches(t *testing.T) {
	now := time.Unix(1797168000, 0)

	t.Run("terminal create error SUFFIX_POOL_EXHAUSTED does not fallback query", func(t *testing.T) {
		ug := newTestUSDTGateway(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/v1/orders/create" {
				t.Fatalf("unexpected fallback call to %s", r.URL.Path)
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"code":"SUFFIX_POOL_EXHAUSTED","message":"busy"}`))
		}, now)
		_, err := ug.StartPayment(context.Background(), Checkout{
			Order:  &order.Order{OrderNo: "ORD-BUSY", CreatedAt: now},
			Charge: Charge{Amount: 1000, Currency: "CNY"},
		})
		if !errors.Is(err, usdtgateway.ErrSuffixPoolExhausted) {
			t.Fatalf("expected ErrSuffixPoolExhausted, got %v", err)
		}
	})

	t.Run("transient create error recovers existing order via query", func(t *testing.T) {
		ug := newTestUSDTGateway(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v1/orders/create" {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			_ = json.NewEncoder(w).Encode(usdtgateway.QueryOrderResponse{
				GatewayOrderID:  "gw_rec",
				MerchantOrderNo: "ORD-REC2",
				Status:          usdtgateway.OrderStatusPending,
				FiatAmountFen:   1000,
				FiatCurrency:    "CNY",
				CheckoutURL:     "https://pay.example.com/pay/rec",
			})
		}, now)
		resp, err := ug.StartPayment(context.Background(), Checkout{
			Order:  &order.Order{OrderNo: "ORD-REC2", CreatedAt: now, PaymentAmount: 1000, PaymentCurrency: "CNY"},
			Charge: Charge{Amount: 1000, Currency: "CNY"},
			Claim:  func(_ context.Context, tradeNo string) (string, error) { return tradeNo, nil },
		})
		if err != nil || resp.CheckoutUrl != "https://pay.example.com/pay/rec" {
			t.Fatalf("expected recovered url, got (%+v, %v)", resp, err)
		}
	})

	t.Run("validateUSDTQueryCheckout error branches", func(t *testing.T) {
		o := &order.Order{OrderNo: "ORD-1", PaymentAmount: 1000, PaymentCurrency: "CNY"}
		if _, err := validateUSDTQueryCheckout(nil, o); err == nil {
			t.Fatal("expected error for nil resp")
		}
		if _, err := validateUSDTQueryCheckout(&usdtgateway.QueryOrderResponse{MerchantOrderNo: "BAD"}, o); err == nil {
			t.Fatal("expected error for order mismatch")
		}
		if _, err := validateUSDTQueryCheckout(&usdtgateway.QueryOrderResponse{MerchantOrderNo: "ORD-1", FiatAmountFen: 999, FiatCurrency: "CNY"}, o); err == nil {
			t.Fatal("expected error for amount mismatch")
		}
		if _, err := validateUSDTQueryCheckout(&usdtgateway.QueryOrderResponse{MerchantOrderNo: "ORD-1", FiatAmountFen: 1000, FiatCurrency: "CNY"}, o); err == nil {
			t.Fatal("expected error for empty checkout url")
		}
	})

	t.Run("ParseCallback rejects malformed payload fields", func(t *testing.T) {
		ug := newTestUSDTGateway(t, func(w http.ResponseWriter, _ *http.Request) {}, now)
		badPayloads := []usdtgateway.WebhookOrderPaidPayload{
			{GatewayOrderID: "gw_1", MerchantOrderNo: "", Status: usdtgateway.OrderStatusPaid, FiatAmountFen: 1000, FiatCurrency: "CNY"},
			{GatewayOrderID: "", MerchantOrderNo: "ORD-1", Status: usdtgateway.OrderStatusPaid, FiatAmountFen: 1000, FiatCurrency: "CNY"},
			{GatewayOrderID: "gw_1", MerchantOrderNo: "ORD-1", Status: usdtgateway.OrderStatusPaid, FiatAmountFen: 1000, FiatCurrency: "EUR"},
			{GatewayOrderID: "gw_1", MerchantOrderNo: "ORD-1", Status: usdtgateway.OrderStatusPaid, FiatAmountFen: 0, FiatCurrency: "CNY"},
			{GatewayOrderID: "gw_1", MerchantOrderNo: "ORD-1", Status: usdtgateway.OrderStatusPending, FiatAmountFen: 1000, FiatCurrency: "CNY"},
		}
		for i, p := range badPayloads {
			env, err := usdtgateway.Sign(usdtgateway.ActionWebhookOrderPaid, "ppanel_prod", "secret-123", p, now, "")
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(env)
			if _, err := ug.ParseCallback(context.Background(), Notification{Body: raw}); !errors.Is(err, ErrInvalidCallback) {
				t.Fatalf("case %d: expected ErrInvalidCallback, got %v", i, err)
			}
		}
	})
}

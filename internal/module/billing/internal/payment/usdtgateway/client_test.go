package usdtgateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestValidateGatewayURL(t *testing.T) {
	valid, err := ValidateGatewayURL(" https://pay.example.com/ ")
	if err != nil || valid != "https://pay.example.com" {
		t.Fatalf("unexpected result: %q, %v", valid, err)
	}
	for _, bad := range []string{
		"",
		"http://pay.example.com",
		"https://user:pass@pay.example.com",
		"https://",
		"://bad",
	} {
		if _, err := ValidateGatewayURL(bad); err == nil {
			t.Errorf("expected ValidateGatewayURL(%q) to fail", bad)
		}
	}

	if got, err := ValidateGatewayURLWithOptions(" http://usdt-gateway:8090/ ", true); err != nil || got != "http://usdt-gateway:8090" {
		t.Fatalf("expected private http URL to succeed, got %q, %v", got, err)
	}
	if _, err := ValidateGatewayURLWithOptions("http://usdt-gateway:8090", false); err == nil {
		t.Fatal("expected http URL to fail when allowPrivateHosts=false")
	}
	for _, bad := range []string{"ftp://usdt-gateway:8090", "http://user:pass@usdt-gateway:8090", "http://"} {
		if _, err := ValidateGatewayURLWithOptions(bad, true); err == nil {
			t.Errorf("expected ValidateGatewayURLWithOptions(%q, true) to fail", bad)
		}
	}
}

func TestClientCreateQueryAndWebhook(t *testing.T) {
	now := time.Unix(1797168000, 0)
	const appID = "ppanel_prod"
	const secret = "s3cr3t-key"

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		switch r.URL.Path {
		case "/api/v1/orders/create":
			var req CreateOrderRequest
			if _, err := Verify(body, ActionOrderCreate, appID, secret, now, &req); err != nil {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(CreateOrderResponse{
				GatewayOrderID:    "gw_123",
				Status:            OrderStatusPending,
				FiatAmountFen:     req.FiatAmountFen,
				FiatCurrency:      "CNY",
				RateScaled:        68000,
				BaseUSDTCents:     148,
				SuffixOffsetCents: 0,
				ExpectedUSDTMicro: 1480000,
				ReceivingAddress:  "TTestAddress1234567890123456789012",
				ExpireAt:          req.ExpireAt,
				CheckoutURL:       "https://pay.example.com/pay/tok123",
			})
		case "/api/v1/orders/query":
			var req QueryOrderRequest
			if _, err := Verify(body, ActionOrderQuery, appID, secret, now, &req); err != nil {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(QueryOrderResponse{
				GatewayOrderID:    "gw_123",
				MerchantOrderNo:   req.MerchantOrderNo,
				Status:            OrderStatusPaid,
				FiatAmountFen:     1000,
				FiatCurrency:      "CNY",
				ExpectedUSDTMicro: 1480000,
				CheckoutURL:       "https://pay.example.com/pay/tok123",
				MatchedTxHash:     "0xabc",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := NewClient(srv.URL, appID, secret, true, WithHTTPClient(srv.Client()), WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	if client.GatewayHost() == "" {
		t.Fatal("expected non-empty GatewayHost")
	}

	createResp, err := client.CreateOrder(context.Background(), CreateOrderRequest{
		MerchantOrderNo: "ORD-1",
		FiatAmountFen:   1000,
		FiatCurrency:    "CNY",
		ExpireAt:        now.Add(30 * time.Minute).Unix(),
		NotifyURL:       "https://panel.example.com/notify",
	})
	if err != nil {
		t.Fatalf("CreateOrder failed: %v", err)
	}
	if createResp.GatewayOrderID != "gw_123" || createResp.CheckoutURL != "https://pay.example.com/pay/tok123" {
		t.Fatalf("unexpected createResp: %+v", createResp)
	}

	queryResp, err := client.QueryOrder(context.Background(), QueryOrderRequest{MerchantOrderNo: "ORD-1"})
	if err != nil {
		t.Fatalf("QueryOrder failed: %v", err)
	}
	if queryResp.Status != OrderStatusPaid || queryResp.MatchedTxHash != "0xabc" {
		t.Fatalf("unexpected queryResp: %+v", queryResp)
	}

	env, err := Sign(ActionWebhookOrderPaid, appID, secret, WebhookOrderPaidPayload{
		EventID:           "evt_1",
		GatewayOrderID:    "gw_123",
		MerchantOrderNo:   "ORD-1",
		Status:            OrderStatusPaid,
		FiatAmountFen:     1000,
		FiatCurrency:      "CNY",
		ExpectedUSDTMicro: 1480000,
		ReceivingAddress:  "TTestAddress",
		TxHash:            "tx_hash_1",
		PaidAt:            now.Unix(),
	}, now, "")
	if err != nil {
		t.Fatalf("Sign webhook: %v", err)
	}
	rawHook, _ := json.Marshal(env)
	hookPayload, err := client.VerifyWebhook(rawHook)
	if err != nil {
		t.Fatalf("VerifyWebhook failed: %v", err)
	}
	if hookPayload.TxHash != "tx_hash_1" || hookPayload.FiatAmountFen != 1000 {
		t.Fatalf("unexpected hookPayload: %+v", hookPayload)
	}
}

func TestClientErrorMapping(t *testing.T) {
	now := time.Unix(1797168000, 0)
	cases := []struct {
		name     string
		status   int
		body     string
		sentinel error
		minFiat  int64
		rate     int64
	}{
		{"suffix_pool", 503, `{"code":"SUFFIX_POOL_EXHAUSTED","message":"busy"}`, ErrSuffixPoolExhausted, 0, 0},
		{"scanner_lagging", 503, `{"code":"SCANNER_LAGGING","message":"lagging"}`, ErrScannerLagging, 0, 0},
		{"below_min", 422, `{"code":"AMOUNT_BELOW_MINIMUM","message":"too small","min_fiat_fen":720,"rate_scaled":72000}`, ErrAmountBelowMinimum, 720, 72000},
		{"expired", 409, `{"code":"ORDER_EXPIRED","message":"expired"}`, ErrOrderExpired, 0, 0},
		{"expire_too_soon", 422, `{"code":"ORDER_EXPIRE_TOO_SOON","message":"soon"}`, ErrOrderExpireTooSoon, 0, 0},
		{"amount_mismatch", 409, `{"code":"AMOUNT_MISMATCH","message":"mismatch"}`, ErrAmountMismatch, 0, 0},
		{"app_disabled", 403, `{"code":"APP_DISABLED","message":"disabled"}`, ErrAppDisabled, 0, 0},
		{"not_found_code", 404, `{"code":"ORDER_NOT_FOUND","message":"missing"}`, ErrOrderNotFound, 0, 0},
		{"not_found_plain", 404, `not found`, ErrOrderNotFound, 0, 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			c, err := NewClient(srv.URL, "app_1", "sec", true, WithHTTPClient(srv.Client()), WithNow(func() time.Time { return now }))
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			_, err = c.CreateOrder(context.Background(), CreateOrderRequest{MerchantOrderNo: "O1", FiatAmountFen: 100, FiatCurrency: "CNY"})
			if !errors.Is(err, tc.sentinel) {
				t.Fatalf("expected %v, got %v", tc.sentinel, err)
			}
			var apiErr *APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("expected *APIError, got %T", err)
			}
			if apiErr.MinFiatFen != tc.minFiat || apiErr.RateScaled != tc.rate {
				t.Fatalf("unexpected drift metadata: %+v", apiErr)
			}
		})
	}
}

func TestClientRejectsRedirectAndBadConfig(t *testing.T) {
	if _, err := NewClient("http://plain.example.com", "app_1", "sec", false); err == nil {
		t.Fatal("expected error for http URL when allowPrivateHosts is false")
	}
	if _, err := NewClient("ftp://plain.example.com", "app_1", "sec", true); err == nil {
		t.Fatal("expected error for non-http(s) URL")
	}
	if _, err := NewClient("http://usdt-gateway:8090", "app_1", "sec", true); err != nil {
		t.Fatalf("expected private http URL to succeed when allowPrivateHosts is true: %v", err)
	}
	if _, err := NewClient("https://pay.example.com", "bad|app", "sec", true); err == nil {
		t.Fatal("expected error for bad app_id")
	}
	if _, err := NewClient("https://pay.example.com", "app_1", "  ", true); err == nil {
		t.Fatal("expected error for empty secret")
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://other.example.com", http.StatusFound)
	}))
	defer srv.Close()
	hc := srv.Client()
	hc.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	c, err := NewClient(srv.URL, "app_1", "sec", true, WithHTTPClient(hc))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := c.QueryOrder(context.Background(), QueryOrderRequest{MerchantOrderNo: "O1"}); err == nil {
		t.Fatal("expected error on 302 redirect")
	}
}

package usdtgateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	OrderStatusPending = "PENDING"
	OrderStatusPaid    = "PAID"
	OrderStatusExpired = "EXPIRED"

	maxResponseBytes = 64 * 1024
)

var (
	ErrSuffixPoolExhausted = errors.New("usdtgateway: suffix pool exhausted")
	ErrScannerLagging      = errors.New("usdtgateway: scanner lagging")
	ErrAmountBelowMinimum  = errors.New("usdtgateway: amount below minimum")
	ErrOrderExpired        = errors.New("usdtgateway: order expired")
	ErrOrderExpireTooSoon  = errors.New("usdtgateway: order expire_at too soon")
	ErrAmountMismatch      = errors.New("usdtgateway: amount mismatch")
	ErrAppDisabled         = errors.New("usdtgateway: app disabled")
	ErrOrderNotFound       = errors.New("usdtgateway: order not found")
)

// APIError captures a structured non-2xx error returned by usdt-gateway.
type APIError struct {
	StatusCode int
	Code       string
	Message    string
	MinFiatFen int64
	RateScaled int64
	Sentinel   error
}

func (e *APIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("usdtgateway HTTP %d %s: %s", e.StatusCode, e.Code, e.Message)
	}
	return fmt.Sprintf("usdtgateway HTTP %d: %s", e.StatusCode, e.Message)
}

func (e *APIError) Unwrap() error {
	return e.Sentinel
}

type errorBody struct {
	Code       string `json:"code"`
	Message    string `json:"message"`
	MinFiatFen int64  `json:"min_fiat_fen,omitempty"`
	RateScaled int64  `json:"rate_scaled,omitempty"`
}

// CreateOrderRequest is the payload inside ActionOrderCreate.
type CreateOrderRequest struct {
	MerchantOrderNo string `json:"merchant_order_no"`
	FiatAmountFen   int64  `json:"fiat_amount_fen"`
	FiatCurrency    string `json:"fiat_currency"`
	ExpireAt        int64  `json:"expire_at"`
	NotifyURL       string `json:"notify_url"`
	ReturnURL       string `json:"return_url,omitempty"`
	Lang            string `json:"lang,omitempty"`
}

// CreateOrderResponse is returned by POST /api/v1/orders/create.
type CreateOrderResponse struct {
	GatewayOrderID    string `json:"gateway_order_id"`
	Status            string `json:"status"`
	FiatAmountFen     int64  `json:"fiat_amount_fen"`
	FiatCurrency      string `json:"fiat_currency"`
	RateScaled        int64  `json:"rate_scaled"`
	BaseUSDTCents     int64  `json:"base_usdt_cents"`
	SuffixOffsetCents int64  `json:"suffix_offset_cents"`
	ExpectedUSDTMicro int64  `json:"expected_usdt_micro"`
	ReceivingAddress  string `json:"receiving_address"`
	ExpireAt          int64  `json:"expire_at"`
	CheckoutURL       string `json:"checkout_url"`
}

// QueryOrderRequest is the payload inside ActionOrderQuery.
type QueryOrderRequest struct {
	MerchantOrderNo string `json:"merchant_order_no,omitempty"`
	GatewayOrderID  string `json:"gateway_order_id,omitempty"`
}

// QueryOrderResponse is returned by POST /api/v1/orders/query.
type QueryOrderResponse struct {
	GatewayOrderID    string `json:"gateway_order_id"`
	MerchantOrderNo   string `json:"merchant_order_no"`
	Status            string `json:"status"`
	FiatAmountFen     int64  `json:"fiat_amount_fen"`
	FiatCurrency      string `json:"fiat_currency"`
	ExpectedUSDTMicro int64  `json:"expected_usdt_micro"`
	ReceivingAddress  string `json:"receiving_address"`
	ExpireAt          int64  `json:"expire_at"`
	CheckoutURL       string `json:"checkout_url"`
	MatchedTxHash     string `json:"matched_tx_hash,omitempty"`
}

// WebhookOrderPaidPayload is the decoded payload of ActionWebhookOrderPaid.
type WebhookOrderPaidPayload struct {
	EventID           string `json:"event_id"`
	GatewayOrderID    string `json:"gateway_order_id"`
	MerchantOrderNo   string `json:"merchant_order_no"`
	Status            string `json:"status"`
	FiatAmountFen     int64  `json:"fiat_amount_fen"`
	FiatCurrency      string `json:"fiat_currency"`
	ExpectedUSDTMicro int64  `json:"expected_usdt_micro"`
	ReceivingAddress  string `json:"receiving_address"`
	TxHash            string `json:"tx_hash"`
	PaidAt            int64  `json:"paid_at"`
}

// ClientOption customizes a Client.
type ClientOption func(*Client)

// WithHTTPClient overrides the default SSRF-guarded HTTP client.
func WithHTTPClient(hc *http.Client) ClientOption {
	return func(c *Client) {
		if hc != nil {
			c.httpClient = hc
		}
	}
}

// WithNow overrides the clock used for signing and webhook verification.
func WithNow(fn func() time.Time) ClientOption {
	return func(c *Client) {
		if fn != nil {
			c.now = fn
		}
	}
}

// Client communicates with a standalone usdt-gateway instance.
type Client struct {
	baseURL    string
	appID      string
	secretKey  string
	httpClient *http.Client
	now        func() time.Time
}

// ValidateGatewayURL verifies that rawURL is an https:// URL without userinfo
// and returns it with trailing slashes trimmed.
func ValidateGatewayURL(rawURL string) (string, error) {
	return ValidateGatewayURLWithOptions(rawURL, false)
}

// ValidateGatewayURLWithOptions verifies that rawURL has no userinfo, allows
// https:// (or http:// when allowPrivateHosts is true), and returns it with
// trailing slashes trimmed.
func ValidateGatewayURLWithOptions(rawURL string, allowPrivateHosts bool) (string, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", errors.New("usdtgateway: gateway_url is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("usdtgateway: invalid gateway_url: %w", err)
	}
	schemeOK := strings.EqualFold(u.Scheme, "https") || (allowPrivateHosts && strings.EqualFold(u.Scheme, "http"))
	if !schemeOK || u.Host == "" {
		if allowPrivateHosts {
			return "", errors.New("usdtgateway: gateway_url must be a valid http:// or https:// URL")
		}
		return "", errors.New("usdtgateway: gateway_url must be a valid https:// URL")
	}
	if u.User != nil {
		return "", errors.New("usdtgateway: gateway_url must not contain userinfo")
	}
	return strings.TrimRight(trimmed, "/"), nil
}

// NewClient constructs a Client for usdt-gateway.
func NewClient(baseURL, appID, secretKey string, allowPrivateHosts bool, opts ...ClientOption) (*Client, error) {
	normalizedURL, err := ValidateGatewayURLWithOptions(baseURL, allowPrivateHosts)
	if err != nil {
		return nil, err
	}
	if !identifierRe.MatchString(appID) {
		return nil, errors.New("usdtgateway: invalid app_id")
	}
	if strings.TrimSpace(secretKey) == "" {
		return nil, errors.New("usdtgateway: secret_key is required")
	}
	c := &Client{
		baseURL:    normalizedURL,
		appID:      appID,
		secretKey:  secretKey,
		httpClient: NewHTTPClient(allowPrivateHosts, 15*time.Second),
		now:        time.Now,
	}
	for _, opt := range opts {
		opt(c)
	}
	return c, nil
}

// GatewayHost returns the host portion of the configured gateway URL for
// structured alert logging.
func (c *Client) GatewayHost() string {
	u, err := url.Parse(c.baseURL)
	if err != nil {
		return ""
	}
	return u.Host
}

// CreateOrder calls POST /api/v1/orders/create with an ActionOrderCreate envelope.
func (c *Client) CreateOrder(ctx context.Context, req CreateOrderRequest) (*CreateOrderResponse, error) {
	var resp CreateOrderResponse
	if err := c.postEnvelope(ctx, "/api/v1/orders/create", ActionOrderCreate, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// QueryOrder calls POST /api/v1/orders/query with an ActionOrderQuery envelope.
func (c *Client) QueryOrder(ctx context.Context, req QueryOrderRequest) (*QueryOrderResponse, error) {
	var resp QueryOrderResponse
	if err := c.postEnvelope(ctx, "/api/v1/orders/query", ActionOrderQuery, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// VerifyWebhook verifies a WEBHOOK_ORDER_PAID request body and decodes its payload.
func (c *Client) VerifyWebhook(rawBody []byte) (*WebhookOrderPaidPayload, error) {
	var payload WebhookOrderPaidPayload
	if _, err := Verify(rawBody, ActionWebhookOrderPaid, c.appID, c.secretKey, c.now(), &payload); err != nil {
		return nil, err
	}
	return &payload, nil
}

func (c *Client) postEnvelope(ctx context.Context, path, action string, payload any, out any) error {
	env, err := Sign(action, c.appID, c.secretKey, payload, c.now(), "")
	if err != nil {
		return err
	}
	bodyBytes, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("usdtgateway: marshal envelope: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(bodyBytes))
	if err != nil {
		return fmt.Errorf("usdtgateway: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req) //nolint:gosec // G107/G704: URL validated by ValidateGatewayURL and guarded by SSRF DialContext
	if err != nil {
		return fmt.Errorf("usdtgateway: request %s failed: %w", path, err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("usdtgateway: read response %s: %w", path, err)
	}
	if len(respBytes) > maxResponseBytes {
		return fmt.Errorf("usdtgateway: response %s exceeds %d bytes", path, maxResponseBytes)
	}

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return fmt.Errorf("usdtgateway: unexpected redirect HTTP %d on %s", resp.StatusCode, path)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return parseAPIError(resp.StatusCode, respBytes)
	}
	if err := json.Unmarshal(respBytes, out); err != nil {
		return fmt.Errorf("usdtgateway: decode response %s: %w", path, err)
	}
	return nil
}

func parseAPIError(statusCode int, body []byte) error {
	var eb errorBody
	_ = json.Unmarshal(body, &eb)
	msg := eb.Message
	if msg == "" {
		msg = strings.TrimSpace(string(body))
	}
	return &APIError{
		StatusCode: statusCode,
		Code:       eb.Code,
		Message:    msg,
		MinFiatFen: eb.MinFiatFen,
		RateScaled: eb.RateScaled,
		Sentinel:   mapErrorCode(statusCode, eb.Code),
	}
}

func mapErrorCode(statusCode int, code string) error {
	switch code {
	case "SUFFIX_POOL_EXHAUSTED":
		return ErrSuffixPoolExhausted
	case "SCANNER_LAGGING":
		return ErrScannerLagging
	case "AMOUNT_BELOW_MINIMUM":
		return ErrAmountBelowMinimum
	case "ORDER_EXPIRED":
		return ErrOrderExpired
	case "ORDER_EXPIRE_TOO_SOON":
		return ErrOrderExpireTooSoon
	case "AMOUNT_MISMATCH":
		return ErrAmountMismatch
	case "APP_DISABLED":
		return ErrAppDisabled
	case "ORDER_NOT_FOUND":
		return ErrOrderNotFound
	default:
		if statusCode == http.StatusNotFound {
			return ErrOrderNotFound
		}
		return nil
	}
}

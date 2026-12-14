package usdtgateway

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	ActionOrderCreate      = "ORDER_CREATE"
	ActionOrderQuery       = "ORDER_QUERY"
	ActionWebhookOrderPaid = "WEBHOOK_ORDER_PAID"

	MaxEnvelopeBytes     = 64 * 1024
	TimestampSkewSeconds = 300
)

var (
	ErrInvalidEnvelope  = errors.New("usdtgateway: invalid envelope")
	ErrInvalidSignature = errors.New("usdtgateway: invalid signature")
	ErrTimestampSkew    = errors.New("usdtgateway: timestamp outside allowed window")

	identifierRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

// Envelope is the action-bound Base64URL HMAC-SHA256 wire container shared by
// /api/v1/orders/create, /api/v1/orders/query, and WEBHOOK_ORDER_PAID.
type Envelope struct {
	AppID      string `json:"app_id"`
	Timestamp  int64  `json:"timestamp"`
	Nonce      string `json:"nonce"`
	PayloadB64 string `json:"payload_b64"`
	Signature  string `json:"signature"`
}

// Sign marshals payload to JSON, encodes it as Base64URL, and produces an
// action-bound HMAC-SHA256 Envelope.
func Sign(action, appID, secretKey string, payload any, now time.Time, nonce string) (Envelope, error) {
	if action == "" || secretKey == "" {
		return Envelope{}, fmt.Errorf("%w: action and secret key are required", ErrInvalidEnvelope)
	}
	if !identifierRe.MatchString(appID) {
		return Envelope{}, fmt.Errorf("%w: invalid app_id", ErrInvalidEnvelope)
	}
	if nonce == "" {
		var err error
		nonce, err = generateNonce()
		if err != nil {
			return Envelope{}, fmt.Errorf("%w: generate nonce: %w", ErrInvalidEnvelope, err)
		}
	} else if !identifierRe.MatchString(nonce) {
		return Envelope{}, fmt.Errorf("%w: invalid nonce", ErrInvalidEnvelope)
	}

	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return Envelope{}, fmt.Errorf("%w: marshal payload: %w", ErrInvalidEnvelope, err)
	}

	payloadB64 := base64.RawURLEncoding.EncodeToString(rawPayload)
	ts := now.Unix()
	sig := computeSignature(action, appID, ts, nonce, payloadB64, secretKey)

	return Envelope{
		AppID:      appID,
		Timestamp:  ts,
		Nonce:      nonce,
		PayloadB64: payloadB64,
		Signature:  sig,
	}, nil
}

// Verify validates an incoming Envelope's size, fields, timestamp window, and
// action-bound HMAC signature BEFORE decoding payload_b64 into dst with
// DisallowUnknownFields.
func Verify(rawBody []byte, expectedAction, expectedAppID, secretKey string, now time.Time, dst any) (Envelope, error) {
	if len(rawBody) == 0 || len(rawBody) > MaxEnvelopeBytes {
		return Envelope{}, fmt.Errorf("%w: body size %d out of range", ErrInvalidEnvelope, len(rawBody))
	}
	if expectedAction == "" || secretKey == "" {
		return Envelope{}, fmt.Errorf("%w: expected action and secret key are required", ErrInvalidEnvelope)
	}

	var env Envelope
	if err := decodeStrictJSON(rawBody, &env); err != nil {
		return Envelope{}, fmt.Errorf("%w: %w", ErrInvalidEnvelope, err)
	}
	if !identifierRe.MatchString(env.AppID) || !identifierRe.MatchString(env.Nonce) {
		return Envelope{}, fmt.Errorf("%w: invalid app_id or nonce format", ErrInvalidEnvelope)
	}
	if expectedAppID != "" && env.AppID != expectedAppID {
		return Envelope{}, fmt.Errorf("%w: app_id mismatch", ErrInvalidSignature)
	}
	if env.PayloadB64 == "" || env.Signature == "" {
		return Envelope{}, fmt.Errorf("%w: empty payload or signature", ErrInvalidEnvelope)
	}

	skew := now.Unix() - env.Timestamp
	if skew < 0 {
		skew = -skew
	}
	if skew > TimestampSkewSeconds {
		return Envelope{}, fmt.Errorf("%w: skew=%ds", ErrTimestampSkew, skew)
	}

	expectedSig := computeSignature(expectedAction, env.AppID, env.Timestamp, env.Nonce, env.PayloadB64, secretKey)
	if !hmac.Equal([]byte(env.Signature), []byte(expectedSig)) {
		return Envelope{}, ErrInvalidSignature
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(env.PayloadB64, "="))
	if err != nil {
		return Envelope{}, fmt.Errorf("%w: decode payload_b64: %w", ErrInvalidEnvelope, err)
	}
	if dst != nil {
		if err := decodeStrictJSON(payloadBytes, dst); err != nil {
			return Envelope{}, fmt.Errorf("%w: decode payload: %w", ErrInvalidEnvelope, err)
		}
	}
	return env, nil
}

func computeSignature(action, appID string, timestamp int64, nonce, payloadB64, secretKey string) string {
	signingInput := action + "|" + appID + "|" + strconv.FormatInt(timestamp, 10) + "|" + nonce + "|" + payloadB64
	mac := hmac.New(sha256.New, []byte(secretKey))
	_, _ = mac.Write([]byte(signingInput))
	return hex.EncodeToString(mac.Sum(nil))
}

func generateNonce() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

func decodeStrictJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

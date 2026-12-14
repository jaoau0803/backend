package usdtgateway

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestEnvelopeSignAndVerify(t *testing.T) {
	now := time.Unix(1797168000, 0)
	payload := CreateOrderRequest{
		MerchantOrderNo: "ORD-001",
		FiatAmountFen:   1000,
		FiatCurrency:    "CNY",
		ExpireAt:        1797169800,
		NotifyURL:       "https://panel.example.com/v1/notify/usdt_gateway/tok",
		Lang:            "zh-CN",
	}

	env, err := Sign(ActionOrderCreate, "ppanel_prod", "super-secret", payload, now, "")
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	if env.AppID != "ppanel_prod" || env.Timestamp != now.Unix() || len(env.Nonce) != 32 || len(env.Signature) != 64 {
		t.Fatalf("unexpected envelope: %+v", env)
	}

	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}

	var decoded CreateOrderRequest
	gotEnv, err := Verify(raw, ActionOrderCreate, "ppanel_prod", "super-secret", now.Add(299*time.Second), &decoded)
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if gotEnv.Nonce != env.Nonce {
		t.Fatalf("nonce mismatch: got %q want %q", gotEnv.Nonce, env.Nonce)
	}
	if decoded.MerchantOrderNo != "ORD-001" || decoded.FiatAmountFen != 1000 {
		t.Fatalf("unexpected decoded payload: %+v", decoded)
	}
}

func TestEnvelopeVerifyRejectsErrors(t *testing.T) {
	now := time.Unix(1797168000, 0)
	payload := map[string]string{"merchant_order_no": "ORD-1"}
	env, err := Sign(ActionWebhookOrderPaid, "app_1", "secret-1", payload, now, "fixednonce_1")
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	raw, _ := json.Marshal(env)

	t.Run("wrong action blocks cross-endpoint replay", func(t *testing.T) {
		var dst map[string]string
		_, err := Verify(raw, ActionOrderCreate, "app_1", "secret-1", now, &dst)
		if !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("expected ErrInvalidSignature, got %v", err)
		}
	})

	t.Run("wrong secret", func(t *testing.T) {
		_, err := Verify(raw, ActionWebhookOrderPaid, "app_1", "wrong-secret", now, nil)
		if !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("expected ErrInvalidSignature, got %v", err)
		}
	})

	t.Run("wrong app_id", func(t *testing.T) {
		_, err := Verify(raw, ActionWebhookOrderPaid, "other_app", "secret-1", now, nil)
		if !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("expected ErrInvalidSignature, got %v", err)
		}
	})

	t.Run("timestamp skew past and future", func(t *testing.T) {
		if _, err := Verify(raw, ActionWebhookOrderPaid, "app_1", "secret-1", now.Add(301*time.Second), nil); !errors.Is(err, ErrTimestampSkew) {
			t.Fatalf("expected ErrTimestampSkew (+301s), got %v", err)
		}
		if _, err := Verify(raw, ActionWebhookOrderPaid, "app_1", "secret-1", now.Add(-301*time.Second), nil); !errors.Is(err, ErrTimestampSkew) {
			t.Fatalf("expected ErrTimestampSkew (-301s), got %v", err)
		}
	})

	t.Run("empty or oversized body", func(t *testing.T) {
		if _, err := Verify(nil, ActionWebhookOrderPaid, "app_1", "secret-1", now, nil); !errors.Is(err, ErrInvalidEnvelope) {
			t.Fatalf("expected ErrInvalidEnvelope for empty body, got %v", err)
		}
		big := make([]byte, MaxEnvelopeBytes+1)
		if _, err := Verify(big, ActionWebhookOrderPaid, "app_1", "secret-1", now, nil); !errors.Is(err, ErrInvalidEnvelope) {
			t.Fatalf("expected ErrInvalidEnvelope for oversized body, got %v", err)
		}
	})

	t.Run("unknown envelope field", func(t *testing.T) {
		bad := `{"app_id":"app_1","timestamp":1797168000,"nonce":"n1","payload_b64":"e30","signature":"aa","extra":1}`
		if _, err := Verify([]byte(bad), ActionWebhookOrderPaid, "app_1", "secret-1", now, nil); !errors.Is(err, ErrInvalidEnvelope) {
			t.Fatalf("expected ErrInvalidEnvelope, got %v", err)
		}
	})

	t.Run("invalid app_id or nonce with pipe delimiter", func(t *testing.T) {
		if _, err := Sign(ActionOrderCreate, "bad|app", "sec", payload, now, "n1"); !errors.Is(err, ErrInvalidEnvelope) {
			t.Fatalf("expected ErrInvalidEnvelope for bad app_id, got %v", err)
		}
		if _, err := Sign(ActionOrderCreate, "good_app", "sec", payload, now, "bad|nonce"); !errors.Is(err, ErrInvalidEnvelope) {
			t.Fatalf("expected ErrInvalidEnvelope for bad nonce, got %v", err)
		}
		if _, err := Sign("", "good_app", "sec", payload, now, "n1"); !errors.Is(err, ErrInvalidEnvelope) {
			t.Fatalf("expected ErrInvalidEnvelope for empty action, got %v", err)
		}
	})

	t.Run("unknown payload field rejected after signature check", func(t *testing.T) {
		envUnknown, err := Sign(ActionOrderQuery, "app_1", "secret-1", map[string]any{"unknown_field": 1}, now, "n2")
		if err != nil {
			t.Fatalf("Sign failed: %v", err)
		}
		rawUnknown, _ := json.Marshal(envUnknown)
		var dst QueryOrderRequest
		if _, err := Verify(rawUnknown, ActionOrderQuery, "app_1", "secret-1", now, &dst); !errors.Is(err, ErrInvalidEnvelope) {
			t.Fatalf("expected ErrInvalidEnvelope for unknown payload field, got %v", err)
		}
	})

	t.Run("padded base64url accepted", func(t *testing.T) {
		rawPayload := []byte(`{"merchant_order_no":"A"}`)
		padded := base64.URLEncoding.EncodeToString(rawPayload)
		if !strings.HasSuffix(padded, "=") {
			t.Fatalf("expected padded base64url, got %q", padded)
		}
		sig := computeSignature(ActionOrderQuery, "app_1", now.Unix(), "n3", padded, "secret-1")
		rawPadded, _ := json.Marshal(Envelope{
			AppID:      "app_1",
			Timestamp:  now.Unix(),
			Nonce:      "n3",
			PayloadB64: padded,
			Signature:  sig,
		})
		var dst QueryOrderRequest
		if _, err := Verify(rawPadded, ActionOrderQuery, "app_1", "secret-1", now, &dst); err != nil {
			t.Fatalf("expected padded base64url to verify, got %v", err)
		}
		if dst.MerchantOrderNo != "A" {
			t.Fatalf("unexpected dst: %+v", dst)
		}
	})
}

package deviceauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestEnvelopeAuthenticatesOperationAndTimestamp(t *testing.T) {
	const secret = "test-key"
	data, timestamp, err := Encrypt([]byte(`{"identifier":"device"}`), secret)
	if err != nil {
		t.Fatal(err)
	}
	e := Envelope{Data: data, Time: timestamp, Sign: Sign(secret, "POST", "/login", "body", data, timestamp)}
	nanos, _ := strconv.ParseInt(timestamp, 16, 64)
	now := time.Unix(0, nanos)
	if plain, err := e.Open(secret, "POST", "/login", "body", now); err != nil || plain != `{"identifier":"device"}` {
		t.Fatalf("valid envelope: %q, %v", plain, err)
	}
	for _, tc := range []struct {
		name, key, method, path, scope string
		now                            time.Time
	}{
		{"wrong key", "wrong", "POST", "/login", "body", now},
		{"wrong method", secret, "GET", "/login", "body", now},
		{"wrong path", secret, "POST", "/register", "body", now},
		{"wrong scope", secret, "POST", "/login", "query", now},
		{"expired", secret, "POST", "/login", "body", now.Add(MaxAge + time.Nanosecond)},
		{"future", secret, "POST", "/login", "body", now.Add(-FutureSkew - time.Nanosecond)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := e.Open(tc.key, tc.method, tc.path, tc.scope, tc.now); err == nil {
				t.Fatal("accepted invalid envelope")
			}
		})
	}
	for _, bad := range []Envelope{
		{Data: data, Time: timestamp},
		{Data: data, Time: timestamp, Sign: strings.Repeat("x", 64)},
		{Data: data + "tampered", Time: timestamp, Sign: e.Sign},
		{Data: data, Time: "0" + timestamp, Sign: e.Sign},
		{Data: data, Time: "invalid", Sign: e.Sign},
	} {
		if _, err := bad.Open(secret, "POST", "/login", "body", now); err == nil {
			t.Fatal("accepted tampered envelope")
		}
	}
}

func TestReplayReservationIsAtomicAndFailsClosed(t *testing.T) {
	rdb := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: rdb.Addr(), MaxRetries: -1})
	t.Cleanup(func() { _ = client.Close() })
	e := Envelope{Time: strconv.FormatInt(time.Now().UnixNano(), 16)}
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if e.Consume(context.Background(), client, "key") == nil {
				accepted.Add(1)
			}
		}()
	}
	wg.Wait()
	if accepted.Load() != 1 {
		t.Fatalf("accepted %d identical requests", accepted.Load())
	}
	keys := rdb.Keys()
	if len(keys) != 1 || rdb.TTL(keys[0]) != MaxAge+FutureSkew+time.Second {
		t.Fatalf("invalid replay TTL: %v", keys)
	}
	if err := e.Consume(context.Background(), nil, "key"); err == nil {
		t.Fatal("nil replay store accepted")
	}
	rdb.SetError("unavailable")
	if err := (Envelope{Time: "other"}).Consume(context.Background(), client, "key"); err == nil {
		t.Fatal("Redis failure accepted")
	}
}

func TestReplayShardsBySignaturePrefixAndAllowsSameMillisecondDifferentSignatures(t *testing.T) {
	const secret = "shared-device-secret"
	rdb := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: rdb.Addr(), MaxRetries: -1})
	t.Cleanup(func() { _ = client.Close() })
	ctx := context.Background()

	ts := strconv.FormatInt(time.Now().UnixNano(), 16)
	data1, err := encryptWithNonce([]byte(`{"user_subscribe_id":1,"schema_version":1}`), secret, ts)
	if err != nil {
		t.Fatal(err)
	}
	data2, err := encryptWithNonce([]byte(`{"user_subscribe_id":2,"schema_version":1}`), secret, ts)
	if err != nil {
		t.Fatal(err)
	}
	e1 := Envelope{
		Data: data1,
		Time: ts,
		Sign: Sign(secret, "POST", "/v1/public/user/subscribe/manifest", "body", data1, ts),
	}
	e2 := Envelope{
		Data: data2,
		Time: ts,
		Sign: Sign(secret, "POST", "/v1/public/user/subscribe/manifest", "body", data2, ts),
	}
	if e1.Sign[:16] == e2.Sign[:16] {
		t.Fatalf("expected distinct signature prefixes for different payloads")
	}

	if err := e1.Consume(ctx, client, secret); err != nil {
		t.Fatalf("first envelope failed: %v", err)
	}
	if err := e2.Consume(ctx, client, secret); err != nil {
		t.Fatalf("same-timestamp envelope with different signature rejected: %v", err)
	}
	if err := e1.Consume(ctx, client, secret); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("replay of first envelope: got %v, want ErrInvalidEnvelope", err)
	}
	if err := e2.Consume(ctx, client, secret); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("replay of second envelope: got %v, want ErrInvalidEnvelope", err)
	}

	namespace := sha256.Sum256([]byte(secret))
	prefix := "auth:device_nonce:" + hex.EncodeToString(namespace[:]) + ":" + ts + ":"
	wantKey1 := prefix + e1.Sign[:16]
	wantKey2 := prefix + e2.Sign[:16]
	if !rdb.Exists(wantKey1) || !rdb.Exists(wantKey2) {
		t.Fatalf("expected sharded keys %q and %q, got %v", wantKey1, wantKey2, rdb.Keys())
	}

	// Short signatures (<16 chars) are handled safely without slicing out of bounds.
	shortEnv := Envelope{Time: ts, Sign: "short"}
	if err := shortEnv.Consume(ctx, client, secret); err != nil {
		t.Fatalf("short signature envelope failed: %v", err)
	}
	if !rdb.Exists(prefix + "short") {
		t.Fatalf("expected short signature key %q, got %v", prefix+"short", rdb.Keys())
	}

	// Missing store (nil interface or typed-nil *redis.Client) and Redis transport
	// errors must NOT be reported as ErrInvalidEnvelope.
	var typedNil *redis.Client
	if err := e1.Consume(ctx, typedNil, secret); err == nil || errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("typed-nil store: got %v, want non-ErrInvalidEnvelope error", err)
	}
	rdb.SetError("ERR redis unavailable")
	if err := (Envelope{Time: ts, Sign: "fresh-signature-0123456789"}).Consume(ctx, client, secret); err == nil || errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("redis transport error: got %v, want non-ErrInvalidEnvelope error", err)
	}
}

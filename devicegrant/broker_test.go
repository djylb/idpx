package devicegrant_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/djylb/idpx/devicegrant"
	"github.com/djylb/timeshim"
)

func start(t *testing.T, b *devicegrant.Broker[string, int], request string, limit int) (string, string) {
	t.Helper()
	b.SetLimit(limit)
	codes, err := b.Start(request)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	return codes.DeviceCode, codes.UserCode
}

func poll(t *testing.T, b *devicegrant.Broker[string, int], d string, want devicegrant.Status, name string, value int) {
	t.Helper()
	r := b.Poll(d)
	status, req, g := r.Status, r.Request, r.Grant
	if status != want || req != name || g != value {
		t.Fatalf("poll = %s, %q, %d; want %s, %q, %d", status, req, g, want, name, value)
	}
}

func TestCodes(t *testing.T) {
	t.Parallel()
	b := devicegrant.New[string, int](devicegrant.Config{})
	d, u := start(t, b, "terminal", 1)
	raw, err := base64.RawURLEncoding.DecodeString(d)
	if err != nil || len(raw) != 32 || !regexp.MustCompile(`^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$`).MatchString(u) {
		t.Fatal("invalid code format")
	}
	for _, bad := range []string{"", d, "!", u + "A", u[1:], "é" + u} {
		if _, ok := b.Lookup(bad); ok {
			t.Fatal("accepted invalid short code")
		}
		if err := b.Deny(bad); !errors.Is(err, devicegrant.ErrNotPending) {
			t.Fatalf("invalid decision: %v", err)
		}
	}
	poll(t, b, u, devicegrant.Expired, "", 0)
}

func TestLifecycle(t *testing.T) {
	t.Parallel()
	clock := timeshim.NewFake(time.Time{})
	b := devicegrant.New[string, int](devicegrant.Config{Clock: clock})
	d, u := start(t, b, "terminal", 1)
	typed := strings.ToLower(strings.ReplaceAll(u, "-", " "))
	req, ok := b.Lookup(typed)
	if !ok || req.Value != "terminal" || req.CreatedAt != clock.Now() || req.ExpiresAt != clock.Now().Add(devicegrant.DefaultTTL) {
		t.Fatal("approval metadata")
	}
	poll(t, b, d, devicegrant.Pending, "terminal", 0)
	clock.Advance(devicegrant.DefaultInterval - time.Nanosecond)
	poll(t, b, d, devicegrant.SlowDown, "terminal", 0)
	clock.Advance(time.Nanosecond)
	poll(t, b, d, devicegrant.SlowDown, "terminal", 0)
	clock.Advance(devicegrant.DefaultInterval)
	poll(t, b, d, devicegrant.Pending, "terminal", 0)
	mint := func(got devicegrant.Request[string]) (int, error) {
		if got != req {
			t.Fatal("mint received a different request")
		}
		return 17, nil
	}
	if err := b.Approve(typed, func(devicegrant.Request[string]) (int, error) { return 99, io.ErrClosedPipe }); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
	poll(t, b, d, devicegrant.SlowDown, "terminal", 0)
	if err := b.Approve(typed, mint); err != nil {
		t.Fatal(err)
	}
	assertDecidedRequest(t, b, u)
	poll(t, b, d, devicegrant.Approved, "terminal", 17)
	poll(t, b, d, devicegrant.Expired, "", 0)
	if b.Active() != 0 {
		t.Fatal("grant retained")
	}
}

func TestExpiry(t *testing.T) {
	t.Parallel()
	clock := timeshim.NewFake(time.Time{})
	b := devicegrant.New[string, int](devicegrant.Config{Clock: clock, TTL: time.Minute, Interval: time.Second})
	d1, u1 := start(t, b, "pending", 3)
	d2, u2 := start(t, b, "approved", 3)
	d3, u3 := start(t, b, "denied", 3)
	if err := b.Approve(u2, func(devicegrant.Request[string]) (int, error) { return 17, nil }); err != nil {
		t.Fatal(err)
	}
	if err := b.Deny(u3); err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Minute - time.Nanosecond)
	if b.Active() != 3 {
		t.Fatal("early eviction")
	}
	poll(t, b, d1, devicegrant.Pending, "pending", 0)
	clock.Advance(time.Nanosecond)
	start(t, b, "next", 1)
	for _, u := range []string{u1, u2, u3} {
		if _, ok := b.Lookup(u); ok {
			t.Fatal("expired entry visible")
		}
		if err := b.Deny(u); !errors.Is(err, devicegrant.ErrNotPending) {
			t.Fatal(err)
		}
	}
	for _, d := range []string{d1, d2, d3} {
		poll(t, b, d, devicegrant.Expired, "", 0)
	}
	clock.Advance(time.Minute)
	if b.Active() != 0 {
		t.Fatal("idle entries retained")
	}
}

func sample(key byte, user uint64) []byte {
	buf := make([]byte, 40)
	buf[0] = key
	binary.BigEndian.PutUint64(buf[32:], user)
	return buf
}

func TestEntropy(t *testing.T) {
	t.Parallel()
	buf := new(bytes.Buffer)
	for _, s := range [][]byte{sample(1, 0), sample(2, 0), sample(1, 1), sample(3, math.MaxUint64), sample(2, 1)} {
		buf.Write(s)
	}
	b := devicegrant.New[string, int](devicegrant.Config{Rand: iotest.OneByteReader(buf)})
	d1, u1 := start(t, b, "first", 0)
	d2, u2 := start(t, b, "second", 0)
	if d1 == d2 || u1 == u2 {
		t.Fatal("colliding code issued")
	}
	for _, tc := range []struct{ d, u, name string }{{d1, u1, "first"}, {d2, u2, "second"}} {
		if err := b.Deny(tc.u); err != nil {
			t.Fatal(err)
		}
		poll(t, b, tc.d, devicegrant.Denied, tc.name, 0)
		poll(t, b, tc.d, devicegrant.Expired, "", 0)
	}
	buf.WriteByte(1)
	if codes, err := b.Start("partial"); codes != (devicegrant.Codes{}) || !errors.Is(err, io.ErrUnexpectedEOF) || b.Active() != 0 {
		t.Fatal("partial read published codes")
	}
}

func TestEntropyCollisionLimit(t *testing.T) {
	t.Parallel()
	b := devicegrant.New[string, int](devicegrant.Config{Rand: bytes.NewReader(make([]byte, 80)), MaxAttempts: 1})
	start(t, b, "existing", 0)
	if codes, err := b.Start("duplicate"); codes != (devicegrant.Codes{}) || !errors.Is(err, devicegrant.ErrEntropy) || b.Active() != 1 {
		t.Fatal("collision did not fail atomically")
	}
}

func TestBrokerFormatting(t *testing.T) {
	t.Parallel()
	b := devicegrant.New[string, string](devicegrant.Config{})
	codes, err := b.Start("sensitive request")
	if err != nil {
		t.Fatal(err)
	}
	if err = b.Approve(codes.UserCode, func(devicegrant.Request[string]) (string, error) { return "sensitive grant", nil }); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(codes)
	if err != nil {
		t.Fatal(err)
	}
	out := fmt.Sprintf("%v %+v %#v %v %+v %#v %s", b, b, b, codes, codes, codes, data)
	for _, secret := range []string{codes.DeviceCode, codes.UserCode, "sensitive request", "sensitive grant"} {
		if strings.Contains(out, secret) {
			t.Fatal("format includes a secret")
		}
	}
}

func TestConcurrentDecisionAndCollection(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := devicegrant.New[string, int](devicegrant.Config{})
		d, u := start(t, b, "first", 0)
		release := make(chan struct{})
		entered := make(chan struct{}, 2)
		minted := 0
		decisions := make(chan error, 2)
		for range 2 {
			go func() {
				decisions <- b.Approve(u, func(devicegrant.Request[string]) (int, error) {
					minted++
					entered <- struct{}{}
					<-release
					return 1, nil
				})
			}()
		}
		<-entered
		if minted != 1 {
			t.Fatal("expected exactly one mint in progress")
		}
		other, user := start(t, b, "second", 0)
		if err := b.Deny(user); err != nil {
			t.Fatal(err)
		}
		poll(t, b, other, devicegrant.Denied, "second", 0)
		close(release)
		e1, e2 := <-decisions, <-decisions
		if e1 != nil {
			e1, e2 = e2, e1
		}
		if minted != 1 || e1 != nil || !errors.Is(e2, devicegrant.ErrNotPending) {
			t.Fatal("competing decision was not serialized")
		}
		assertConcurrentCollection(t, b, d)
	})
}

func TestDecisionCrossingExpiry(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := devicegrant.New[string, int](devicegrant.Config{TTL: time.Second})
		d, u := start(t, b, "first", 1)
		entered, release := make(chan struct{}), make(chan struct{})
		done := make(chan error, 1)
		go func() {
			done <- b.Approve(u, func(devicegrant.Request[string]) (int, error) {
				close(entered)
				<-release
				return 7, nil
			})
		}()
		<-entered
		time.Sleep(time.Second) // virtual time in the synctest bubble
		if b.Active() != 0 {
			t.Fatal("mint retained capacity beyond expiry")
		}
		d2, u2 := start(t, b, "second", 1)
		close(release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		poll(t, b, d, devicegrant.Expired, "", 0)
		if err := b.Deny(u2); err != nil {
			t.Fatal(err)
		}
		poll(t, b, d2, devicegrant.Denied, "second", 0)
	})
}

func TestWaitForBroker(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := devicegrant.New[string, int](devicegrant.Config{Interval: 2 * time.Second})
		d, u := start(t, b, "console", 1)
		calls := 0
		value, err := devicegrant.Wait(t.Context(), func(context.Context) (devicegrant.Status, int, error) {
			calls++
			r := b.Poll(d)
			st, g := r.Status, r.Grant
			if st == devicegrant.SlowDown {
				if err := b.Approve(u, func(req devicegrant.Request[string]) (int, error) {
					return len(req.Value), nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			return st, g, nil
		}, devicegrant.WaitOptions{Interval: time.Second})
		if err != nil || value != len("console") || calls != 3 {
			t.Fatalf("received %d after %d polls: %v", value, calls, err)
		}
		poll(t, b, d, devicegrant.Expired, "", 0)
	})
}

func TestDefaultCapacity(t *testing.T) {
	t.Parallel()
	// Construct distinct device and user codes without relying on entropy.
	buf := new(bytes.Buffer)
	for i := range devicegrant.DefaultLimit {
		var raw [40]byte
		binary.BigEndian.PutUint64(raw[:], uint64(i))
		binary.BigEndian.PutUint64(raw[32:], uint64(i))
		buf.Write(raw[:])
	}
	b := devicegrant.New[string, int](devicegrant.Config{Rand: buf})
	for range devicegrant.DefaultLimit {
		start(t, b, "request", 0)
	}
	if codes, err := b.Start("one too many"); codes != (devicegrant.Codes{}) || !errors.Is(err, devicegrant.ErrFull) {
		t.Fatal("default capacity was not enforced before reading entropy")
	}
}

func assertDecidedRequest(t *testing.T, b *devicegrant.Broker[string, int], u string) {
	t.Helper()
	if _, ok := b.Lookup(u); ok {
		t.Fatal("decided request visible")
	}
	if err := b.Deny(u); !errors.Is(err, devicegrant.ErrNotPending) {
		t.Fatal(err)
	}
	if _, err := b.Start("second"); !errors.Is(err, devicegrant.ErrFull) {
		t.Fatal("uncollected grant lost capacity")
	}
}

func assertConcurrentCollection(t *testing.T, b *devicegrant.Broker[string, int], d string) {
	t.Helper()
	var wg sync.WaitGroup
	results := make(chan devicegrant.Status, 8)
	for range cap(results) {
		wg.Go(func() {
			r := b.Poll(d)
			st, g := r.Status, r.Grant
			if (st == devicegrant.Approved) != (g == 1) {
				t.Error("unexpected grant")
			}
			results <- st
		})
	}
	wg.Wait()
	close(results)
	approved := 0
	for st := range results {
		if st == devicegrant.Approved {
			approved++
		} else if st != devicegrant.Expired {
			t.Fatal(st)
		}
	}
	if approved != 1 || b.Active() != 0 {
		t.Fatal("grant must be collected once")
	}
}

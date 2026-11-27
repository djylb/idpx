package devicegrant_test

import (
	"context"
	"errors"
	"io"
	"math"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/idpx/devicegrant"
	"github.com/djylb/timeshim"
)

// afterClock hands each wait to on; when on returns true the clock jumps
// by the wait and the wait elapses.
type afterClock struct {
	on  func(time.Duration) bool
	mu  sync.Mutex
	now time.Time
}

func newAfterClock(on func(time.Duration) bool) *afterClock { return &afterClock{on: on} }

func (c *afterClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *afterClock) AfterFunc(d time.Duration, f func()) timeshim.Timer {
	if c.on(d) {
		c.mu.Lock()
		c.now = c.now.Add(d)
		c.mu.Unlock()
		go f()
	}
	return stopped{}
}

type stopped struct{}

func (stopped) Stop() bool               { return false }
func (stopped) Reset(time.Duration) bool { return false }

func TestWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		statuses := []devicegrant.Status{devicegrant.Pending, devicegrant.SlowDown, devicegrant.SlowDown, devicegrant.Approved}
		var waits []time.Duration
		last := time.Now()
		g, err := devicegrant.Wait(t.Context(), func(context.Context) (devicegrant.Status, int, error) {
			now := time.Now()
			waits = append(waits, now.Sub(last))
			last = now
			return statuses[len(waits)-1], 23, nil
		}, devicegrant.WaitOptions{})
		if err != nil || g != 23 || !slices.Equal(waits, []time.Duration{5 * time.Second, 5 * time.Second, 10 * time.Second, 15 * time.Second}) {
			t.Fatalf("wait = %d, %v; delays %v", g, err, waits)
		}
	})
}

func TestWaitErrors(t *testing.T) {
	for _, tc := range []struct {
		st            devicegrant.Status
		pollErr, want error
	}{
		{devicegrant.Denied, nil, devicegrant.ErrDenied}, {devicegrant.Expired, nil, devicegrant.ErrExpired}, {"unknown", nil, devicegrant.ErrStatus}, {devicegrant.Approved, io.EOF, io.EOF},
	} {
		synctest.Test(t, func(t *testing.T) {
			g, err := devicegrant.Wait(t.Context(), func(context.Context) (devicegrant.Status, int, error) { return tc.st, 9, tc.pollErr }, devicegrant.WaitOptions{Interval: time.Second})
			if g != 0 || !errors.Is(err, tc.want) {
				t.Fatalf("wait = %d, %v", g, err)
			}
		})
	}
}

func TestWaitCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		after := newAfterClock(func(time.Duration) bool { cancel(); return false })
		never := func(context.Context) (devicegrant.Status, int, error) {
			t.Fatal("poll after cancellation")
			return "", 0, nil
		}
		if _, err := devicegrant.Wait(ctx, never, devicegrant.WaitOptions{Interval: time.Second, Clock: after}); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		after = newAfterClock(func(time.Duration) bool { t.Fatal("timer after cancellation"); return false })
		if _, err := devicegrant.Wait(ctx, never, devicegrant.WaitOptions{Interval: time.Second, Clock: after}); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	})
}

func TestWaitOverflow(t *testing.T) {
	var waits []time.Duration
	after := newAfterClock(func(d time.Duration) bool { waits = append(waits, d); return true })
	_, err := devicegrant.Wait(t.Context(), func(context.Context) (devicegrant.Status, int, error) {
		if len(waits) == 1 {
			return devicegrant.SlowDown, 0, nil
		}
		return devicegrant.Approved, 1, nil
	}, devicegrant.WaitOptions{Interval: math.MaxInt64 - 1, Clock: after})
	if err != nil || !slices.Equal(waits, []time.Duration{math.MaxInt64 - 1, math.MaxInt64}) {
		t.Fatalf("delays %v: %v", waits, err)
	}
}

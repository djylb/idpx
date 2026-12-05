package devicegrant_test

import (
	"context"
	"errors"
	"io"
	"math"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/idpx/devicegrant"
	"github.com/djylb/timeshim"
)

func TestWait(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		clock := timeshim.NewFake(time.Time{})
		polls := 0
		poll := func(context.Context) (devicegrant.Status, int, error) {
			polls++
			return devicegrant.Approved, 0, io.ErrUnexpectedEOF
		}
		opts := devicegrant.WaitOptions{Interval: time.Second, Clock: clock}
		result := make(chan error, 1)
		go func() {
			_, err := devicegrant.Wait(ctx, poll, opts)
			result <- err
		}()
		synctest.Wait()
		_, timerArmed := clock.Next()
		cancel()
		if err := <-result; !timerArmed || !errors.Is(err, context.Canceled) {
			t.Fatalf("pending wait: timer armed = %v, error = %v", timerArmed, err)
		}
		if _, err := devicegrant.Wait(ctx, poll, opts); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		if _, ok := clock.Next(); ok || polls != 0 {
			t.Fatalf("timer or poll after cancellation: timer = %v, polls = %d", ok, polls)
		}
	})
}

func TestWaitOverflow(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		clock := timeshim.NewFake(time.Time{})
		statuses := []devicegrant.Status{devicegrant.SlowDown, devicegrant.Approved}
		polls := 0
		result := make(chan error, 1)
		go func() {
			_, err := devicegrant.Wait(ctx, func(context.Context) (devicegrant.Status, int, error) {
				status := statuses[polls]
				polls++
				return status, 1, nil
			}, devicegrant.WaitOptions{Interval: math.MaxInt64 - 1, Clock: clock})
			result <- err
		}()
		for i, delay := range []time.Duration{math.MaxInt64 - 1, math.MaxInt64} {
			synctest.Wait()
			now := clock.Now()
			got, ok := clock.Next()
			if !ok || !got.Equal(now.Add(delay)) {
				t.Fatalf("wait %d: next timer = %v, want %v", i, got, now.Add(delay))
			}
			clock.Advance(delay)
		}
		if err := <-result; err != nil {
			t.Fatal(err)
		}
	})
}

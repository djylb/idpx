package devicegrant

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/djylb/timeshim"
)

// Wait returns these errors for terminal replies other than approval.
var (
	ErrDenied  = errors.New("devicegrant: denied")
	ErrExpired = errors.New("devicegrant: expired")
	ErrStatus  = errors.New("devicegrant: unknown poll status")
)

// WaitOptions configures Wait.
type WaitOptions struct {
	// Interval is the initial wait before each poll. Nonpositive uses
	// DefaultInterval.
	Interval time.Duration
	// Clock times the waits. nil uses the system clock.
	Clock timeshim.Clock
}

// Wait polls after o.Interval until a terminal reply, cancellation or a poll
// error. Each SlowDown adds five seconds to all subsequent waits. Give ctx a
// deadline to bound the lifetime of a device session, including poll.
func Wait[G any](ctx context.Context, poll func(context.Context) (Status, G, error), o WaitOptions) (G, error) {
	var zero G
	interval := waitInterval(o.Interval)
	clock := timeshim.Or(o.Clock)
	for {
		if err := pauseBeforePoll(ctx, clock, interval); err != nil {
			return zero, err
		}
		status, g, err := poll(ctx)
		if err != nil {
			return zero, err
		}
		switch status {
		case Pending:
		case SlowDown:
			interval = min(interval, math.MaxInt64-DefaultInterval) + DefaultInterval
		case Approved:
			return g, nil
		case Denied:
			return zero, ErrDenied
		case Expired:
			return zero, ErrExpired
		default:
			return zero, ErrStatus
		}
	}
}

func waitInterval(interval time.Duration) time.Duration {
	if interval <= 0 {
		return DefaultInterval
	}
	return interval
}

func pauseBeforePoll(ctx context.Context, clock timeshim.Clock, interval time.Duration) error {
	if err := timeshim.Sleep(ctx, clock, interval); err != nil {
		return pollContextError(err)
	}
	if err := ctx.Err(); err != nil {
		return pollContextError(err)
	}
	return nil
}

func pollContextError(err error) error {
	switch {
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	default:
		return fmt.Errorf("devicegrant: wait before poll: %w", err)
	}
}

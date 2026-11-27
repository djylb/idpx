package devicegrant_test

import (
	"context"
	"fmt"
	"time"

	"github.com/djylb/idpx/devicegrant"
	"github.com/djylb/timeshim"
)

func ExampleBroker() {
	b := devicegrant.New[string, string](devicegrant.Config{})
	codes, err := b.Start("workstation")
	if err != nil {
		panic(err)
	}

	// The device displays codes.UserCode. The approval page accepts that short code.
	request, ok := b.Lookup(codes.UserCode)
	fmt.Println(ok, request.Value)
	err = b.Approve(codes.UserCode, func(r devicegrant.Request[string]) (string, error) {
		// Authenticate the approver and check authorization before issuing a grant.
		return "grant for " + r.Value, nil
	})
	if err != nil {
		panic(err)
	}

	reply := b.Poll(codes.DeviceCode)
	fmt.Println(reply.Status, reply.Grant != "")
	fmt.Println(b.Poll(codes.DeviceCode).Status)
	// Output:
	// true workstation
	// approved true
	// expired
}

func ExampleWait() {
	// Drive a device through two polls on a fake clock.
	clock := timeshim.NewFake(time.Time{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for clock.WaitPending(ctx, 1) == nil {
			at, _ := clock.Next()
			fmt.Println("wait", at.Sub(clock.Now()))
			clock.AdvanceTo(at)
		}
	}()
	replies := []devicegrant.Status{devicegrant.SlowDown, devicegrant.Approved}
	value, err := devicegrant.Wait(ctx, func(context.Context) (devicegrant.Status, int, error) {
		status := replies[0]
		replies = replies[1:]
		return status, 42, nil
	}, devicegrant.WaitOptions{Interval: time.Second, Clock: clock})
	fmt.Println(value, err)
	// Output:
	// wait 1s
	// wait 6s
	// 42 <nil>
}

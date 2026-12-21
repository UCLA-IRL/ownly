package app

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDskRequestsCancelAndStop(t *testing.T) {
	r := newDskRequests()
	var calls atomic.Int32
	r.schedule("cancelled", time.Hour, func() { calls.Add(1) })
	r.cancel("cancelled")
	r.schedule("stopped", time.Hour, func() { calls.Add(1) })
	r.stop()
	r.schedule("late", 0, func() { calls.Add(1) })
	if calls.Load() != 0 || !r.isStopped() || len(r.timers) != 0 {
		t.Fatal("shutdown retained or ran delayed work")
	}
}

func TestDskRequestsStopWaitsForActiveResponse(t *testing.T) {
	r := newDskRequests()
	started, release, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
	r.schedule("active", 0, func() { close(started); <-release })
	<-started
	go func() { r.stop(); close(finished) }()
	deadline := time.After(time.Second)
	for !r.isStopped() {
		select {
		case <-deadline:
			t.Fatal("shutdown did not begin")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	select {
	case <-finished:
		t.Fatal("shutdown returned while a response was still running")
	default:
	}
	close(release)
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("shutdown did not finish after the response returned")
	}
}

func TestDskRequestsConcurrentLifecycle(t *testing.T) {
	r := newDskRequests()
	var workers sync.WaitGroup
	for i := range 64 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			key := fmt.Sprint(i)
			r.schedule(key, 0, func() { _ = r.isStopped() })
			r.cancel(key)
		}()
	}
	r.stop()
	workers.Wait()
	r.stop()
}

func TestDskRequestsSuppressDuplicateActiveResponse(t *testing.T) {
	r := newDskRequests()
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	r.schedule("same", 0, func() { calls.Add(1); close(started); <-release })
	<-started
	r.cancel("same")
	r.schedule("same", 0, func() { calls.Add(1) })
	time.Sleep(10 * time.Millisecond)
	close(release)
	r.stop()
	if calls.Load() != 1 {
		t.Fatal("scheduled another response while the first was still active")
	}
}

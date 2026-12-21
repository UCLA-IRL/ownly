package app

import (
	"sync"
	"time"
)

type dskRequests struct {
	mutex   sync.Mutex
	timers  map[string]*dskRequest
	active  sync.WaitGroup
	stopped bool
}

type dskRequest struct {
	timer  *time.Timer
	active bool
}

func newDskRequests() *dskRequests {
	return &dskRequests{timers: make(map[string]*dskRequest)}
}

func (r *dskRequests) schedule(key string, delay time.Duration, respond func()) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	if r.stopped || r.timers[key] != nil {
		return
	}
	request := &dskRequest{}
	request.timer = time.AfterFunc(delay, func() {
		r.mutex.Lock()
		if r.stopped || r.timers[key] != request {
			r.mutex.Unlock()
			return
		}
		// Add under the lifecycle lock so stop cannot begin waiting first.
		r.active.Add(1)
		request.active = true
		r.mutex.Unlock()
		defer func() {
			r.mutex.Lock()
			if r.timers[key] == request {
				delete(r.timers, key)
			}
			r.mutex.Unlock()
			r.active.Done()
		}()
		respond()
	})
	r.timers[key] = request
}

func (r *dskRequests) cancel(key string) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	if request := r.timers[key]; request != nil {
		request.timer.Stop()
		if !request.active {
			delete(r.timers, key)
		}
	}
}

func (r *dskRequests) isStopped() bool {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	return r.stopped
}

func (r *dskRequests) stop() {
	r.mutex.Lock()
	r.stopped = true
	for key, request := range r.timers {
		request.timer.Stop()
		delete(r.timers, key)
	}
	r.mutex.Unlock()
	r.active.Wait()
}

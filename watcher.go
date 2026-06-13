package casbin

import (
	"sync"

	"github.com/casbin/casbin/v2/util"
)

// Watcher represents a watcher.
type Watcher struct {
	mu    sync.RWMutex
	cbs   []func(string)
	e     *Enforcer
	muCB  sync.RWMutex
}

// AddObserver adds an observer to the watcher.
func (w *Watcher) AddObserver(cb func(string)) {
	w.muCB.Lock()
	defer w.muCB.Unlock()
	w.cbs = append(w.cbs, cb)
}

// Update updates the watcher.
func (w *Watcher) Update(op, ptype string) error {
	w.muCB.RLock()
	defer w.muCB.RUnlock()
	for _, cb := range w.cbs {
		cb(op + "," + ptype)
	}
	return nil
}

// SetUpdateCallback sets the update callback for the enforcer.
func (e *Enforcer) SetUpdateCallback(w *Watcher) {
	e.watcher = w
	e.watcher.e = e
}

// Update updates the enforcer.
func (e *Enforcer) Update(op, ptype string) error {
	if e.watcher != nil {
		return e.watcher.Update(op, ptype)
	}
	return nil
}

// OnAddPolicy is the callback for adding a policy rule.
func (e *CachedEnforcer) OnAddPolicy(rule []interface{}) error {
	e.InvalidateCache()
	return e.Enforcer.OnAddPolicy(rule)
}

// OnRemovePolicy is the callback for removing a policy rule.
func (e *CachedEnforcer) OnRemovePolicy(rule []interface{}) error {
	e.InvalidateCache()
	return e.Enforcer.OnRemovePolicy(rule)
}

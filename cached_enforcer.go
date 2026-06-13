package casbin

import (
	"sync"

	"github.com/casbin/casbin/v2/util"
)

// CachedEnforcer represents a cached enforcer.
type CachedEnforcer struct {
	*Enforcer
	cache *util.LRUCache
	mu    sync.RWMutex
}

// NewCachedEnforcer returns a new cached enforcer.
func NewCachedEnforcer(size int) *CachedEnforcer {
	e := &CachedEnforcer{
		Enforcer: &Enforcer{},
		cache:    util.NewLRUCache(size),
	}
	return e
}

// InvalidateCache invalidates the cache.
func (c *CachedEnforcer) InvalidateCache() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cache.Clear()
}

// AddPolicy adds a policy rule to the enforcer.
func (c *CachedEnforcer) AddPolicy(policy ...interface{}) error {
	err := c.Enforcer.AddPolicy(policy...)
	c.InvalidateCache()
	return err
}

// AddPolicies adds a policy rules to the enforcer.
func (c *CachedEnforcer) AddPolicies(policies [][]interface{}) error {
	err := c.Enforcer.AddPolicies(policies...)
	c.InvalidateCache()
	return err
}

// RemovePolicy removes a policy rule from the enforcer.
func (c *CachedEnforcer) RemovePolicy(policy ...interface{}) error {
	err := c.Enforcer.RemovePolicy(policy...)
	c.InvalidateCache()
	return err
}

// RemovePolicies removes a policy rules from the enforcer.
func (c *CachedEnforcer) RemovePolicies(policies [][]interface{}) error {
	err := c.Enforcer.RemovePolicies(policies...)
	c.InvalidateCache()
	return err
}

// UpdatePolicy updates a policy rule from the enforcer.
func (c *CachedEnforcer) UpdatePolicy(oldPolicy, newPolicy []interface{}) error {
	err := c.Enforcer.UpdatePolicy(oldPolicy, newPolicy)
	c.InvalidateCache()
	return err
}

// UpdatePolicies updates policy rules from the enforcer.
func (c *CachedEnforcer) UpdatePolicies(oldPolicies, newPolicies [][]interface{}) error {
	err := c.Enforcer.UpdatePolicies(oldPolicies, newPolicies)
	c.InvalidateCache()
	return err
}

// RemoveFilteredPolicy removes a policy rules from the enforcer.
func (c *CachedEnforcer) RemoveFilteredPolicy(policy ...interface{}) error {
	err := c.Enforcer.RemoveFilteredPolicy(policy...)
	c.InvalidateCache()
	return err
}

// LoadPolicy loads a policy from the model.
func (c *CachedEnforcer) LoadPolicy(model model.Model) error {
	err := c.Enforcer.LoadPolicy(model)
	c.InvalidateCache()
	return err
}

// LoadPolicyFromArray loads a policy from an array of policy rules.
func (c *CachedEnforcer) LoadPolicyFromArray(policies [][]interface{}, model model.Model) error {
	err := c.Enforcer.LoadPolicyFromArray(policies, model)
	c.InvalidateCache()
	return err
}

// Enforce decides whether a request should be allowed.
func (c *CachedEnforcer) Enforce(request ...interface{}) (bool, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	key := util.GetKey(request...)
	if value, ok := c.cache.Get(key); ok {
		return value.(bool), nil
	}
	result, err := c.Enforcer.Enforce(request...)
	c.cache.Add(key, result)
	return result, err
}

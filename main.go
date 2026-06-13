package main

import (
	"fmt"

	"github.com/casbin/casbin/v2"
)

func main() {
	e := casbin.NewCachedEnforcer(100)
	// Add policies
	e.AddPolicy("alice", "resource1", "read")
	e.AddPolicy("bob", "resource2", "write")

	// Enforce
	fmt.Println(e.Enforce("alice", "resource1", "read")) // true
	fmt.Println(e.Enforce("bob", "resource2", "write"))  // true
	fmt.Println(e.Enforce("alice", "resource2", "write")) // false

	// Update policy
	e.UpdatePolicy([]interface{}{"alice", "resource1", "read"}, []interface{}{"alice", "resource1", "write"})

	// Enforce again
	fmt.Println(e.Enforce("alice", "resource1", "read")) // false
	fmt.Println(e.Enforce("alice", "resource1", "write")) // true
}

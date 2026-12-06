// Package fakehub is a fake Hub with a fake workspace behind it, and the
// client-side parts that tests of the tunnel need: keys, an in-memory
// network and TUN devices. Nothing here needs root or a real network.
//
// The package must not import internal/core/tunnel, whose own tests use it.
package fakehub

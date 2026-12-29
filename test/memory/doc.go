// Package memory measures the resident memory of an idle daemon (R16.1). Its
// test takes over ten minutes, so it needs a build tag:
//
//	go test -tags memory -v ./test/memory
//
// scripts/check runs it.
package memory

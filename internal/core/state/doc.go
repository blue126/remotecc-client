// Package state reads and writes the install-directory JSON state files through port.PrivFS.
//
// Nothing is cached: every read reads the file, and every change reads,
// changes and writes it under the lock of the Store. A process uses one
// Store. Between processes nothing here locks, so the callers have to ensure
// that:
//
//   - while the daemon runs, only the daemon writes (AD-5); install and
//     uninstall stop it first;
//   - install and uninstall on one data root exclude each other, and keep the
//     right to write until the preparation has ended.
//
// After a failed write the file holds the old or the new content, never a
// part of it, and the caller has to read it again.
//
// The major version of a file is its schema_version. Known fields never
// change their name or accepted values; fields that come later are optional.
// A file of a higher version is read as far as this version knows it, and
// never written. The text of every error is fixed; errors.Is and
// errors.Unwrap reach the cause.
package state

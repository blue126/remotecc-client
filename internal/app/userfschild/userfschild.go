// Package userfschild is the internal role that performs one file operation
// of UserFS as the employee. The parent, running as root, starts the
// remotecc binary with Role as its first argument and the user and group ID
// of the employee; main hands such a call to Main before the CLI sees it, so
// the role is not a CLI command and is not listed anywhere.
package userfschild

// Role is the first argument that selects this role.
const Role = "__userfs"

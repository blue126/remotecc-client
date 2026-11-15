package port

// WintunLoader makes the Wintun driver library available (Windows only;
// other platforms implement it as a no-op).
type WintunLoader interface {
	// Ensure places and verifies the embedded wintun.dll and loads it from
	// the install directory.
	Ensure() error
}

package port

// Browser opens URLs for the employee.
type Browser interface {
	// Open opens url in the default browser.
	Open(url string) error
}

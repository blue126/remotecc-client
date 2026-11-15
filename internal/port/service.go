package port

// ServiceStatus is the state of the daemon's system service.
type ServiceStatus string

// Service states.
const (
	ServiceUnknown      ServiceStatus = "unknown"
	ServiceNotInstalled ServiceStatus = "not_installed"
	ServiceStopped      ServiceStatus = "stopped"
	ServiceRunning      ServiceStatus = "running"
)

// Service registers and controls the daemon as a system service.
type Service interface {
	// Install registers the service with the system service manager.
	Install() error
	// Uninstall removes the service registration.
	Uninstall() error
	// Start starts the registered service.
	Start() error
	// Stop stops the running service.
	Stop() error
	// Status reports the current service state.
	Status() (ServiceStatus, error)
	// RestartSelf is called from inside the running daemon to have the
	// service manager restart it.
	RestartSelf() error
}

//go:build !darwin && !linux

package procargs

// Of returns ErrNotImplemented.
func Of(int) ([]string, error) { return nil, ErrNotImplemented }

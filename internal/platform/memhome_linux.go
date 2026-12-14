package platform

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// MemoryBacked accepts tmpfs and ramfs. tmpfs pages may go to swap: keyer
// gpg open refuses the mode unless the audit confirms that swap is
// encrypted or in RAM and hibernation cannot write an image.
func (linuxPlatform) MemoryBacked(dir string) error {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return fmt.Errorf("file system of %s: %w", dir, err)
	}
	switch int64(st.Type) {
	case unix.TMPFS_MAGIC, unix.RAMFS_MAGIC:
		return nil
	}
	return fmt.Errorf("%s is not on tmpfs or ramfs (file system type 0x%x): a key file written there would stay on disk", dir, uint64(st.Type))
}

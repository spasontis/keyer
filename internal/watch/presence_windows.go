package watch

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/spasontis/keyer/internal/config"
)

// interfaceClasses lists the classes that are polled and registered for
// notifications.
func interfaceClasses() ([]windows.GUID, error) {
	var out []windows.GUID
	for _, s := range []string{guidHIDText, guidUSBDeviceText} {
		g, err := windows.GUIDFromString(s)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, nil
}

// listInterfaces returns the paths of inserted devices of one class. cfgmgr32
// reports an empty list as ERROR_NO_SUCH_DEVICE_INTERFACE; here it is empty.
func listInterfaces(class *windows.GUID) ([]string, error) {
	paths, err := windows.CM_Get_Device_Interface_List("", class, windows.CM_GET_DEVICE_INTERFACE_LIST_PRESENT)
	if errors.Is(err, windows.ERROR_NO_SUCH_DEVICE_INTERFACE) {
		return nil, nil
	}
	return paths, err
}

// DevicePresence polls via cfgmgr32: HID and USB device interfaces that are
// currently inserted. The same selection as SetupDiGetClassDevs with
// DIGCF_PRESENT | DIGCF_DEVICEINTERFACE, without a SetupAPI device set.
type DevicePresence struct{}

// Present reports whether at least one listed key is inserted. An error in
// any class is a poll error: the watcher closes everything.
func (DevicePresence) Present(ctx context.Context, ids []config.USBID) (bool, error) {
	if len(ids) == 0 {
		return false, errors.New("USB ID list is empty")
	}
	classes, err := interfaceClasses()
	if err != nil {
		return false, err
	}
	for i := range classes {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		paths, err := listInterfaces(&classes[i])
		if err != nil {
			return false, fmt.Errorf("device list: %w", err)
		}
		if AnyListed(paths, ids) {
			return true, nil
		}
	}
	return false, nil
}

// cfgmgr32 notifications (cfgmgr32.h).
const (
	cmNotifyFilterTypeDeviceInterface = 0
	cmNotifyActionArrival             = 0
	cmNotifyActionRemoval             = 1
	crSuccess                         = 0
)

// cmNotifyFilter is CM_NOTIFY_FILTER. The C union takes 400 bytes
// (WCHAR InstanceId[200]); the interface class is at its start. Size is 416
// bytes on amd64 and arm64.
type cmNotifyFilter struct {
	Size       uint32
	Flags      uint32
	FilterType uint32
	Reserved   uint32
	ClassGUID  windows.GUID
	_          [400 - 16]byte
}

// cmNotifyEventData is the start of CM_NOTIFY_EVENT_DATA for an interface:
// type, reserved, class, then the NUL-terminated UTF-16 interface path.
type cmNotifyEventData struct {
	FilterType uint32
	Reserved   uint32
	ClassGUID  windows.GUID
	Link       [1]uint16
}

const cmEventLinkOffset = unsafe.Offsetof(cmNotifyEventData{}.Link)

var (
	cfgmgr32                   = windows.NewLazySystemDLL("cfgmgr32.dll")
	procCMRegisterNotification = cfgmgr32.NewProc("CM_Register_Notification")
	procCMUnregisterNotify     = cfgmgr32.NewProc("CM_Unregister_Notification")
)

// The callback is created once: windows.NewCallback does not free created
// callbacks. The callback context is the sink number, not a Go pointer.
var (
	cbOnce  sync.Once
	cbAddr  uintptr
	sinksMu sync.Mutex
	sinks   = map[uintptr]*sink{}
	sinkSeq uintptr
)

// sink receives the events of one Run. The callback does not block: a
// removal event that does not fit in the queue puts the sink into failure.
type sink struct {
	ch       chan Event
	overflow chan struct{}
	once     sync.Once
}

func (s *sink) push(ev Event) {
	select {
	case s.ch <- ev:
	default:
		if ev.Removed {
			s.once.Do(func() { close(s.overflow) })
		}
	}
}

// notifyCallback is PCM_NOTIFY_CALLBACK. Action and size are 32-bit in C;
// the upper half of the register is undefined, so the values are truncated.
func notifyCallback(hNotify uintptr, context uintptr, actionArg uintptr, data *cmNotifyEventData, sizeArg uintptr) uintptr {
	action, size := uint32(actionArg), uintptr(uint32(sizeArg))
	if action != cmNotifyActionArrival && action != cmNotifyActionRemoval {
		return 0
	}
	sinksMu.Lock()
	s := sinks[context]
	sinksMu.Unlock()
	if s == nil || data == nil || size <= cmEventLinkOffset || data.FilterType != cmNotifyFilterTypeDeviceInterface {
		return 0
	}
	n := int((size - cmEventLinkOffset) / 2)
	if n > 32768 {
		n = 32768
	}
	link := windows.UTF16ToString(unsafe.Slice(&data.Link[0], n))
	id, ok := ParseInterfaceID(link)
	if !ok {
		return 0
	}
	s.push(Event{Removed: action == cmNotifyActionRemoval, ID: id})
	return 0
}

// DeviceNotifier delivers insert and remove events via
// CM_Register_Notification for the HID and USB device classes.
type DeviceNotifier struct{}

// Run registers notifications and sends events until ctx is canceled. A
// registration failure or a removal queue overflow is an error: the watcher
// closes everything.
func (DeviceNotifier) Run(ctx context.Context, ids []config.USBID, out chan<- Event) error {
	if err := procCMRegisterNotification.Find(); err != nil {
		return fmt.Errorf("CM_Register_Notification: %w", err)
	}
	if err := procCMUnregisterNotify.Find(); err != nil {
		return fmt.Errorf("CM_Unregister_Notification: %w", err)
	}
	cbOnce.Do(func() { cbAddr = windows.NewCallback(notifyCallback) })
	classes, err := interfaceClasses()
	if err != nil {
		return err
	}

	s := &sink{ch: make(chan Event, 64), overflow: make(chan struct{})}
	sinksMu.Lock()
	sinkSeq++
	key := sinkSeq
	sinks[key] = s
	sinksMu.Unlock()
	defer func() {
		sinksMu.Lock()
		delete(sinks, key)
		sinksMu.Unlock()
	}()

	var handles []uintptr
	defer func() {
		// Unregistering waits for running callbacks to finish; it is not called
		// from a callback, as cfgmgr32 requires.
		for _, h := range handles {
			procCMUnregisterNotify.Call(h)
		}
	}()
	for i := range classes {
		f := &cmNotifyFilter{FilterType: cmNotifyFilterTypeDeviceInterface, ClassGUID: classes[i]}
		f.Size = uint32(unsafe.Sizeof(*f))
		var h uintptr
		r, _, _ := procCMRegisterNotification.Call(uintptr(unsafe.Pointer(f)), key, cbAddr, uintptr(unsafe.Pointer(&h)))
		if r != crSuccess {
			return fmt.Errorf("CM_Register_Notification: CONFIGRET code %d", r)
		}
		handles = append(handles, h)
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-s.overflow:
			return errors.New("device event queue overflow")
		case ev := <-s.ch:
			select {
			case out <- ev:
			case <-ctx.Done():
				return nil
			}
		}
	}
}

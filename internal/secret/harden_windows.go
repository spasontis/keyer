package secret

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// WindowsHardener closes process memory to other processes of the same
// user and to error reporting:
//
//   - Process DACL: the user and OWNER RIGHTS get only state query, wait
//     and terminate; memory read and write, thread creation, handle
//     duplication and DACL changes are left to SYSTEM and administrators.
//     OWNER RIGHTS removes the implicit owner right to change the DACL. An
//     administrator with SeDebugPrivilege bypasses the restriction and is
//     outside the threat model.
//   - Error reporting: SetErrorMode without dialogs, WerSetFlags without
//     heap in the report and without UI, WerAddExcludedApplication for the
//     own executable (HKCU key, no administrator rights).
type WindowsHardener struct{}

var (
	modKernel32           = windows.NewLazySystemDLL("kernel32.dll")
	procGetErrorMode      = modKernel32.NewProc("GetErrorMode")
	procWerSetFlags       = modKernel32.NewProc("WerSetFlags")
	modWer                = windows.NewLazySystemDLL("wer.dll")
	procWerAddExcludedApp = modWer.NewProc("WerAddExcludedApplication")
)

const (
	errorMode = windows.SEM_FAILCRITICALERRORS | windows.SEM_NOGPFAULTERRORBOX | windows.SEM_NOOPENFILEERRORBOX

	werFlagNoHeap = 0x01 // WER_FAULT_REPORTING_FLAG_NOHEAP
	werFlagNoUI   = 0x20 // WER_FAULT_REPORTING_NO_UI

	hrAlreadyExists = 0x800700B7 // HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)

	// processAllAccess is PROCESS_ALL_ACCESS from winnt.h including the
	// standard rights; the x/sys/windows constant lacks them (0xFFFF).
	processAllAccess = 0x001FFFFF

	// userProcessAccess is the user's access to its own Keyer process.
	userProcessAccess = windows.PROCESS_QUERY_LIMITED_INFORMATION | windows.SYNCHRONIZE |
		windows.PROCESS_TERMINATE | windows.READ_CONTROL
	// serviceProcessAccess is granted to LOCAL SERVICE and NETWORK SERVICE.
	serviceProcessAccess = windows.PROCESS_QUERY_LIMITED_INFORMATION | windows.SYNCHRONIZE
	// DangerousProcessAccess are the rights that expose process memory or
	// control.
	DangerousProcessAccess = windows.PROCESS_VM_READ | windows.PROCESS_VM_WRITE | windows.PROCESS_VM_OPERATION |
		windows.PROCESS_CREATE_THREAD | windows.PROCESS_DUP_HANDLE | windows.PROCESS_SET_INFORMATION |
		windows.PROCESS_SUSPEND_RESUME | windows.WRITE_DAC | windows.WRITE_OWNER |
		windows.GENERIC_ALL | windows.GENERIC_WRITE
)

// Harden enables the protection and verifies the DACL by reading it back.
func (WindowsHardener) Harden() error {
	var errs []error
	windows.SetErrorMode(errorMode)
	if procGetErrorMode.Find() == nil {
		if r, _, _ := procGetErrorMode.Call(); uint32(r)&errorMode != errorMode {
			errs = append(errs, errors.New("error mode not set"))
		}
	}
	if err := procWerSetFlags.Find(); err != nil {
		errs = append(errs, fmt.Errorf("WerSetFlags: %w", err))
	} else if r, _, _ := procWerSetFlags.Call(werFlagNoHeap | werFlagNoUI); r != 0 {
		errs = append(errs, fmt.Errorf("WerSetFlags: HRESULT 0x%08X", uint32(r)))
	}
	if err := werExclude(); err != nil {
		errs = append(errs, err)
	}
	if err := restrictProcessDACL(); err != nil {
		errs = append(errs, fmt.Errorf("process DACL: %w", err))
	} else if err := verifyProcessDACL(); err != nil {
		errs = append(errs, fmt.Errorf("process DACL: %w", err))
	}
	return errors.Join(errs...)
}

func werExclude() error {
	if err := procWerAddExcludedApp.Find(); err != nil {
		return fmt.Errorf("WerAddExcludedApplication: %w", err)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(filepath.Base(exe))
	if err != nil {
		return err
	}
	r, _, _ := procWerAddExcludedApp.Call(uintptr(unsafe.Pointer(name)), 0)
	if r != 0 && uint32(r) != hrAlreadyExists {
		return fmt.Errorf("WerAddExcludedApplication: HRESULT 0x%08X", uint32(r))
	}
	return nil
}

func currentUserSID() (*windows.SID, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return tu.User.Sid.Copy()
}

func grant(sid *windows.SID, mask uint32, kind windows.TRUSTEE_TYPE) windows.EXPLICIT_ACCESS {
	return windows.EXPLICIT_ACCESS{
		AccessPermissions: windows.ACCESS_MASK(mask),
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  kind,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}
}

func restrictProcessDACL() error {
	user, err := currentUserSID()
	if err != nil {
		return err
	}
	well := func(t windows.WELL_KNOWN_SID_TYPE) (*windows.SID, error) { return windows.CreateWellKnownSid(t) }
	system, err := well(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	admins, err := well(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	owner, err := well(windows.WinCreatorOwnerRightsSid)
	if err != nil {
		return err
	}
	local, err := well(windows.WinLocalServiceSid)
	if err != nil {
		return err
	}
	network, err := well(windows.WinNetworkServiceSid)
	if err != nil {
		return err
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{
		grant(system, processAllAccess, windows.TRUSTEE_IS_WELL_KNOWN_GROUP),
		grant(admins, processAllAccess, windows.TRUSTEE_IS_WELL_KNOWN_GROUP),
		grant(user, userProcessAccess, windows.TRUSTEE_IS_USER),
		grant(owner, userProcessAccess, windows.TRUSTEE_IS_WELL_KNOWN_GROUP),
		grant(local, serviceProcessAccess, windows.TRUSTEE_IS_WELL_KNOWN_GROUP),
		grant(network, serviceProcessAccess, windows.TRUSTEE_IS_WELL_KNOWN_GROUP),
	}, nil)
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(windows.CurrentProcess(), windows.SE_KERNEL_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

// verifyProcessDACL checks that the DACL is protected from inheritance and
// that only SYSTEM and administrators hold dangerous rights.
func verifyProcessDACL() error {
	sd, err := windows.GetSecurityInfo(windows.CurrentProcess(), windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	ctl, _, err := sd.Control()
	if err != nil {
		return err
	}
	if ctl&windows.SE_DACL_PROTECTED == 0 {
		return errors.New("DACL not protected")
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if dacl == nil {
		return errors.New("DACL is null: access open to everyone")
	}
	system, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	admins, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return err
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if sid.Equals(system) || sid.Equals(admins) {
			continue
		}
		if uint32(ace.Mask)&DangerousProcessAccess != 0 {
			return fmt.Errorf("%s still has rights 0x%08X", sid.String(), uint32(ace.Mask)&DangerousProcessAccess)
		}
	}
	return nil
}

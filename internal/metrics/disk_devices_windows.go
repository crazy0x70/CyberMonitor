//go:build windows

package metrics

import (
	"cmp"
	"context"
	"errors"
	"runtime"
	"slices"
	"strings"
	"sync"
	"unsafe"

	"github.com/shirou/gopsutil/v4/disk"
	"golang.org/x/sys/windows"
)

const (
	ioctlStorageGetDeviceNumber     = 0x002D1080
	ioctlVolumeGetVolumeDiskExtents = 0x00560000
	ioctlDiskPerformance            = 0x00070020
	ntStatusSuccess                 = 0x00000000
	ntStatusMoreEntries             = 0x00000105
	ntStatusBufferOverflow          = 0x80000005
	ntStatusBufferTooSmall          = 0xC0000023
)

var (
	procWNetGetConnection     = windows.NewLazySystemDLL("mpr.dll").NewProc("WNetGetConnectionW")
	modNtdll                  = windows.NewLazySystemDLL("ntdll.dll")
	procNtOpenDirectoryObject = modNtdll.NewProc("NtOpenDirectoryObject")
	procNtQueryDirectoryObj   = modNtdll.NewProc("NtQueryDirectoryObject")
	procNtOpenSymLinkObject   = modNtdll.NewProc("NtOpenSymbolicLinkObject")
	procNtQuerySymLinkObject  = modNtdll.NewProc("NtQuerySymbolicLinkObject")
	procNtClose               = modNtdll.NewProc("NtClose")
	inFlightWinDriveMu        sync.Mutex
	inFlightWinDriveStats     = make(map[string]*inFlightSlot[windowsDriveProbeResult])
)

type (
	storageDeviceNumber    struct{ DeviceType, DeviceNumber, PartitionNumber uint32 }
	windowsDiskPerformance struct {
		BytesRead, BytesWritten, ReadTime, WriteTime, IdleTime int64
		ReadCount, WriteCount, QueueDepth, SplitCount          uint32
		QueryTime                                              int64
		StorageDeviceNumber                                    uint32
		StorageManagerName                                     [8]uint16
		alignmentPadding                                       uint32
	}
	ntObjectDirectoryInformation struct{ Name, TypeName windows.NTUnicodeString }
	ntDirEntry                   struct{ name, typeName string }
	windowsDriveProbeResult      struct {
		volumeName, fileSystem, providerName string
		driveType                            int
		total, free                          uint64
		hasPhysicalDiskNum, ok               bool
		physicalDiskNum                      uint32
		physicalDiskNums                     []uint32
	}
	windowsDriveScanTarget struct {
		key, name, statRoot, ioctlPath, localName, dosDev string
		driveType                                         int
		isGlobalRoot                                      bool
	}
)

func openWinDeviceHandle(path string) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	return windows.CreateFile(p, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
}
func winDriveType(root string) (uint32, bool) {
	p, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return 0, false
	}
	return windows.GetDriveType(p), true
}
func isWindowsSkippedPartition(mountpoint string) bool {
	t := strings.TrimSpace(mountpoint)
	driveName, ok := parseWinDriveLetter(t)
	if !ok || strings.TrimRight(t[2:], `\/`) != "" {
		return false
	}
	dos := queryWindowsDosDevice(driveName)
	dt, hasDT := winDriveType(driveName + `\`)
	return isSkippedWinDos(dos) || (hasDT && (dt == windows.DRIVE_NO_ROOT_DIR || dt == windows.DRIVE_CDROM || dt == windows.DRIVE_RAMDISK || dt == windows.DRIVE_REMOTE || (dt == windows.DRIVE_UNKNOWN && strings.TrimSpace(dos) == "")))
}
func queryWindowsDosDevice(deviceName string) string {
	namePtr, err := windows.UTF16PtrFromString(deviceName)
	if err != nil {
		return ""
	}
	for buf := make([]uint16, 512); len(buf) <= 2048; buf = make([]uint16, len(buf)*2) {
		if n, err := windows.QueryDosDevice(namePtr, &buf[0], uint32(len(buf))); err == nil && n > 0 {
			return windows.UTF16ToString(buf[:n])
		} else if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
			break
		}
	}
	return ""
}
func queryWindowsVolumeDiskNumbers(volumeDevicePath, dosDev string) []uint32 {
	allowSingle := strings.TrimSpace(dosDev) == "" || isWindowsPhysicalHarddiskDosDevice(dosDev)
	handle, err := openWinDeviceHandle(volumeDevicePath)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(handle)
	for attempt, buf := 0, make([]byte, 8+16*24); attempt < 2; attempt++ {
		var ret uint32
		ioErr := windows.DeviceIoControl(handle, ioctlVolumeGetVolumeDiskExtents, nil, 0, &buf[0], uint32(len(buf)), &ret, nil)
		extents, needed, ok := parseWindowsVolumeDiskExtents(buf, ret)
		if ioErr == nil {
			if ok && (len(extents) >= 2 || (len(extents) == 1 && allowSingle)) {
				return extents
			}
			break
		}
		if attempt == 0 && (errors.Is(ioErr, windows.ERROR_MORE_DATA) || errors.Is(ioErr, windows.ERROR_INSUFFICIENT_BUFFER)) && needed > 16 && needed <= 256 {
			buf = make([]byte, 8+int(needed)*24)
			continue
		}
		break
	}
	var sdn storageDeviceNumber
	var ret uint32
	if allowSingle && windows.DeviceIoControl(handle, ioctlStorageGetDeviceNumber, nil, 0, (*byte)(unsafe.Pointer(&sdn)), uint32(unsafe.Sizeof(sdn)), &ret, nil) == nil && sdn.DeviceType == 7 {
		return []uint32{sdn.DeviceNumber}
	}
	return nil
}
func queryWindowsNetConnection(localName string) string {
	localPtr, err := windows.UTF16PtrFromString(localName)
	if err != nil || procWNetGetConnection.Find() != nil {
		return ""
	}
	for bufLen, i := uint32(260), 0; i < 2; i++ {
		buf := make([]uint16, bufLen)
		if r1, _, _ := procWNetGetConnection.Call(uintptr(unsafe.Pointer(localPtr)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&bufLen))); r1 == 0 {
			return strings.TrimSpace(windows.UTF16ToString(buf))
		} else if r1 != uintptr(windows.ERROR_MORE_DATA) || bufLen == 0 || bufLen > 4096 {
			break
		}
	}
	return ""
}
func splitWindowsUTF16MultiString(buf []uint16) []string {
	var out []string
	for start, i := 0, 0; i < len(buf); i++ {
		if buf[i] == 0 {
			if i == start {
				break
			}
			out, start = append(out, windows.UTF16ToString(buf[start:i])), i+1
		}
	}
	return out
}
func listWindowsLogicalDriveRoots() []string {
	for buf := make([]uint16, 256); ; {
		n, err := windows.GetLogicalDriveStrings(uint32(len(buf)), &buf[0])
		if err != nil || n == 0 {
			return nil
		}
		if int(n) < len(buf) {
			return splitWindowsUTF16MultiString(buf[:n])
		}
		buf = make([]uint16, n+2)
	}
}
func queryWindowsVolumeInfo(rootPath string) (volName, fsType string, flags uint32, ok bool) {
	rootPtr, err := windows.UTF16PtrFromString(rootPath)
	if err != nil {
		return "", "", 0, false
	}
	volBuf, fsBuf := make([]uint16, windows.MAX_PATH+1), make([]uint16, windows.MAX_PATH+1)
	var serial, maxComp uint32
	if windows.GetVolumeInformation(rootPtr, &volBuf[0], uint32(len(volBuf)), &serial, &maxComp, &flags, &fsBuf[0], uint32(len(fsBuf))) != nil {
		return "", "", 0, false
	}
	return strings.TrimSpace(windows.UTF16ToString(volBuf)), strings.TrimSpace(windows.UTF16ToString(fsBuf)), flags, true
}
func forEachWinPhysicalDrive(physDriveKeys, seenPaths, seenDos map[string]struct{}, fn func(driveName, statRoot string) bool) {
	for _, root := range listWindowsLogicalDriveRoots() {
		driveName, ok := parseWinDriveLetter(root)
		if !ok {
			continue
		}
		if seenPaths != nil {
			seenPaths[driveName] = struct{}{}
		}
		dosDev := queryWindowsDosDevice(driveName)
		dosKey := trimLower(dosDev)
		if !isWindowsLocalPhysicalCandidate(driveName, dosDev, physDriveKeys) || (dosKey != "" && hasKey(seenDos, dosKey)) {
			continue
		}
		if fn(driveName, driveName+`\`) && dosKey != "" {
			seenDos[dosKey] = struct{}{}
		}
	}
}
func forEachUnrepresentedFolderVolume(ctx context.Context, seenPaths, seenDos map[string]struct{}, visit func(volGUID, dosDev, cleaned, key string) bool) {
	volBuf := make([]uint16, windows.MAX_PATH+1)
	handle, err := windows.FindFirstVolume(&volBuf[0], uint32(len(volBuf)))
	if err != nil || handle == windows.InvalidHandle {
		return
	}
	defer windows.FindVolumeClose(handle)
	for ctx == nil || ctx.Err() == nil {
		volGUID := strings.TrimSpace(windows.UTF16ToString(volBuf))
		var mountPaths []string
		if volPtr, err := windows.UTF16PtrFromString(volGUID); volGUID != "" && err == nil {
			var needed uint32
			if err = windows.GetVolumePathNamesForVolumeName(volPtr, nil, 0, &needed); (err == nil || errors.Is(err, windows.ERROR_MORE_DATA)) && needed > 0 && needed <= 32768 {
				if buf := make([]uint16, needed); windows.GetVolumePathNamesForVolumeName(volPtr, &buf[0], needed, &needed) == nil {
					mountPaths = splitWindowsUTF16MultiString(buf)
				}
			}
		}
		represented := slices.ContainsFunc(mountPaths, func(mp string) bool {
			c := strings.TrimRight(strings.TrimSpace(mp), `\`)
			return len(c) >= 2 && c[1] == ':' && hasKey(seenPaths, strings.ToUpper(c))
		})
		if len(mountPaths) > 0 && !represented {
			dosDev := ""
			if dosKeyName := strings.TrimRight(strings.TrimPrefix(volGUID, `\\?\`), `\`); dosKeyName != "" {
				dosDev = queryWindowsDosDevice(dosKeyName)
			}
			if dosNorm := trimLower(dosDev); dosNorm == "" || !hasKey(seenDos, dosNorm) {
				for _, mp := range mountPaths {
					cleaned := strings.TrimRight(strings.TrimSpace(mp), `\`)
					key := strings.ToUpper(cleaned)
					if len(cleaned) > 2 && cleaned[1] == ':' && cleaned[2] == '\\' && !hasKey(seenPaths, key) && visit(volGUID, dosDev, cleaned, key) {
						seenPaths[key] = struct{}{}
						if dosNorm != "" {
							seenDos[dosNorm] = struct{}{}
						}
						break
					}
				}
			}
		}
		clear(volBuf)
		if windows.FindNextVolume(handle, &volBuf[0], uint32(len(volBuf))) != nil {
			return
		}
	}
}
func listLocalPartitions(physDriveKeys map[string]struct{}) ([]disk.PartitionStat, error) {
	seenPaths, seenDos := make(map[string]struct{}), make(map[string]struct{})
	var parts []disk.PartitionStat
	addPart := func(name, statRoot string) bool {
		_, fstype, flags, ok := queryWindowsVolumeInfo(statRoot)
		if !ok {
			return false
		}
		opts := pick(flags&0x00000010 != 0, []string{pick(flags&0x00080000 != 0, "ro", "rw"), "compress"}, []string{pick(flags&0x00080000 != 0, "ro", "rw")})
		parts = append(parts, disk.PartitionStat{Device: name, Mountpoint: name, Fstype: fstype, Opts: opts})
		return true
	}
	forEachWinPhysicalDrive(physDriveKeys, seenPaths, seenDos, func(driveName, statRoot string) bool {
		dt, ok := winDriveType(statRoot)
		return ok && (dt == windows.DRIVE_FIXED || dt == windows.DRIVE_REMOVABLE) && addPart(driveName, statRoot)
	})
	forEachUnrepresentedFolderVolume(nil, seenPaths, seenDos, func(_, dosDev, cleaned, _ string) bool {
		return isWindowsLocalPhysicalCandidate(cleaned, dosDev, physDriveKeys) && addPart(cleaned, cleaned+`\`)
	})
	return parts, nil
}
func readLocalDiskIOCounters(physDriveKeys map[string]struct{}) (map[string]disk.IOCountersStat, error) {
	drivemap, seenDos := make(map[string]disk.IOCountersStat), make(map[string]struct{})
	forEachWinPhysicalDrive(physDriveKeys, nil, seenDos, func(driveName, statRoot string) bool {
		dt, ok := winDriveType(statRoot)
		if !ok || dt != windows.DRIVE_FIXED {
			return false
		}
		handle, err := openWinDeviceHandle(`\\.\` + driveName)
		if err != nil {
			return false
		}
		var perf windowsDiskPerformance
		var ret uint32
		ioErr := windows.DeviceIoControl(handle, ioctlDiskPerformance, nil, 0, (*byte)(unsafe.Pointer(&perf)), uint32(unsafe.Sizeof(perf)), &ret, nil)
		_ = windows.CloseHandle(handle)
		if ioErr != nil {
			return false
		}
		drivemap[driveName] = disk.IOCountersStat{ReadBytes: uint64(max(perf.BytesRead, 0)), WriteBytes: uint64(max(perf.BytesWritten, 0)), ReadCount: uint64(perf.ReadCount), WriteCount: uint64(perf.WriteCount), ReadTime: uint64(max(perf.ReadTime/10000/1000, 0)), WriteTime: uint64(max(perf.WriteTime/10000/1000, 0)), Name: driveName}
		return true
	})
	return drivemap, nil
}
func ntCloseHandle(h windows.Handle) {
	if h != 0 && h != windows.InvalidHandle {
		if procNtClose.Find() == nil {
			_, _, _ = procNtClose.Call(uintptr(h))
		} else {
			_ = windows.CloseHandle(h)
		}
	}
}
func ntOpenObject(proc *windows.LazyProc, root windows.Handle, name string, access uint32) (windows.Handle, bool) {
	uName, err := windows.NewNTUnicodeString(name)
	if err != nil || proc.Find() != nil {
		return 0, false
	}
	oa := windows.OBJECT_ATTRIBUTES{Length: uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})), RootDirectory: root, ObjectName: uName, Attributes: windows.OBJ_CASE_INSENSITIVE}
	var handle windows.Handle
	r1, _, _ := proc.Call(uintptr(unsafe.Pointer(&handle)), uintptr(access), uintptr(unsafe.Pointer(&oa)))
	runtime.KeepAlive(&oa)
	runtime.KeepAlive(uName)
	return handle, uint32(r1) == ntStatusSuccess && handle != 0 && handle != windows.InvalidHandle
}
func safeNTUnicodeStringInBuffer(buf []byte, bufStart uintptr, u windows.NTUnicodeString) string {
	ptr := uintptr(unsafe.Pointer(u.Buffer))
	if u.Buffer == nil || u.Length < 2 || u.Length%2 != 0 || ptr < bufStart || ptr-bufStart >= uintptr(len(buf)) || uintptr(u.Length) > uintptr(len(buf))-(ptr-bufStart) {
		return ""
	}
	return decodeUTF16LEBytes(buf[ptr-bufStart : ptr-bufStart+uintptr(u.Length)])
}
func ntListDirectoryEntries(dirHandle windows.Handle) []ntDirEntry {
	if procNtQueryDirectoryObj.Find() != nil || dirHandle == 0 || dirHandle == windows.InvalidHandle {
		return nil
	}
	buf, restart, ctxIdx := make([]byte, 8192), uintptr(1), uint32(0)
	var entries []ntDirEntry
	for page := 0; page < 256 && len(entries) < 2048; page++ {
		clear(buf)
		var retLen uint32
		r1, _, _ := procNtQueryDirectoryObj.Call(uintptr(dirHandle), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, restart, uintptr(unsafe.Pointer(&ctxIdx)), uintptr(unsafe.Pointer(&retLen)))
		st := uint32(r1)
		if st == ntStatusBufferTooSmall || st == ntStatusBufferOverflow {
			if len(buf) >= 65536 {
				break
			}
			buf = make([]byte, min(max(len(buf)*2, int(retLen)), 65536))
			continue
		} else if st != ntStatusSuccess && st != ntStatusMoreEntries {
			break
		}
		base, entrySize := unsafe.Pointer(&buf[0]), unsafe.Sizeof(ntObjectDirectoryInformation{})
		for off := uintptr(0); off+entrySize <= uintptr(len(buf)) && len(entries) < 2048; off += entrySize {
			info := (*ntObjectDirectoryInformation)(unsafe.Add(base, off))
			if info.Name.Buffer == nil && info.TypeName.Buffer == nil {
				break
			}
			if name := strings.TrimSpace(safeNTUnicodeStringInBuffer(buf, uintptr(base), info.Name)); name != "" {
				entries = append(entries, ntDirEntry{name, strings.TrimSpace(safeNTUnicodeStringInBuffer(buf, uintptr(base), info.TypeName))})
			}
		}
		runtime.KeepAlive(buf)
		restart = 0
		if st == ntStatusSuccess {
			break
		}
	}
	return entries
}
func ntQuerySymbolicLinkTarget(root windows.Handle, name string) (string, bool) {
	handle, ok := ntOpenObject(procNtOpenSymLinkObject, root, name, 0x0001)
	if !ok || procNtQuerySymLinkObject.Find() != nil {
		ntCloseHandle(handle)
		return "", false
	}
	defer ntCloseHandle(handle)
	for buf, i := make([]uint16, 512), 0; i < 2; i++ {
		target := windows.NTUnicodeString{MaximumLength: uint16(len(buf) * 2), Buffer: &buf[0]}
		var retLen uint32
		r1, _, _ := procNtQuerySymLinkObject.Call(uintptr(handle), uintptr(unsafe.Pointer(&target)), uintptr(unsafe.Pointer(&retLen)))
		if st := uint32(r1); st == ntStatusSuccess {
			res := strings.TrimSpace(windows.UTF16ToString(buf[:min(int(target.Length/2), len(buf))]))
			runtime.KeepAlive(buf)
			return res, true
		} else if st == ntStatusBufferTooSmall && retLen > 0 && retLen <= 32766 {
			buf = make([]uint16, min(int(retLen/2)+2, 16383))
			continue
		}
		break
	}
	return "", false
}
func discoverWindowsUserSessionDriveTargets(ctx context.Context, seenCurrentLetters, seenDosDevices map[string]struct{}) []windowsDriveScanTarget {
	rootDir, ok := ntOpenObject(procNtOpenDirectoryObject, 0, `\Sessions\0\DosDevices`, 0x0003)
	if !ok {
		return nil
	}
	defer ntCloseHandle(rootDir)
	type luidItem struct {
		name   string
		hi, lo uint32
	}
	var luids []luidItem
	for _, e := range ntListDirectoryEntries(rootDir) {
		if hi, lo, ok := parseWindowsLogonLUID(e.name); ok && strings.EqualFold(e.typeName, "Directory") {
			luids = append(luids, luidItem{e.name, hi, lo})
		}
	}
	slices.SortFunc(luids, func(a, b luidItem) int {
		return cmp.Or(cmp.Compare(b.hi, a.hi), cmp.Compare(b.lo, a.lo), cmp.Compare(b.name, a.name))
	})
	var targets []windowsDriveScanTarget
	seenEmptyDosLetters := make(map[string]struct{})
	for _, item := range luids {
		if (ctx != nil && ctx.Err() != nil) || len(targets) >= 64 {
			break
		}
		luidDir, ok := ntOpenObject(procNtOpenDirectoryObject, rootDir, item.name, 0x0003)
		if !ok {
			continue
		}
		symEntries := ntListDirectoryEntries(luidDir)
		slices.SortFunc(symEntries, func(a, b ntDirEntry) int { return cmp.Compare(strings.ToUpper(a.name), strings.ToUpper(b.name)) })
		for _, sym := range symEntries {
			if (ctx != nil && ctx.Err() != nil) || len(targets) >= 64 {
				break
			}
			driveName, ok := parseWinDriveLetter(sym.name)
			if !ok || len(sym.name) != 2 || !strings.EqualFold(sym.typeName, "SymbolicLink") || hasKey(seenCurrentLetters, driveName) {
				continue
			}
			if dosDev, ok := ntQuerySymbolicLinkTarget(luidDir, sym.name); ok && !isSkippedWinDos(dosDev) {
				if dosKey := trimLower(dosDev); (dosKey != "" && markSeen(seenDosDevices, dosKey)) || (dosKey == "" && markSeen(seenEmptyDosLetters, driveName)) {
					ntPrefix := `\\?\GLOBALROOT\Sessions\0\DosDevices\` + item.name + `\` + driveName
					targets = append(targets, windowsDriveScanTarget{"session:" + item.name + ":" + driveName, driveName, ntPrefix + `\`, ntPrefix, "", dosDev, -1, true})
				}
			}
		}
		ntCloseHandle(luidDir)
	}
	return targets
}
func probeWindowsDriveStatsDirect(t windowsDriveScanTarget) windowsDriveProbeResult {
	rootPtr, err := windows.UTF16PtrFromString(t.statRoot)
	if err != nil {
		return windowsDriveProbeResult{}
	}
	dt := t.driveType
	if dt < 0 {
		dt = int(windows.GetDriveType(rootPtr))
		if dt == windows.DRIVE_CDROM || dt == windows.DRIVE_RAMDISK || (!t.isGlobalRoot && (dt == windows.DRIVE_NO_ROOT_DIR || (dt != windows.DRIVE_REMOVABLE && dt != windows.DRIVE_FIXED && dt != windows.DRIVE_REMOTE && (dt != windows.DRIVE_UNKNOWN || strings.TrimSpace(t.dosDev) == "")))) {
			return windowsDriveProbeResult{}
		}
		if t.isGlobalRoot && (dt == windows.DRIVE_NO_ROOT_DIR || dt == windows.DRIVE_UNKNOWN) {
			dt = inferWindowsDriveTypeFromDosDevice(t.dosDev)
		}
	}
	var freeAvail, total, free uint64
	if err := windows.GetDiskFreeSpaceEx(rootPtr, &freeAvail, &total, &free); err != nil {
		if !errors.Is(err, windows.ERROR_INVALID_FUNCTION) && !errors.Is(err, windows.ERROR_NOT_SUPPORTED) {
			return windowsDriveProbeResult{}
		}
		total, free = 0, 0
	}
	volName, fsName, _, _ := queryWindowsVolumeInfo(t.statRoot)
	if total == 0 && volName == "" && fsName == "" {
		return windowsDriveProbeResult{}
	}
	provider := ""
	if dt == windows.DRIVE_REMOTE && t.localName != "" {
		provider = queryWindowsNetConnection(t.localName)
	}
	res := windowsDriveProbeResult{volumeName: volName, fileSystem: fsName, providerName: cmp.Or(provider, extractWindowsUNCFromDosDevice(t.dosDev)), driveType: dt, total: total, free: min(free, total), ok: true}
	if (dt == windows.DRIVE_FIXED || dt == windows.DRIVE_REMOVABLE) && t.ioctlPath != "" {
		if nums := queryWindowsVolumeDiskNumbers(t.ioctlPath, t.dosDev); len(nums) > 0 {
			res.hasPhysicalDiskNum, res.physicalDiskNum, res.physicalDiskNums = true, nums[0], nums
		}
	}
	return res
}
func scanWindowsLogicalDrives(ctx context.Context) []windowsLogicalDriveInfo {
	ctx = cmp.Or(ctx, context.Background())
	roots := listWindowsLogicalDriveRoots()
	targets, seen, seenLetters, seenDos := make([]windowsDriveScanTarget, 0, len(roots)), make(map[string]struct{}, len(roots)), make(map[string]struct{}, len(roots)), make(map[string]struct{}, len(roots))
	for _, root := range roots {
		if ctx.Err() != nil {
			break
		}
		if driveName, ok := parseWinDriveLetter(root); ok {
			seenLetters[driveName], seen[driveName] = struct{}{}, struct{}{}
			dosDev := queryWindowsDosDevice(driveName)
			if dosKey := trimLower(dosDev); dosKey != "" {
				seenDos[dosKey] = struct{}{}
			}
			if !isSkippedWinDos(dosDev) {
				targets = append(targets, windowsDriveScanTarget{driveName, driveName, driveName + `\`, `\\.\` + driveName, driveName, dosDev, -1, false})
			}
		}
	}
	if ctx.Err() == nil {
		targets = append(targets, discoverWindowsUserSessionDriveTargets(ctx, seenLetters, seenDos)...)
	}
	forEachUnrepresentedFolderVolume(ctx, seen, seenDos, func(volGUID, dosDev, cleaned, key string) bool {
		if isSkippedWinDos(dosDev) {
			return false
		}
		targets = append(targets, windowsDriveScanTarget{key, cleaned, cleaned + `\`, strings.TrimRight(volGUID, `\`), "", dosDev, windows.DRIVE_FIXED, false})
		return true
	})
	rawDrives := runBounded(ctx, targets, 8, func(callCtx context.Context, t windowsDriveScanTarget) (windowsLogicalDriveInfo, bool) {
		res, err := runInFlight(callCtx, &inFlightWinDriveMu, inFlightWinDriveStats, t.key, remoteMountStatTimeout, func() (windowsDriveProbeResult, error) { return probeWindowsDriveStatsDirect(t), nil })
		if err != nil || !res.ok {
			return windowsLogicalDriveInfo{}, false
		}
		return windowsLogicalDriveInfo{t.name, res.volumeName, res.fileSystem, res.providerName, t.dosDev, res.driveType, res.total, res.free, res.hasPhysicalDiskNum, res.physicalDiskNum, res.physicalDiskNums}, true
	})
	drives, seenNames := make([]windowsLogicalDriveInfo, 0, len(rawDrives)), make(map[string]struct{}, len(rawDrives))
	for _, d := range rawDrives {
		if nk := normalizeMountpointKey(d.Name); nk == "" || markSeen(seenNames, nk) {
			drives = append(drives, d)
		}
	}
	return drives
}

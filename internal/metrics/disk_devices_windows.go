//go:build windows

package metrics

import (
	"context"
	"errors"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/shirou/gopsutil/v4/disk"
	"golang.org/x/sys/windows"
)

const (
	ioctlStorageGetDeviceNumber     = 0x002D1080
	ioctlVolumeGetVolumeDiskExtents = 0x00560000
	ioctlDiskPerformance            = 0x00070020
	winFileDeviceDisk               = 7

	ntDirectoryQuery       = 0x0001
	ntDirectoryTraverse    = 0x0002
	ntSymbolicLinkQuery    = 0x0001
	ntStatusSuccess        = 0x00000000
	ntStatusMoreEntries    = 0x00000105
	ntStatusNoMoreEntries  = 0x8000001A
	ntStatusBufferOverflow = 0x80000005
	ntStatusBufferTooSmall = 0xC0000023

	winFileReadOnlyVolume = 0x00080000
	winFileCompression    = 0x00000010
)

var (
	modMpr                    = windows.NewLazySystemDLL("mpr.dll")
	procWNetGetConnection     = modMpr.NewProc("WNetGetConnectionW")
	modNtdll                  = windows.NewLazySystemDLL("ntdll.dll")
	procNtOpenDirectoryObject = modNtdll.NewProc("NtOpenDirectoryObject")
	procNtQueryDirectoryObj   = modNtdll.NewProc("NtQueryDirectoryObject")
	procNtOpenSymLinkObject   = modNtdll.NewProc("NtOpenSymbolicLinkObject")
	procNtQuerySymLinkObject  = modNtdll.NewProc("NtQuerySymbolicLinkObject")
	procNtClose               = modNtdll.NewProc("NtClose")
)

type storageDeviceNumber struct {
	DeviceType      uint32
	DeviceNumber    uint32
	PartitionNumber uint32
}

type windowsDiskPerformance struct {
	BytesRead           int64
	BytesWritten        int64
	ReadTime            int64
	WriteTime           int64
	IdleTime            int64
	ReadCount           uint32
	WriteCount          uint32
	QueueDepth          uint32
	SplitCount          uint32
	QueryTime           int64
	StorageDeviceNumber uint32
	StorageManagerName  [8]uint16
	alignmentPadding    uint32
}

type ntObjectDirectoryInformation struct {
	Name     windows.NTUnicodeString
	TypeName windows.NTUnicodeString
}

type ntDirEntry struct {
	name     string
	typeName string
}

type windowsDriveProbeResult struct {
	volumeName         string
	fileSystem         string
	providerName       string
	driveType          int
	total              uint64
	free               uint64
	hasPhysicalDiskNum bool
	physicalDiskNum    uint32
	physicalDiskNums   []uint32
	ok                 bool
}

type windowsDriveInFlight struct {
	done     chan struct{}
	timedOut bool
	result   windowsDriveProbeResult
}

var (
	inFlightWinDriveMu    sync.Mutex
	inFlightWinDriveStats = make(map[string]*windowsDriveInFlight)
)

// isWindowsSkippedPartition 跳过 subst 目录映射（\??\...）、VSS 卷影、光驱、RAMDisk 与远端网络盘，
// 防止宿主机本地目录映射、只读/内存卷在 stats.Disk 中重复计数，或网络盘在同步路径上阻塞心跳。
func isWindowsSkippedPartition(mountpoint string) bool {
	trimmed := strings.TrimSpace(mountpoint)
	if len(trimmed) < 2 || trimmed[1] != ':' {
		return false
	}
	letter := strings.ToUpper(trimmed[:1])
	if letter[0] < 'A' || letter[0] > 'Z' {
		return false
	}
	// 仅对盘符根路径（"X:" 或 "X:\"）判定 DriveType 与 DosDevice。
	rest := strings.TrimRight(trimmed[2:], `\/`)
	if rest != "" {
		return false
	}
	dos := queryWindowsDosDevice(letter + ":")
	if isWindowsSubstOrSystemDosDevice(dos) || isWindowsShadowCopyDosDevice(dos) {
		return true
	}
	root := letter + `:\`
	if rootPtr, err := windows.UTF16PtrFromString(root); err == nil {
		dt := windows.GetDriveType(rootPtr)
		if dt == windows.DRIVE_NO_ROOT_DIR || dt == windows.DRIVE_CDROM || dt == windows.DRIVE_RAMDISK || dt == windows.DRIVE_REMOTE {
			return true
		}
		if dt == windows.DRIVE_UNKNOWN && strings.TrimSpace(dos) == "" {
			return true
		}
	}
	return false
}

func queryWindowsDosDevice(deviceName string) string {
	namePtr, err := windows.UTF16PtrFromString(deviceName)
	if err != nil {
		return ""
	}
	buf := make([]uint16, 512)
	for range 3 {
		n, err := windows.QueryDosDevice(namePtr, &buf[0], uint32(len(buf)))
		if err == nil && n > 0 {
			return windows.UTF16ToString(buf[:n])
		}
		if errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
			buf = make([]uint16, len(buf)*2)
			continue
		}
		return ""
	}
	return ""
}

func queryWindowsStorageDeviceNumber(volumeDevicePath string) (uint32, bool) {
	pathPtr, err := windows.UTF16PtrFromString(volumeDevicePath)
	if err != nil {
		return 0, false
	}
	handle, err := windows.CreateFile(
		pathPtr,
		0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		0,
		0,
	)
	if err != nil {
		return 0, false
	}
	defer windows.CloseHandle(handle)

	var sdn storageDeviceNumber
	var bytesReturned uint32
	err = windows.DeviceIoControl(
		handle,
		ioctlStorageGetDeviceNumber,
		nil,
		0,
		(*byte)(unsafe.Pointer(&sdn)),
		uint32(unsafe.Sizeof(sdn)),
		&bytesReturned,
		nil,
	)
	if err != nil || sdn.DeviceType != winFileDeviceDisk {
		return 0, false
	}
	return sdn.DeviceNumber, true
}

func queryWindowsVolumeDiskExtents(volumeDevicePath string) ([]uint32, bool) {
	pathPtr, err := windows.UTF16PtrFromString(volumeDevicePath)
	if err != nil {
		return nil, false
	}
	handle, err := windows.CreateFile(
		pathPtr,
		0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		0,
		0,
	)
	if err != nil {
		return nil, false
	}
	defer windows.CloseHandle(handle)

	const (
		initialExtents = 16
		maxExtents     = 256
		headerSize     = 8
		extentSize     = 24
	)
	buf := make([]byte, headerSize+initialExtents*extentSize)
	for attempt := 0; attempt < 2; attempt++ {
		var bytesReturned uint32
		ioErr := windows.DeviceIoControl(
			handle,
			ioctlVolumeGetVolumeDiskExtents,
			nil,
			0,
			&buf[0],
			uint32(len(buf)),
			&bytesReturned,
			nil,
		)
		if ioErr == nil {
			nums, _, ok := parseWindowsVolumeDiskExtents(buf, bytesReturned)
			return nums, ok
		}
		if attempt == 0 && (errors.Is(ioErr, windows.ERROR_MORE_DATA) || errors.Is(ioErr, windows.ERROR_INSUFFICIENT_BUFFER)) {
			_, neededCount, _ := parseWindowsVolumeDiskExtents(buf, bytesReturned)
			if neededCount > initialExtents && neededCount <= maxExtents {
				buf = make([]byte, headerSize+int(neededCount)*extentSize)
				continue
			}
		}
		return nil, false
	}
	return nil, false
}

func queryWindowsVolumeDiskNumbers(volumeDevicePath, dosDev string) []uint32 {
	allowSingleDisk := strings.TrimSpace(dosDev) == "" || isWindowsPhysicalHarddiskDosDevice(dosDev)
	if extents, ok := queryWindowsVolumeDiskExtents(volumeDevicePath); ok {
		// 跨越 2 块及以上物理盘的跨区卷/带区卷/镜像卷/RAID-5 无论 DosDevice 形式如何一律识别为物理多盘卷；
		// 单盘结果仅对 \Device\Harddisk* 或空 DosDevice 生效，防止 Dokan 等虚拟盘驱动伪造的单盘 extent 冲突。
		if len(extents) >= 2 || (len(extents) == 1 && allowSingleDisk) {
			return extents
		}
	}
	if allowSingleDisk {
		if diskNum, ok := queryWindowsStorageDeviceNumber(volumeDevicePath); ok {
			return []uint32{diskNum}
		}
	}
	return nil
}

func queryWindowsNetConnection(localName string) string {
	if procWNetGetConnection.Find() != nil {
		return ""
	}
	localPtr, err := windows.UTF16PtrFromString(localName)
	if err != nil {
		return ""
	}
	bufLen := uint32(260)
	for range 2 {
		buf := make([]uint16, bufLen)
		r1, _, _ := procWNetGetConnection.Call(
			uintptr(unsafe.Pointer(localPtr)),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&bufLen)),
		)
		if r1 == 0 {
			return strings.TrimSpace(windows.UTF16ToString(buf))
		}
		if r1 == uintptr(windows.ERROR_MORE_DATA) && bufLen > 0 && bufLen <= 4096 {
			continue
		}
		return ""
	}
	return ""
}

func splitWindowsUTF16MultiString(buf []uint16) []string {
	var out []string
	start := 0
	for i := 0; i < len(buf); i++ {
		if buf[i] != 0 {
			continue
		}
		if i == start {
			break
		}
		out = append(out, windows.UTF16ToString(buf[start:i]))
		start = i + 1
	}
	return out
}

func listWindowsLogicalDriveRoots() []string {
	buf := make([]uint16, 256)
	n, err := windows.GetLogicalDriveStrings(uint32(len(buf)), &buf[0])
	if err != nil || n == 0 {
		return nil
	}
	if int(n) >= len(buf) {
		buf = make([]uint16, n+2)
		n, err = windows.GetLogicalDriveStrings(uint32(len(buf)), &buf[0])
		if err != nil || n == 0 {
			return nil
		}
	}
	return splitWindowsUTF16MultiString(buf[:n])
}

func queryWindowsVolumeFSInfo(rootPath string) (fstype string, opts []string, ok bool) {
	rootPtr, err := windows.UTF16PtrFromString(rootPath)
	if err != nil {
		return "", nil, false
	}
	volBuf := make([]uint16, windows.MAX_PATH+1)
	fsBuf := make([]uint16, windows.MAX_PATH+1)
	var serial, maxComp, flags uint32
	if err := windows.GetVolumeInformation(
		rootPtr,
		&volBuf[0],
		uint32(len(volBuf)),
		&serial,
		&maxComp,
		&flags,
		&fsBuf[0],
		uint32(len(fsBuf)),
	); err != nil {
		return "", nil, false
	}
	opts = []string{"rw"}
	if flags&winFileReadOnlyVolume != 0 {
		opts = []string{"ro"}
	}
	if flags&winFileCompression != 0 {
		opts = append(opts, "compress")
	}
	return strings.TrimSpace(windows.UTF16ToString(fsBuf)), opts, true
}

// listLocalPartitions 仅枚举 Windows 本地物理盘分区（盘符与文件夹挂载卷），
// 严格先通过纯内存的 QueryDosDeviceW 过滤非物理/云盘/网络盘，避免 1s 心跳路径调用
// 阻塞的 gopsutil disk.Partitions(false) 触发失联云盘/FUSE 的 GetVolumeInformationW 卡死。
// 非物理程序挂载本地盘与网络盘统一交由带超时限制的异步 sampleMountedRemotePartitionsAt 路径采集。
func listLocalPartitions(physDriveKeys map[string]struct{}) ([]disk.PartitionStat, error) {
	roots := listWindowsLogicalDriveRoots()
	seenPaths := make(map[string]struct{}, len(roots))
	seenDos := make(map[string]struct{}, len(roots))
	parts := make([]disk.PartitionStat, 0, len(roots))

	for _, root := range roots {
		trimmed := strings.TrimSpace(root)
		if len(trimmed) < 2 || trimmed[1] != ':' {
			continue
		}
		letter := strings.ToUpper(trimmed[:1])
		if letter[0] < 'A' || letter[0] > 'Z' {
			continue
		}
		driveName := letter + ":"
		seenPaths[driveName] = struct{}{}

		dosDev := queryWindowsDosDevice(driveName)
		if !isWindowsLocalPhysicalCandidate(driveName, dosDev, physDriveKeys) {
			continue
		}
		dosKey := strings.ToLower(strings.TrimSpace(dosDev))
		if dosKey != "" {
			if _, dup := seenDos[dosKey]; dup {
				continue
			}
		}

		statRoot := driveName + `\`
		rootPtr, err := windows.UTF16PtrFromString(statRoot)
		if err != nil {
			continue
		}
		dt := windows.GetDriveType(rootPtr)
		if dt != windows.DRIVE_FIXED && dt != windows.DRIVE_REMOVABLE {
			continue
		}
		fstype, opts, ok := queryWindowsVolumeFSInfo(statRoot)
		if !ok {
			continue
		}
		if dosKey != "" {
			seenDos[dosKey] = struct{}{}
		}
		parts = append(parts, disk.PartitionStat{
			Device:     driveName,
			Mountpoint: driveName,
			Fstype:     fstype,
			Opts:       opts,
		})
	}

	// 补充扫描无盘符、挂载在本地文件夹路径的本地物理卷（如 C:\PhysicalMount），跳过非物理云盘文件夹挂载。
	volBuf := make([]uint16, windows.MAX_PATH+1)
	handle, err := windows.FindFirstVolume(&volBuf[0], uint32(len(volBuf)))
	if err == nil && handle != windows.InvalidHandle {
		defer windows.FindVolumeClose(handle)
		for {
			volGUID := strings.TrimSpace(windows.UTF16ToString(volBuf))
			if volGUID != "" {
				mountPaths := listWindowsVolumePaths(volGUID)
				alreadyRepresented := false
				for _, mp := range mountPaths {
					cleaned := strings.TrimRight(strings.TrimSpace(mp), `\`)
					if len(cleaned) >= 2 && cleaned[1] == ':' {
						if _, dup := seenPaths[strings.ToUpper(cleaned)]; dup {
							alreadyRepresented = true
							break
						}
					}
				}
				if !alreadyRepresented {
					dosKeyName := strings.TrimRight(strings.TrimPrefix(volGUID, `\\?\`), `\`)
					dosDev := ""
					if dosKeyName != "" {
						dosDev = queryWindowsDosDevice(dosKeyName)
					}
					dosNorm := strings.ToLower(strings.TrimSpace(dosDev))
					_, dupDos := seenDos[dosNorm]
					if dosNorm == "" {
						dupDos = false
					}
					if !dupDos {
						for _, mp := range mountPaths {
							cleaned := strings.TrimRight(strings.TrimSpace(mp), `\`)
							if len(cleaned) <= 2 || cleaned[1] != ':' || cleaned[2] != '\\' {
								continue
							}
							if !isWindowsLocalPhysicalCandidate(cleaned, dosDev, physDriveKeys) {
								continue
							}
							key := strings.ToUpper(cleaned)
							if _, dup := seenPaths[key]; dup {
								continue
							}
							fstype, opts, ok := queryWindowsVolumeFSInfo(cleaned + `\`)
							if !ok {
								continue
							}
							seenPaths[key] = struct{}{}
							if dosNorm != "" {
								seenDos[dosNorm] = struct{}{}
							}
							parts = append(parts, disk.PartitionStat{
								Device:     cleaned,
								Mountpoint: cleaned,
								Fstype:     fstype,
								Opts:       opts,
							})
							break
						}
					}
				}
			}
			for i := range volBuf {
				volBuf[i] = 0
			}
			if err := windows.FindNextVolume(handle, &volBuf[0], uint32(len(volBuf))); err != nil {
				break
			}
		}
	}

	return parts, nil
}

// readLocalDiskIOCounters 仅对本地物理固定盘调用 IOCTL_DISK_PERFORMANCE，
// 避免 gopsutil disk.IOCounters 在 DRIVE_FIXED 云盘/FUSE 上同步阻塞或因单盘错误中断全部统计，
// 同时避免 subst 盘符重复累加宿主盘 IO。
func readLocalDiskIOCounters(physDriveKeys map[string]struct{}) (map[string]disk.IOCountersStat, error) {
	roots := listWindowsLogicalDriveRoots()
	drivemap := make(map[string]disk.IOCountersStat, len(roots))
	seenDos := make(map[string]struct{}, len(roots))

	for _, root := range roots {
		trimmed := strings.TrimSpace(root)
		if len(trimmed) < 2 || trimmed[1] != ':' {
			continue
		}
		letter := strings.ToUpper(trimmed[:1])
		if letter[0] < 'A' || letter[0] > 'Z' {
			continue
		}
		driveName := letter + ":"
		dosDev := queryWindowsDosDevice(driveName)
		if !isWindowsLocalPhysicalCandidate(driveName, dosDev, physDriveKeys) {
			continue
		}
		dosKey := strings.ToLower(strings.TrimSpace(dosDev))
		if dosKey != "" {
			if _, dup := seenDos[dosKey]; dup {
				continue
			}
		}
		rootPtr, err := windows.UTF16PtrFromString(driveName + `\`)
		if err != nil || windows.GetDriveType(rootPtr) != windows.DRIVE_FIXED {
			continue
		}
		devPtr, err := windows.UTF16PtrFromString(`\\.\` + driveName)
		if err != nil {
			continue
		}
		handle, err := windows.CreateFile(
			devPtr,
			0,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			nil,
			windows.OPEN_EXISTING,
			0,
			0,
		)
		if err != nil {
			continue
		}
		var perf windowsDiskPerformance
		var returned uint32
		ioErr := windows.DeviceIoControl(
			handle,
			ioctlDiskPerformance,
			nil,
			0,
			(*byte)(unsafe.Pointer(&perf)),
			uint32(unsafe.Sizeof(perf)),
			&returned,
			nil,
		)
		_ = windows.CloseHandle(handle)
		if ioErr != nil {
			continue
		}
		if dosKey != "" {
			seenDos[dosKey] = struct{}{}
		}
		var readBytes, writeBytes, readTime, writeTime uint64
		if perf.BytesRead > 0 {
			readBytes = uint64(perf.BytesRead)
		}
		if perf.BytesWritten > 0 {
			writeBytes = uint64(perf.BytesWritten)
		}
		if perf.ReadTime > 0 {
			readTime = uint64(perf.ReadTime / 10000 / 1000)
		}
		if perf.WriteTime > 0 {
			writeTime = uint64(perf.WriteTime / 10000 / 1000)
		}
		drivemap[driveName] = disk.IOCountersStat{
			ReadBytes:  readBytes,
			WriteBytes: writeBytes,
			ReadCount:  uint64(perf.ReadCount),
			WriteCount: uint64(perf.WriteCount),
			ReadTime:   readTime,
			WriteTime:  writeTime,
			Name:       driveName,
		}
	}
	return drivemap, nil
}

func ntCloseHandle(h windows.Handle) {
	if h == 0 || h == windows.InvalidHandle {
		return
	}
	if procNtClose.Find() == nil {
		_, _, _ = procNtClose.Call(uintptr(h))
		return
	}
	_ = windows.CloseHandle(h)
}

func ntOpenDirectoryObject(root windows.Handle, name string, access uint32) (windows.Handle, bool) {
	if procNtOpenDirectoryObject.Find() != nil {
		return 0, false
	}
	uName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, false
	}
	oa := windows.OBJECT_ATTRIBUTES{
		Length:        uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory: root,
		ObjectName:    uName,
		Attributes:    windows.OBJ_CASE_INSENSITIVE,
	}
	var handle windows.Handle
	r1, _, _ := procNtOpenDirectoryObject.Call(
		uintptr(unsafe.Pointer(&handle)),
		uintptr(access),
		uintptr(unsafe.Pointer(&oa)),
	)
	runtime.KeepAlive(&oa)
	runtime.KeepAlive(uName)
	if uint32(r1) != ntStatusSuccess || handle == 0 || handle == windows.InvalidHandle {
		return 0, false
	}
	return handle, true
}

// safeNTUnicodeStringInBuffer 严格按 u.Length 从 buf 字节切片内解码 UTF-16LE，
// 避免调用 NTUnicodeString.String() 依赖 u.MaximumLength 引发越界/slice panic 或非对齐指针检查异常。
func safeNTUnicodeStringInBuffer(buf []byte, bufStart uintptr, u windows.NTUnicodeString) string {
	if u.Buffer == nil || u.Length < 2 || u.Length%2 != 0 {
		return ""
	}
	ptr := uintptr(unsafe.Pointer(u.Buffer))
	if ptr < bufStart {
		return ""
	}
	rel := ptr - bufStart
	byteLen := uintptr(u.Length)
	bufLen := uintptr(len(buf))
	if rel >= bufLen || byteLen > bufLen-rel {
		return ""
	}
	return decodeUTF16LEBytes(buf[rel : rel+byteLen])
}

func ntListDirectoryEntries(dirHandle windows.Handle) []ntDirEntry {
	if procNtQueryDirectoryObj.Find() != nil || dirHandle == 0 || dirHandle == windows.InvalidHandle {
		return nil
	}
	const (
		initialBufSize = 8192
		maxBufSize     = 65536
		maxPages       = 256
		maxEntries     = 2048
	)
	buf := make([]byte, initialBufSize)
	var ctxIdx uint32
	restart := uintptr(1)
	var entries []ntDirEntry

	for page := 0; page < maxPages && len(entries) < maxEntries; page++ {
		clear(buf)
		var retLen uint32
		r1, _, _ := procNtQueryDirectoryObj.Call(
			uintptr(dirHandle),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)),
			0, // ReturnSingleEntry = FALSE
			restart,
			uintptr(unsafe.Pointer(&ctxIdx)),
			uintptr(unsafe.Pointer(&retLen)),
		)
		st := uint32(r1)
		if st == ntStatusNoMoreEntries {
			break
		}
		if st == ntStatusBufferTooSmall || st == ntStatusBufferOverflow {
			if len(buf) >= maxBufSize {
				break
			}
			nextSize := len(buf) * 2
			if int(retLen) > nextSize && int(retLen) <= maxBufSize {
				nextSize = int(retLen)
			}
			if nextSize > maxBufSize {
				nextSize = maxBufSize
			}
			buf = make([]byte, nextSize)
			continue
		}
		if st != ntStatusSuccess && st != ntStatusMoreEntries {
			break
		}

		base := unsafe.Pointer(&buf[0])
		bufStart := uintptr(base)
		entrySize := unsafe.Sizeof(ntObjectDirectoryInformation{})
		for offset := uintptr(0); offset+entrySize <= uintptr(len(buf)) && len(entries) < maxEntries; offset += entrySize {
			info := (*ntObjectDirectoryInformation)(unsafe.Add(base, offset))
			if info.Name.Buffer == nil && info.TypeName.Buffer == nil {
				break
			}
			name := strings.TrimSpace(safeNTUnicodeStringInBuffer(buf, bufStart, info.Name))
			typeName := strings.TrimSpace(safeNTUnicodeStringInBuffer(buf, bufStart, info.TypeName))
			if name != "" {
				entries = append(entries, ntDirEntry{name: name, typeName: typeName})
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
	if procNtOpenSymLinkObject.Find() != nil || procNtQuerySymLinkObject.Find() != nil {
		return "", false
	}
	uName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return "", false
	}
	oa := windows.OBJECT_ATTRIBUTES{
		Length:        uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory: root,
		ObjectName:    uName,
		Attributes:    windows.OBJ_CASE_INSENSITIVE,
	}
	var handle windows.Handle
	r1, _, _ := procNtOpenSymLinkObject.Call(
		uintptr(unsafe.Pointer(&handle)),
		uintptr(ntSymbolicLinkQuery),
		uintptr(unsafe.Pointer(&oa)),
	)
	runtime.KeepAlive(&oa)
	runtime.KeepAlive(uName)
	if uint32(r1) != ntStatusSuccess || handle == 0 || handle == windows.InvalidHandle {
		return "", false
	}
	defer ntCloseHandle(handle)

	buf := make([]uint16, 512)
	for range 2 {
		target := windows.NTUnicodeString{
			Length:        0,
			MaximumLength: uint16(len(buf) * 2),
			Buffer:        &buf[0],
		}
		var retLen uint32
		r1, _, _ := procNtQuerySymLinkObject.Call(
			uintptr(handle),
			uintptr(unsafe.Pointer(&target)),
			uintptr(unsafe.Pointer(&retLen)),
		)
		st := uint32(r1)
		if st == ntStatusSuccess {
			n := int(target.Length / 2)
			if n > len(buf) {
				n = len(buf)
			}
			res := strings.TrimSpace(windows.UTF16ToString(buf[:n]))
			runtime.KeepAlive(buf)
			return res, true
		}
		if st == ntStatusBufferTooSmall && retLen > 0 && retLen <= 32766 {
			needed := int(retLen/2) + 2
			if needed*2 > 32766 {
				needed = 16383
			}
			buf = make([]uint16, needed)
			continue
		}
		return "", false
	}
	return "", false
}

// discoverWindowsUserSessionDriveTargets 通过 NT Object Manager 枚举 \Sessions\0\DosDevices\<LogonLUID>\<Letter>:
// 发现 LocalSystem (Session 0) 服务不可见的交互用户会话挂载盘（rclone/Alist/WinFsp/Dokan/CloudDrive2/RaiDrive 等）。
// 非提权交互运行时若无权打开 \Sessions\0\DosDevices 或其它用户 LUID 目录，会静默返回 nil。
func discoverWindowsUserSessionDriveTargets(
	ctx context.Context,
	seenCurrentLetters map[string]struct{},
	seenDosDevices map[string]struct{},
) []windowsDriveScanTarget {
	rootDir, ok := ntOpenDirectoryObject(0, `\Sessions\0\DosDevices`, ntDirectoryQuery|ntDirectoryTraverse)
	if !ok {
		return nil
	}
	defer ntCloseHandle(rootDir)

	luidEntries := ntListDirectoryEntries(rootDir)
	if len(luidEntries) == 0 {
		return nil
	}
	type luidItem struct {
		name string
		hi   uint32
		lo   uint32
	}
	luids := make([]luidItem, 0, len(luidEntries))
	for _, entry := range luidEntries {
		if !strings.EqualFold(entry.typeName, "Directory") {
			continue
		}
		if hi, lo, ok := parseWindowsLogonLUID(entry.name); ok {
			luids = append(luids, luidItem{name: entry.name, hi: hi, lo: lo})
		}
	}
	// 按 LUID 降序优先扫描最新登录会话，避免大量历史/残留会话挤占上限或抢占盘符。
	sort.Slice(luids, func(i, j int) bool {
		if luids[i].hi != luids[j].hi {
			return luids[i].hi > luids[j].hi
		}
		if luids[i].lo != luids[j].lo {
			return luids[i].lo > luids[j].lo
		}
		return luids[i].name > luids[j].name
	})

	const maxUserSessionTargets = 64
	var targets []windowsDriveScanTarget
	seenEmptyDosLetters := make(map[string]struct{})

	for _, item := range luids {
		luid := item.name
		if (ctx != nil && ctx.Err() != nil) || len(targets) >= maxUserSessionTargets {
			break
		}
		luidDir, ok := ntOpenDirectoryObject(rootDir, luid, ntDirectoryQuery|ntDirectoryTraverse)
		if !ok {
			continue
		}
		symEntries := ntListDirectoryEntries(luidDir)
		sort.Slice(symEntries, func(i, j int) bool {
			return strings.ToUpper(symEntries[i].name) < strings.ToUpper(symEntries[j].name)
		})
		for _, sym := range symEntries {
			if (ctx != nil && ctx.Err() != nil) || len(targets) >= maxUserSessionTargets {
				break
			}
			if !strings.EqualFold(sym.typeName, "SymbolicLink") {
				continue
			}
			if len(sym.name) != 2 || sym.name[1] != ':' {
				continue
			}
			ch := sym.name[0]
			if ch >= 'a' && ch <= 'z' {
				ch = ch - 'a' + 'A'
			}
			if ch < 'A' || ch > 'Z' {
				continue
			}
			driveName := string(ch) + ":"
			if _, inCurrent := seenCurrentLetters[driveName]; inCurrent {
				continue
			}
			dosDev, ok := ntQuerySymbolicLinkTarget(luidDir, sym.name)
			if !ok {
				continue
			}
			if isWindowsSubstOrSystemDosDevice(dosDev) || isWindowsShadowCopyDosDevice(dosDev) {
				continue
			}
			dosKey := strings.ToLower(strings.TrimSpace(dosDev))
			if dosKey != "" {
				if _, dup := seenDosDevices[dosKey]; dup {
					continue
				}
				seenDosDevices[dosKey] = struct{}{}
			} else {
				if _, dup := seenEmptyDosLetters[driveName]; dup {
					continue
				}
				seenEmptyDosLetters[driveName] = struct{}{}
			}

			ntPrefix := `\\?\GLOBALROOT\Sessions\0\DosDevices\` + luid + `\` + driveName
			targets = append(targets, windowsDriveScanTarget{
				key:          "session:" + luid + ":" + driveName,
				name:         driveName,
				statRoot:     ntPrefix + `\`,
				ioctlPath:    ntPrefix,
				localName:    "",
				dosDev:       dosDev,
				driveType:    -1,
				isGlobalRoot: true,
			})
		}
		ntCloseHandle(luidDir)
	}
	return targets
}

func probeWindowsDriveStatsDirect(statRoot, ioctlPath, localName, dosDev string, presetDriveType int, isGlobalRoot bool) windowsDriveProbeResult {
	rootPtr, err := windows.UTF16PtrFromString(statRoot)
	if err != nil {
		return windowsDriveProbeResult{}
	}

	dt := presetDriveType
	if dt < 0 {
		dt = int(windows.GetDriveType(rootPtr))
		if dt == windows.DRIVE_CDROM || dt == windows.DRIVE_RAMDISK {
			return windowsDriveProbeResult{}
		}
		if !isGlobalRoot {
			if dt == windows.DRIVE_NO_ROOT_DIR {
				return windowsDriveProbeResult{}
			}
			if dt != windows.DRIVE_REMOVABLE && dt != windows.DRIVE_FIXED && dt != windows.DRIVE_REMOTE {
				// DRIVE_UNKNOWN 仅在存在有效非 subst/非光驱内核 DosDevice 时尝试探测，兼容部分虚拟文件系统驱动。
				if dt != windows.DRIVE_UNKNOWN || strings.TrimSpace(dosDev) == "" {
					return windowsDriveProbeResult{}
				}
			}
		} else if dt == windows.DRIVE_NO_ROOT_DIR || dt == windows.DRIVE_UNKNOWN {
			// \\?\GLOBALROOT\Sessions\0\DosDevices\<LUID>\<Letter>:\ 上部分系统/驱动的 GetDriveTypeW
			// 可能返回 DRIVE_NO_ROOT_DIR 或 DRIVE_UNKNOWN；依据 DosDevice 推断类型并由后续卷探测验证。
			dt = inferWindowsDriveTypeFromDosDevice(dosDev)
		}
	}

	var freeAvail, total, free uint64
	if err := windows.GetDiskFreeSpaceEx(rootPtr, &freeAvail, &total, &free); err != nil {
		// 部分无配额虚拟文件系统（WebDAV/FUSE/Dokan/CBFS）未实现 FileFsFullSizeInformation，
		// 仅对 ERROR_INVALID_FUNCTION / ERROR_NOT_SUPPORTED 放行后续 GetVolumeInformationW 校验。
		if !errors.Is(err, windows.ERROR_INVALID_FUNCTION) && !errors.Is(err, windows.ERROR_NOT_SUPPORTED) {
			return windowsDriveProbeResult{}
		}
		total = 0
		free = 0
	}
	if free > total {
		free = total
	}
	res := windowsDriveProbeResult{
		driveType: dt,
		total:     total,
		free:      free,
	}

	volBuf := make([]uint16, windows.MAX_PATH+1)
	fsBuf := make([]uint16, windows.MAX_PATH+1)
	var serial, maxComp, flags uint32
	if err := windows.GetVolumeInformation(
		rootPtr,
		&volBuf[0],
		uint32(len(volBuf)),
		&serial,
		&maxComp,
		&flags,
		&fsBuf[0],
		uint32(len(fsBuf)),
	); err == nil {
		res.volumeName = strings.TrimSpace(windows.UTF16ToString(volBuf))
		res.fileSystem = strings.TrimSpace(windows.UTF16ToString(fsBuf))
	}

	// 若 total == 0，仅在 GetVolumeInformationW 返回有效卷标或文件系统时视为有效挂载（用于无配额云盘展示，不污染 stats.Disk）。
	if total == 0 && res.volumeName == "" && res.fileSystem == "" {
		return windowsDriveProbeResult{}
	}
	res.ok = true

	if dt == windows.DRIVE_REMOTE && localName != "" {
		res.providerName = queryWindowsNetConnection(localName)
	}
	if res.providerName == "" {
		res.providerName = extractWindowsUNCFromDosDevice(dosDev)
	}
	if (dt == windows.DRIVE_FIXED || dt == windows.DRIVE_REMOVABLE) && ioctlPath != "" {
		if nums := queryWindowsVolumeDiskNumbers(ioctlPath, dosDev); len(nums) > 0 {
			res.hasPhysicalDiskNum = true
			res.physicalDiskNum = nums[0]
			res.physicalDiskNums = nums
		}
	}
	return res
}

func probeWindowsDriveStatsWithTimeout(ctx context.Context, key, statRoot, ioctlPath, localName, dosDev string, presetDriveType int, isGlobalRoot bool, timeout time.Duration) (windowsDriveProbeResult, bool) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return windowsDriveProbeResult{}, false
	}

	inFlightWinDriveMu.Lock()
	entry, busy := inFlightWinDriveStats[key]
	if busy {
		if entry.timedOut {
			inFlightWinDriveMu.Unlock()
			return windowsDriveProbeResult{}, false
		}
		inFlightWinDriveMu.Unlock()
	} else {
		entry = &windowsDriveInFlight{done: make(chan struct{})}
		inFlightWinDriveStats[key] = entry
		inFlightWinDriveMu.Unlock()

		go func() {
			defer func() {
				inFlightWinDriveMu.Lock()
				if inFlightWinDriveStats[key] == entry {
					delete(inFlightWinDriveStats, key)
				}
				inFlightWinDriveMu.Unlock()
				close(entry.done)
			}()
			entry.result = probeWindowsDriveStatsDirect(statRoot, ioctlPath, localName, dosDev, presetDriveType, isGlobalRoot)
		}()
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-entry.done:
		return entry.result, entry.result.ok
	case <-timer.C:
		inFlightWinDriveMu.Lock()
		entry.timedOut = true
		inFlightWinDriveMu.Unlock()
		return windowsDriveProbeResult{}, false
	case <-ctx.Done():
		return windowsDriveProbeResult{}, false
	}
}

type windowsDriveScanTarget struct {
	key          string
	name         string
	statRoot     string
	ioctlPath    string
	localName    string
	dosDev       string
	driveType    int
	isGlobalRoot bool
}

func scanWindowsLogicalDrives(ctx context.Context) []windowsLogicalDriveInfo {
	if ctx == nil {
		ctx = context.Background()
	}
	roots := listWindowsLogicalDriveRoots()
	targets := make([]windowsDriveScanTarget, 0, len(roots))
	seen := make(map[string]struct{}, len(roots))
	seenCurrentLetters := make(map[string]struct{}, len(roots))
	seenDosDevices := make(map[string]struct{}, len(roots))

	for _, root := range roots {
		if ctx.Err() != nil {
			break
		}
		trimmed := strings.TrimSpace(root)
		if len(trimmed) < 2 || trimmed[1] != ':' {
			continue
		}
		letter := strings.ToUpper(trimmed[:1])
		if letter[0] < 'A' || letter[0] > 'Z' {
			continue
		}
		driveName := letter + ":"
		seenCurrentLetters[driveName] = struct{}{}
		seen[driveName] = struct{}{}

		dosDev := queryWindowsDosDevice(driveName)
		if dosKey := strings.ToLower(strings.TrimSpace(dosDev)); dosKey != "" {
			seenDosDevices[dosKey] = struct{}{}
		}
		if isWindowsSubstOrSystemDosDevice(dosDev) || isWindowsShadowCopyDosDevice(dosDev) {
			continue
		}
		targets = append(targets, windowsDriveScanTarget{
			key:          driveName,
			name:         driveName,
			statRoot:     driveName + `\`,
			ioctlPath:    `\\.\` + driveName,
			localName:    driveName,
			dosDev:       dosDev,
			driveType:    -1,
			isGlobalRoot: false,
		})
	}

	// Session 0 (LocalSystem) 服务模式下补充发现交互用户会话中的程序挂载盘与网络盘。
	if ctx.Err() == nil {
		userTargets := discoverWindowsUserSessionDriveTargets(ctx, seenCurrentLetters, seenDosDevices)
		targets = append(targets, userTargets...)
	}

	// 额外扫描无盘符、挂载为本地文件夹路径（如 C:\mnt\cloud）的卷。
	volBuf := make([]uint16, windows.MAX_PATH+1)
	handle, err := windows.FindFirstVolume(&volBuf[0], uint32(len(volBuf)))
	if err == nil && handle != windows.InvalidHandle {
		defer windows.FindVolumeClose(handle)
		for {
			if ctx.Err() != nil {
				break
			}
			volGUID := strings.TrimSpace(windows.UTF16ToString(volBuf))
			if volGUID != "" {
				mountPaths := listWindowsVolumePaths(volGUID)
				alreadyRepresented := false
				for _, mp := range mountPaths {
					cleaned := strings.TrimRight(strings.TrimSpace(mp), `\`)
					if len(cleaned) >= 2 && cleaned[1] == ':' {
						if _, dup := seen[strings.ToUpper(cleaned)]; dup {
							alreadyRepresented = true
							break
						}
					}
				}
				if !alreadyRepresented {
					dosKey := strings.TrimRight(strings.TrimPrefix(volGUID, `\\?\`), `\`)
					dosDev := ""
					if dosKey != "" {
						dosDev = queryWindowsDosDevice(dosKey)
					}
					dosNorm := strings.ToLower(strings.TrimSpace(dosDev))
					_, dupDos := seenDosDevices[dosNorm]
					if dosNorm == "" {
						dupDos = false
					}
					if !dupDos && !isWindowsSubstOrSystemDosDevice(dosDev) && !isWindowsShadowCopyDosDevice(dosDev) {
						ioctlPath := strings.TrimRight(volGUID, `\`)
						for _, mp := range mountPaths {
							cleaned := strings.TrimRight(strings.TrimSpace(mp), `\`)
							// 跳过盘符根路径（上方已扫描），且同一卷仅保留一个文件夹挂载路径避免重复计数。
							if len(cleaned) <= 2 || cleaned[1] != ':' || cleaned[2] != '\\' {
								continue
							}
							key := strings.ToUpper(cleaned)
							if _, dup := seen[key]; dup {
								continue
							}
							seen[key] = struct{}{}
							if dosNorm != "" {
								seenDosDevices[dosNorm] = struct{}{}
							}
							targets = append(targets, windowsDriveScanTarget{
								key:          key,
								name:         cleaned,
								statRoot:     cleaned + `\`,
								ioctlPath:    ioctlPath,
								localName:    "",
								dosDev:       dosDev,
								driveType:    windows.DRIVE_FIXED,
								isGlobalRoot: false,
							})
							break
						}
					}
				}
			}
			for i := range volBuf {
				volBuf[i] = 0
			}
			if err := windows.FindNextVolume(handle, &volBuf[0], uint32(len(volBuf))); err != nil {
				break
			}
		}
	}

	if len(targets) == 0 {
		return nil
	}

	// 并发探测各逻辑盘（限流并发），避免单个失联 SMB/云盘超时阻塞排在其后的健康盘。
	results := make([]windowsLogicalDriveInfo, len(targets))
	valid := make([]bool, len(targets))
	workers := len(targets)
	if workers > 8 {
		workers = 8
	}
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for i, target := range targets {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(idx int, t windowsDriveScanTarget) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()

			res, ok := probeWindowsDriveStatsWithTimeout(
				ctx,
				t.key,
				t.statRoot,
				t.ioctlPath,
				t.localName,
				t.dosDev,
				t.driveType,
				t.isGlobalRoot,
				remoteMountStatTimeout,
			)
			if !ok {
				return
			}
			results[idx] = windowsLogicalDriveInfo{
				Name:               t.name,
				VolumeName:         res.volumeName,
				FileSystem:         res.fileSystem,
				ProviderName:       res.providerName,
				DosDevice:          t.dosDev,
				DriveType:          res.driveType,
				Total:              res.total,
				Free:               res.free,
				HasPhysicalDiskNum: res.hasPhysicalDiskNum,
				PhysicalDiskNum:    res.physicalDiskNum,
				PhysicalDiskNums:   res.physicalDiskNums,
			}
			valid[idx] = true
		}(i, target)
	}
	wg.Wait()

	drives := make([]windowsLogicalDriveInfo, 0, len(targets))
	seenResultNames := make(map[string]struct{}, len(targets))
	for i := range results {
		if !valid[i] {
			continue
		}
		nameKey := normalizeMountpointKey(results[i].Name)
		if nameKey != "" {
			if _, dup := seenResultNames[nameKey]; dup {
				continue
			}
			seenResultNames[nameKey] = struct{}{}
		}
		drives = append(drives, results[i])
	}
	return drives
}

func listWindowsVolumePaths(volumeName string) []string {
	volPtr, err := windows.UTF16PtrFromString(volumeName)
	if err != nil {
		return nil
	}
	var needed uint32
	err = windows.GetVolumePathNamesForVolumeName(volPtr, nil, 0, &needed)
	if err != nil && !errors.Is(err, windows.ERROR_MORE_DATA) {
		return nil
	}
	if needed == 0 || needed > 32768 {
		return nil
	}
	buf := make([]uint16, needed)
	if err := windows.GetVolumePathNamesForVolumeName(volPtr, &buf[0], needed, &needed); err != nil {
		return nil
	}
	return splitWindowsUTF16MultiString(buf)
}

package main

/*
#include <stdlib.h>
#include <stdint.h>

typedef struct {
	char	**data;
	int32_t	length;
} CStringArray;

typedef struct {
	char			*name;
	CStringArray	networks;
	CStringArray	ips;
	char			*MAC;
	char			*Flags;
} CLocalInterfaceDetails;

typedef struct {
	CLocalInterfaceDetails	*data;
	int32_t					length;
} CLocalInterfaceDetailsArray;

typedef struct {
	int64_t	time_unix_ms;
	char	*ip;
	char	*port;
	uint8_t	tcp_open;
	uint8_t	udp_open;
} CScanResult;

typedef struct {
	CScanResult	*data;
	int32_t		length;
} CScanResultArray;
*/
import "C"

import (
	"net"

	"github.com/ZetaIQ/go_scanner/internal/app"
	"github.com/ZetaIQ/go_scanner/internal/network"

	//"net"
	//"time"
	"unsafe"
)

//export CFreeCStringArray
func CFreeCStringArray(arr C.CStringArray) {
	if arr.data == nil {
		return
	}
	slice := unsafe.Slice(arr.data, int(arr.length))
	for _, s := range slice {
		C.free(unsafe.Pointer(s))
	}
	C.free(unsafe.Pointer(arr.data))
}

//export CFreeLocalInterfaceDetails
func CFreeLocalInterfaceDetails(iface *C.CLocalInterfaceDetails) {
	if iface == nil {
		return
	}
	C.free(unsafe.Pointer(iface.name))
	CFreeCStringArray(iface.networks)
	CFreeCStringArray(iface.ips)
	C.free(unsafe.Pointer(iface.MAC))
	C.free(unsafe.Pointer(iface.Flags))
}

//export CFreeLocalInterfaceDetailsArray
func CFreeLocalInterfaceDetailsArray(arr *C.CLocalInterfaceDetailsArray) {
	if arr == nil {
		return
	}
	slice := unsafe.Slice(arr.data, int(arr.length))
	for i := range slice {
		CFreeLocalInterfaceDetails(&slice[i])
	}
	C.free(unsafe.Pointer(arr.data))
	C.free(unsafe.Pointer(arr))
}

//export CFreeScanResultArray
func CFreeScanResultArray(arr *C.CScanResultArray) {
	if arr == nil {
		return
	}
	slice := unsafe.Slice(arr.data, int(arr.length))
	for _, r := range slice {
		C.free(unsafe.Pointer(r.ip))
		C.free(unsafe.Pointer(r.port))
	}
	C.free(unsafe.Pointer(arr.data))
	C.free(unsafe.Pointer(arr))
}

func goStringsToCStringArray(values []string) C.CStringArray {
	var array C.CStringArray
	array.length = C.int32_t(len(values))

	if len(values) == 0 {
		return array
	}

	size := C.size_t(len(values)) * C.size_t(unsafe.Sizeof(uintptr(0)))
	array.data = (**C.char)(C.malloc(size))

	slice := unsafe.Slice(array.data, len(values))
	for i, v := range values {
		slice[i] = C.CString(v)
	}

	return array
}

func toCLocalInterfaceDetails(goIface network.LocalInterfaceDetails) C.CLocalInterfaceDetails {
	cName := C.CString(goIface.Name)
	cMAC := C.CString(goIface.MAC)
	cFlags := C.CString(goIface.Flags)

	var cIface C.CLocalInterfaceDetails
	cIface.name = cName
	cIface.networks = goStringsToCStringArray(goIface.Networks)
	cIface.ips = goStringsToCStringArray(goIface.IPs)
	cIface.MAC = cMAC
	cIface.Flags = cFlags

	return cIface
}

func toCScanResult(goRes app.ScanResult) C.CScanResult {
	var cRes C.CScanResult
	cRes.time_unix_ms = C.int64_t(goRes.Time.UnixMilli())
	cRes.ip = C.CString(goRes.IP)
	cRes.port = C.CString(goRes.Port)

	cRes.tcp_open = 0
	if goRes.TCP {
		cRes.tcp_open = 1
	}

	cRes.udp_open = 0
	if goRes.UDP {
		cRes.udp_open = 1
	}

	return cRes
}

//export CGetInterfaces
func CGetInterfaces() *C.CLocalInterfaceDetailsArray {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}

	goIfaces := network.GetLocalInterfaces(interfaces)

	length := len(goIfaces)
	if length == 0 {
		return nil
	}

	cArraySize := C.size_t(length) * C.size_t(unsafe.Sizeof(C.CLocalInterfaceDetails{}))
	cArray := (*C.CLocalInterfaceDetails)((C.malloc(cArraySize)))

	cSlice := unsafe.Slice(cArray, length)

	for i, iface := range goIfaces {
		cSlice[i] = toCLocalInterfaceDetails(iface)
	}

	result := (*C.CLocalInterfaceDetailsArray)(C.malloc(C.size_t(unsafe.Sizeof(C.CLocalInterfaceDetailsArray{}))))
	result.data = cArray
	result.length = C.int32_t(length)

	return result
}

//export CRunScanner
func CRunScanner(ip *C.char, startPort C.int, endPort C.int, timeoutMs C.int, workers C.int) *C.CScanResultArray {
	goIP := C.GoString(ip)

	results := app.RunScanner(goIP, uint16(startPort), uint16(endPort), uint16(timeoutMs), uint16(workers))

	length := len(results)
	if length == 0 {
		return nil
	}

	cArraySize := C.size_t(length) * C.size_t(unsafe.Sizeof(C.CScanResult{}))
	cArray := (*C.CScanResult)(C.malloc(cArraySize))

	cSlice := unsafe.Slice(cArray, length)

	for i, res := range results {
		cSlice[i] = toCScanResult(res)
	}

	result := (*C.CScanResultArray)(C.malloc(C.size_t(unsafe.Sizeof(C.CScanResultArray{}))))
	result.data = cArray
	result.length = C.int32_t(length)

	return result
}

func main() {
	// Required for -buildmode=c-shared
}

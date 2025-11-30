import ctypes
import os
from typing import List, Dict, Any, Optional


# Define C Structures
class CStringArray(ctypes.Structure):
    _fields_ = [
        ("data", ctypes.POINTER(ctypes.c_char_p)),
        ("length", ctypes.c_int32),
    ]


class CLocalInterfaceDetails(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_char_p),
        ("networks", CStringArray),
        ("ips", CStringArray),
        ("MAC", ctypes.c_char_p),
        ("Flags", ctypes.c_char_p),
    ]


class CLocalInterfaceDetailsArray(ctypes.Structure):
    _fields_ = [
        ("data", ctypes.POINTER(CLocalInterfaceDetails)),
        ("length", ctypes.c_int32),
    ]


class CScanResult(ctypes.Structure):
    _fields_ = [
        ("time_unix_ms", ctypes.c_int64),
        ("ip", ctypes.c_char_p),
        ("port", ctypes.c_char_p),
        ("tcp_open", ctypes.c_uint8),
        ("udp_open", ctypes.c_uint8),
    ]


class CScanResultArray(ctypes.Structure):
    _fields_ = [
        ("data", ctypes.POINTER(CScanResult)),
        ("length", ctypes.c_int32),
    ]


class GoScanner:
    def __init__(self, lib_path: Optional[str] = None):
        if lib_path is None:
            # Assume libscanner.so is in the same directory as this file
            current_dir = os.path.dirname(os.path.abspath(__file__))
            lib_path = os.path.join(current_dir, "libscanner.so")

        if not os.path.exists(lib_path):
            raise FileNotFoundError(f"Could not find shared library at {lib_path}")

        self.lib = ctypes.CDLL(lib_path)
        self._setup_signatures()

    def _setup_signatures(self):
        # CGetInterfaces
        self.lib.CGetInterfaces.argtypes = []
        self.lib.CGetInterfaces.restype = ctypes.POINTER(CLocalInterfaceDetailsArray)

        # CFreeLocalInterfaceDetailsArray
        self.lib.CFreeLocalInterfaceDetailsArray.argtypes = [
            ctypes.POINTER(CLocalInterfaceDetailsArray)
        ]
        self.lib.CFreeLocalInterfaceDetailsArray.restype = None

        # CRunScanner
        self.lib.CRunScanner.argtypes = [
            ctypes.c_char_p,  # ip
            ctypes.c_int,  # startPort
            ctypes.c_int,  # endPort
            ctypes.c_int,  # timeoutMs
            ctypes.c_int,  # workers
        ]
        self.lib.CRunScanner.restype = ctypes.POINTER(CScanResultArray)

        # CFreeScanResultArray
        self.lib.CFreeScanResultArray.argtypes = [ctypes.POINTER(CScanResultArray)]
        self.lib.CFreeScanResultArray.restype = None

    def _convert_cstring_array(self, c_array: CStringArray) -> List[str]:
        result = []
        if c_array.length > 0 and c_array.data:
            for i in range(c_array.length):
                # c_array.data[i] is a bytes object (c_char_p), decode to string
                val = c_array.data[i]
                if val:
                    result.append(val.decode("utf-8"))
        return result

    def get_interfaces(self) -> List[Dict[str, Any]]:
        ptr = self.lib.CGetInterfaces()
        if not ptr:
            return []

        try:
            array = ptr.contents
            result = []
            if array.length > 0 and array.data:
                # We can iterate over the pointer as an array
                for i in range(array.length):
                    item = array.data[i]
                    iface = {
                        "name": item.name.decode("utf-8") if item.name else "",
                        "networks": self._convert_cstring_array(item.networks),
                        "ips": self._convert_cstring_array(item.ips),
                        "mac": item.MAC.decode("utf-8") if item.MAC else "",
                        "flags": item.Flags.decode("utf-8") if item.Flags else "",
                    }
                    result.append(iface)
            return result
        finally:
            self.lib.CFreeLocalInterfaceDetailsArray(ptr)

    def run_scanner(
        self,
        *,
        ip: str,
        start_port: int = 1,
        end_port: int = 1024,
        timeout_ms: int = 200,
        workers: int = 100,
    ) -> List[Dict[str, Any]]:
        if end_port < start_port:
            raise ValueError("end_port must be greater than or equal to start_port")
        if end_port > 65535 or start_port < 1:
            raise ValueError("Port numbers must be in the range 1-65535")
        ip_bytes = ip.encode("utf-8")
        ptr = self.lib.CRunScanner(ip_bytes, start_port, end_port, timeout_ms, workers)

        if not ptr:
            return []

        try:
            array = ptr.contents
            result = []
            if array.length > 0 and array.data:
                for i in range(array.length):
                    item = array.data[i]
                    res = {
                        "time_unix_ms": item.time_unix_ms,
                        "ip": item.ip.decode("utf-8") if item.ip else "",
                        "port": int(item.port.decode("utf-8")) if item.port else 0,
                        "tcp_open": bool(item.tcp_open),
                        "udp_open": bool(item.udp_open),
                    }
                    result.append(res)
            return result
        finally:
            self.lib.CFreeScanResultArray(ptr)

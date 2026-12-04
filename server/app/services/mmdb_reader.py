"""
Aegis Cybersecurity - Pure Python MaxMind MMDB Reader
Zero external dependencies, fast sub-millisecond offline lookup with in-memory LRU cache.
Adapted from SelfThreatMap architecture for enterprise reliability.
"""

import os
import struct
import socket
import threading
from typing import Dict, Any, Optional, Tuple, List

# Paths where GeoLite2 databases are searched
BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CANDIDATE_CITY_PATHS = [
    os.path.join(BASE_DIR, "data", "GeoLite2-City.mmdb"),
    "/var/lib/crowdsec/data/GeoLite2-City.mmdb",
    "/usr/share/GeoIP/GeoLite2-City.mmdb",
    "/crowdsec/data/GeoLite2-City.mmdb",
]
CANDIDATE_ASN_PATHS = [
    os.path.join(BASE_DIR, "data", "GeoLite2-ASN.mmdb"),
    "/var/lib/crowdsec/data/GeoLite2-ASN.mmdb",
    "/usr/share/GeoIP/GeoLite2-ASN.mmdb",
    "/crowdsec/data/GeoLite2-ASN.mmdb",
]

# Major world cities fallback dictionary (lat, lon, name)
_CITIES = [
    (-0.0263, 109.3425, "Pontianak"), (-6.2088, 106.8456, "Jakarta"), (-7.2575, 112.7521, "Surabaya"),
    (-6.9175, 107.6191, "Bandung"), (-7.7956, 110.3695, "Yogyakarta"), (3.5952, 98.6722, "Medan"),
    (-5.1477, 119.4327, "Makassar"), (-0.9471, 100.4172, "Padang"), (-1.2379, 116.8529, "Balikpapan"),
    (1.3521, 103.8198, "Singapore"), (3.1390, 101.6869, "Kuala Lumpur"), (13.7563, 100.5018, "Bangkok"),
    (14.5995, 120.9842, "Manila"), (21.0285, 105.8542, "Hanoi"), (22.3193, 114.1694, "Hong Kong"),
    (31.2304, 121.4737, "Shanghai"), (39.9042, 116.4074, "Beijing"), (23.1291, 113.2644, "Guangzhou"),
    (35.6762, 139.6503, "Tokyo"), (34.6937, 135.5023, "Osaka"), (37.5665, 126.9780, "Seoul"),
    (28.6139, 77.2090, "New Delhi"), (19.0760, 72.8777, "Mumbai"), (12.9716, 77.5946, "Bengaluru"),
    (55.7558, 37.6173, "Moscow"), (59.9343, 30.3351, "Saint Petersburg"), (50.4501, 30.5234, "Kyiv"),
    (52.5200, 13.4050, "Berlin"), (50.1109, 8.6821, "Frankfurt"), (51.5074, -0.1278, "London"),
    (48.8566, 2.3522, "Paris"), (52.3676, 4.9041, "Amsterdam"), (50.8503, 4.3517, "Brussels"),
    (40.4168, -3.7038, "Madrid"), (41.9028, 12.4964, "Rome"), (52.2297, 21.0122, "Warsaw"),
    (59.3293, 18.0686, "Stockholm"), (39.9334, 32.8597, "Ankara"), (41.0082, 28.9784, "Istanbul"),
    (40.7128, -74.0060, "New York"), (34.0522, -118.2437, "Los Angeles"), (41.8781, -87.6298, "Chicago"),
    (32.7767, -96.7970, "Dallas"), (38.9072, -77.0369, "Washington DC"), (37.7749, -122.4194, "San Francisco"),
    (47.6062, -122.3321, "Seattle"), (33.7490, -84.3880, "Atlanta"), (25.7617, -80.1918, "Miami"),
    (43.6532, -79.3832, "Toronto"), (45.5017, -73.5673, "Montreal"), (49.2827, -123.1207, "Vancouver"),
    (-23.5505, -46.6333, "Sao Paulo"), (-34.6037, -58.3816, "Buenos Aires"), (-33.4489, -70.6693, "Santiago"),
    (25.2048, 55.2708, "Dubai"), (24.7136, 46.6753, "Riyadh"), (31.7683, 35.2137, "Jerusalem"),
    (30.0444, 31.2357, "Cairo"), (-26.2041, 28.0473, "Johannesburg"), (-33.9249, 18.4241, "Cape Town"),
    (-33.8688, 151.2093, "Sydney"), (-37.8136, 144.9631, "Melbourne"), (-41.2865, 174.7762, "Wellington")
]


def nearest_city(lat: float, lon: float) -> str:
    """Finds nearest city name from coordinates within a realistic radius."""
    best_name = ""
    best_dist = float("inf")
    for clat, clon, name in _CITIES:
        d = (lat - clat) ** 2 + (lon - clon) ** 2
        if d < best_dist:
            best_dist = d
            best_name = name
    return best_name if best_dist < 30.0 else ""


class MMDBReader:
    _CACHE_MAX = 20000

    def __init__(self, path: str):
        self.path = path
        with open(path, "rb") as f:
            self.data = f.read()
        self._parse_metadata()
        self._cache: Dict[str, Any] = {}
        self._cache_lock = threading.Lock()

    def _parse_metadata(self):
        marker = b"\xab\xcd\xefMaxMind.com"
        idx = self.data.rfind(marker)
        if idx == -1:
            raise ValueError(f"No MMDB metadata marker found in {self.path}")
        meta_raw = self.data[idx + len(marker):]
        self.metadata = self._decode(meta_raw, 0)[0]
        self.node_count = self.metadata["node_count"]
        self.record_size = self.metadata["record_size"]
        self.ip_version = self.metadata["ip_version"]
        self.node_byte_size = (self.record_size * 2) // 8
        self.search_tree_size = self.node_count * self.node_byte_size
        self.data_offset = self.search_tree_size + 16

    def _read_node(self, node: int, bit: int) -> int:
        record_size = self.record_size
        offset = node * self.node_byte_size
        if record_size == 28:
            b = self.data[offset:offset + 7]
            if bit == 0:
                return ((b[3] & 0xF0) << 20) | (b[0] << 16) | (b[1] << 8) | b[2]
            else:
                return ((b[3] & 0x0F) << 24) | (b[4] << 16) | (b[5] << 8) | b[6]
        elif record_size == 24:
            if bit == 0:
                return struct.unpack(">I", b'\x00' + self.data[offset:offset + 3])[0]
            else:
                return struct.unpack(">I", b'\x00' + self.data[offset + 3:offset + 6])[0]
        elif record_size == 32:
            if bit == 0:
                return struct.unpack(">I", self.data[offset:offset + 4])[0]
            else:
                return struct.unpack(">I", self.data[offset + 4:offset + 8])[0]
        raise ValueError(f"Unknown record_size: {record_size}")

    def _ip_to_bits(self, ip_str: str) -> List[int]:
        try:
            packed = socket.inet_aton(ip_str)
            num = struct.unpack(">I", packed)[0]
            return [(num >> (31 - i)) & 1 for i in range(32)]
        except OSError:
            packed = socket.inet_pton(socket.AF_INET6, ip_str)
            bits = []
            for byte in packed:
                for i in range(7, -1, -1):
                    bits.append((byte >> i) & 1)
            return bits

    def _search(self, ip_str: str) -> Optional[int]:
        bits = self._ip_to_bits(ip_str)
        if self.ip_version == 6 and "." in ip_str:
            bits = [0] * 96 + bits
        node = 0
        for bit in bits:
            if node >= self.node_count:
                break
            node = self._read_node(node, bit)
        if node == self.node_count or node <= self.node_count:
            return None
        return node

    def _decode(self, data: bytes, offset: int, depth: int = 0) -> Tuple[Any, int]:
        if offset < 0 or offset >= len(data) or depth > 64:
            return None, offset
        ctrl = data[offset]
        offset += 1
        type_num = (ctrl >> 5) & 0x7
        if type_num == 0:
            type_num = data[offset] + 7
            offset += 1
        size = ctrl & 0x1F
        if size == 29:
            size = data[offset] + 29
            offset += 1
        elif size == 30:
            size = struct.unpack(">H", data[offset:offset + 2])[0] + 285
            offset += 2
        elif size == 31:
            size = struct.unpack(">I", b'\x00' + data[offset:offset + 3])[0] + 65821
            offset += 3

        if size < 0 or size > len(data):
            return None, offset

        if type_num == 1:
            ptr_size = ((ctrl >> 3) & 0x3)
            if ptr_size == 0:
                ptr = ((ctrl & 0x7) << 8) | data[offset]
                offset += 1
            elif ptr_size == 1:
                ptr = (((ctrl & 0x7) << 16) | (data[offset] << 8) | data[offset + 1]) + 2048
                offset += 2
            elif ptr_size == 2:
                ptr = (((ctrl & 0x7) << 24) | struct.unpack(">I", b'\x00' + data[offset:offset + 3])[0]) + 526336
                offset += 3
            else:
                ptr = struct.unpack(">I", data[offset:offset + 4])[0]
                offset += 4
            val, _ = self._decode(data, self.data_offset + ptr, depth + 1)
            return val, offset
        elif type_num == 2:
            return data[offset:offset + size].decode("utf-8", errors="replace"), offset + size
        elif type_num == 3:
            return struct.unpack(">d", data[offset:offset + 8])[0], offset + 8
        elif type_num == 4:
            return data[offset:offset + size], offset + size
        elif type_num in (5, 6, 9):
            val = 0
            for b in data[offset:offset + size]:
                val = (val << 8) | b
            return val, offset + size
        elif type_num == 7:
            result = {}
            for _ in range(size):
                key, offset = self._decode(data, offset, depth + 1)
                val, offset = self._decode(data, offset, depth + 1)
                result[key] = val
            return result, offset
        elif type_num == 8:
            val = struct.unpack(">i", data[offset:offset + size].rjust(4, b'\x00'))[0]
            return val, offset + size
        elif type_num == 11:
            result = []
            for _ in range(size):
                val, offset = self._decode(data, offset, depth + 1)
                result.append(val)
            return result, offset
        elif type_num == 14:
            return size != 0, offset
        elif type_num == 15:
            return struct.unpack(">f", data[offset:offset + 4])[0], offset + 4
        return None, offset + size

    def get_city_record(self, ip_str: str) -> Optional[Dict[str, Any]]:
        with self._cache_lock:
            if ip_str in self._cache:
                return self._cache[ip_str]
        try:
            node = self._search(ip_str)
            if node is None:
                res = None
            else:
                data_record_offset = node - self.node_count - 16
                record, _ = self._decode(self.data, self.data_offset + data_record_offset)
                if not isinstance(record, dict):
                    res = None
                else:
                    loc = record.get("location", {})
                    lat = float(loc.get("latitude", 0.0))
                    lon = float(loc.get("longitude", 0.0))
                    country = record.get("country", {})
                    c_iso = country.get("iso_code", "??")
                    names = country.get("names", {})
                    c_name = names.get("en", "Unknown") if isinstance(names, dict) else "Unknown"
                    city = record.get("city", {})
                    city_names = city.get("names", {})
                    city_str = city_names.get("en", "") if isinstance(city_names, dict) else ""
                    if not city_str and (lat != 0.0 or lon != 0.0):
                        city_str = nearest_city(lat, lon)
                    res = {
                        "lat": lat,
                        "lon": lon,
                        "country_code": c_iso,
                        "country": c_name,
                        "city": city_str or "Unknown"
                    }
        except Exception:
            res = None

        with self._cache_lock:
            self._cache[ip_str] = res
            if len(self._cache) > self._CACHE_MAX:
                excess = len(self._cache) - self._CACHE_MAX
                for k in list(self._cache.keys())[:excess]:
                    del self._cache[k]
        return res

    def get_asn_record(self, ip_str: str) -> Optional[Dict[str, Any]]:
        with self._cache_lock:
            if ip_str in self._cache:
                return self._cache[ip_str]
        try:
            node = self._search(ip_str)
            if node is None:
                res = None
            else:
                data_record_offset = node - self.node_count - 16
                record, _ = self._decode(self.data, self.data_offset + data_record_offset)
                if not isinstance(record, dict):
                    res = None
                else:
                    res = {
                        "as_number": record.get("autonomous_system_number", 0),
                        "as_name": record.get("autonomous_system_organization", "")
                    }
        except Exception:
            res = None

        with self._cache_lock:
            self._cache[ip_str] = res
            if len(self._cache) > self._CACHE_MAX:
                excess = len(self._cache) - self._CACHE_MAX
                for k in list(self._cache.keys())[:excess]:
                    del self._cache[k]
        return res


_CITY_READER: Optional[MMDBReader] = None
_ASN_READER: Optional[MMDBReader] = None
_INIT_LOCK = threading.Lock()


def get_city_reader() -> Optional[MMDBReader]:
    global _CITY_READER
    with _INIT_LOCK:
        if _CITY_READER is not None:
            return _CITY_READER
        for p in CANDIDATE_CITY_PATHS:
            if os.path.exists(p) and os.path.isfile(p):
                try:
                    _CITY_READER = MMDBReader(p)
                    return _CITY_READER
                except Exception:
                    pass
        return None


def get_asn_reader() -> Optional[MMDBReader]:
    global _ASN_READER
    with _INIT_LOCK:
        if _ASN_READER is not None:
            return _ASN_READER
        for p in CANDIDATE_ASN_PATHS:
            if os.path.exists(p) and os.path.isfile(p):
                try:
                    _ASN_READER = MMDBReader(p)
                    return _ASN_READER
                except Exception:
                    pass
        return None


def lookup_ip_full(ip_str: str) -> Dict[str, Any]:
    """
    Performs lightning-fast offline lookup of GeoIP (coordinates, country, city)
    and Autonomous System (ASN number, org name).
    """
    res = {
        "query": ip_str,
        "country": "Unknown",
        "country_code": "UN",
        "city": "Unknown",
        "lat": 0.0,
        "lon": 0.0,
        "as_number": 0,
        "as_name": ""
    }
    city_reader = get_city_reader()
    if city_reader:
        c_rec = city_reader.get_city_record(ip_str)
        if c_rec:
            res.update(c_rec)

    asn_reader = get_asn_reader()
    if asn_reader:
        a_rec = asn_reader.get_asn_record(ip_str)
        if a_rec:
            res.update(a_rec)
    return res


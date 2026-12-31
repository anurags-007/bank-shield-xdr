package sysinv

import (
	"net"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/anurags-007/bank-shield-xdr/services/go-telemetry/internal/telemetry"
)

// ResolvePrimaryIP returns the first non-loopback IPv4/IPv6 address, defaulting safely to 127.0.0.1.
func ResolvePrimaryIP() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "127.0.0.1"
	}
	for _, a := range addrs {
		if ipNet, ok := a.(*net.IPNet); ok && !ipNet.IP.IsLoopback() {
			if ip4 := ipNet.IP.To4(); ip4 != nil {
				return ip4.String()
			}
		}
	}
	return "127.0.0.1"
}

// RuntimeBaseMetrics fills Go runtime CPU/heap/goroutine counts safely without OS privileges.
func RuntimeBaseMetrics(startedAt time.Time) telemetry.ResourceMetrics {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return telemetry.ResourceMetrics{
		CPUCount:       runtime.NumCPU(),
		GoRoutines:     runtime.NumGoroutine(),
		HeapAllocBytes: ms.HeapAlloc,
		UptimeSeconds:  int64(time.Since(startedAt).Seconds()),
	}
}

// ParseNetstatLines parses read-only `netstat -ano` output into sanitized NetworkSocketMeta records.
func ParseNetstatLines(out string, maxItems int) []telemetry.NetworkSocketMeta {
	if maxItems <= 0 {
		maxItems = 120
	}
	var sockets []telemetry.NetworkSocketMeta
	for _, raw := range strings.Split(out, "\n") {
		if len(sockets) >= maxItems {
			break
		}
		fields := strings.Fields(strings.TrimSpace(raw))
		if len(fields) < 4 {
			continue
		}
		proto := strings.ToUpper(fields[0])
		if proto != "TCP" && proto != "UDP" {
			continue
		}
		lAddr, lPort := splitAddrPort(fields[1])
		if lPort <= 0 {
			continue
		}
		item := telemetry.NetworkSocketMeta{
			Protocol:  proto,
			LocalAddr: lAddr,
			LocalPort: lPort,
		}
		if proto == "TCP" && len(fields) >= 5 {
			rAddr, rPort := splitAddrPort(fields[2])
			item.RemoteAddr = rAddr
			item.RemotePort = rPort
			item.State = strings.ToUpper(fields[3])
			if pid, err := strconv.Atoi(fields[4]); err == nil {
				item.PID = pid
			}
		} else if proto == "UDP" && len(fields) >= 4 {
			item.State = "STATELESS"
			if pid, err := strconv.Atoi(fields[len(fields)-1]); err == nil {
				item.PID = pid
			}
		}
		sockets = append(sockets, item)
	}
	return sockets
}

func splitAddrPort(ep string) (string, int) {
	ep = strings.TrimSpace(ep)
	idx := strings.LastIndex(ep, ":")
	if idx <= 0 || idx >= len(ep)-1 {
		return ep, 0
	}
	host := strings.Trim(ep[:idx], "[]")
	port, err := strconv.Atoi(ep[idx+1:])
	if err != nil {
		return host, 0
	}
	return host, port
}

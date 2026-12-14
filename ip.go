package main

import (
	"database/sql/driver"
	"net/netip"

	"modernc.org/sqlite"
)

func init() {
	sqlite.MustRegisterDeterministicScalarFunction("in_network", 2, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		ipstr, _ := args[0].(string)
		network, _ := args[1].(string)
		ip, err := netip.ParseAddr(ipstr)
		p, err2 := netip.ParsePrefix(network)
		if err == nil && err2 == nil && p.Contains(ip) {
			return int64(1), nil
		}
		return int64(0), nil
	})
}

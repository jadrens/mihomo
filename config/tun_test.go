package config

import (
	"net/netip"
	"testing"

	"github.com/metacubex/mihomo/component/fakeip"

	"github.com/stretchr/testify/assert"
)

func TestParseTunInet4Address(t *testing.T) {
	fakeIPRange := netip.MustParsePrefix("198.18.0.1/16")
	pool, err := fakeip.New(fakeip.Options{IPNet: fakeIPRange, Size: 1000})
	assert.NoError(t, err)
	// the overlap check in parseTun assumes the pool skips the first four addresses
	assert.Equal(t, netip.MustParseAddr("198.18.0.4"), pool.Lookup("example.com"))

	testCases := []struct {
		testName     string
		inet4Address []string
		withPool     bool
		expected     []string
		errContains  string
	}{
		{testName: "DefaultFromFakeIPRange", withPool: true, expected: []string{"198.18.0.1/30"}},
		{testName: "PrivateAddress", inet4Address: []string{"172.19.0.1/30"}, withPool: true, expected: []string{"172.19.0.1/30"}},
		{testName: "FakeIPReservedHead", inet4Address: []string{"198.18.0.1/30"}, withPool: true, expected: []string{"198.18.0.1/30"}},
		{testName: "OverlapFakeIPPool", inet4Address: []string{"198.18.1.1/30"}, withPool: true, errContains: "overlaps dns.fake-ip-range"},
		{testName: "CoverFakeIPRange", inet4Address: []string{"198.18.0.1/16"}, withPool: true, errContains: "overlaps dns.fake-ip-range"},
		{testName: "OverlapWithoutFakeIP", inet4Address: []string{"198.18.1.1/30"}, expected: []string{"198.18.1.1/30"}},
		{testName: "IPv6Prefix", inet4Address: []string{"fd00::1/126"}, withPool: true, errContains: "must be IPv4"},
		{testName: "LargerPrefix", inet4Address: []string{"10.233.0.1/24"}, expected: []string{"10.233.0.1/24"}},
		{testName: "NextIsBroadcast", inet4Address: []string{"10.233.0.2/30"}, errContains: "e.g. 10.233.0.1/30"},
		{testName: "NextIsBroadcastLarger", inet4Address: []string{"10.233.0.254/24"}, errContains: "not network or broadcast"},
		{testName: "NetworkAddress", inet4Address: []string{"10.233.0.0/30"}, errContains: "not network or broadcast"},
		{testName: "BroadcastAddress", inet4Address: []string{"10.233.0.3/30"}, errContains: "not network or broadcast"},
		{testName: "SecondPrefixInvalid", inet4Address: []string{"10.233.0.1/30", "10.234.0.2/30"}, errContains: "10.234.0.2/30"},
		{testName: "Prefix31", inet4Address: []string{"10.233.0.0/31"}, errContains: "/30 or larger"},
		{testName: "Prefix32", inet4Address: []string{"10.233.0.1/32"}, errContains: "/30 or larger"},
	}

	for _, tc := range testCases {
		t.Run(tc.testName, func(t *testing.T) {
			rawTun := RawTun{}
			for _, s := range tc.inet4Address {
				rawTun.Inet4Address = append(rawTun.Inet4Address, netip.MustParsePrefix(s))
			}
			dns := &DNS{FakeIPRange: fakeIPRange}
			if tc.withPool {
				dns.FakeIPPool = pool
			}
			general := &General{}

			err := parseTun(rawTun, dns, general)
			if tc.errContains != "" {
				assert.ErrorContains(t, err, tc.errContains)
				return
			}
			assert.NoError(t, err)
			var expected []netip.Prefix
			for _, s := range tc.expected {
				expected = append(expected, netip.MustParsePrefix(s))
			}
			assert.Equal(t, expected, general.Tun.Inet4Address)
		})
	}
}

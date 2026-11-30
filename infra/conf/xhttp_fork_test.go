package conf_test

// fork: the settings of XHTTP the fork adds or checks (FORK.md, 8).

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	. "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet/splithttp"
)

func buildXHTTP(t *testing.T, s string) (*splithttp.Config, error) {
	t.Helper()
	c := new(SplitHTTPConfig)
	if err := json.Unmarshal([]byte(s), c); err != nil {
		t.Fatal(err)
	}
	m, err := c.Build()
	if err != nil {
		return nil, err
	}
	return m.(*splithttp.Config), nil
}

func TestXHTTPServerIdleTimeout(t *testing.T) {
	for _, s := range []string{`{"serverIdleTimeout": 600}`, `{"extra": {"serverIdleTimeout": 600}}`} {
		c, err := buildXHTTP(t, s)
		if err != nil {
			t.Fatal(s, ": ", err)
		}
		if c.ServerIdleTimeout != 600 {
			t.Error(s, ": serverIdleTimeout ", c.ServerIdleTimeout)
		}
	}
	if c, err := buildXHTTP(t, `{}`); err != nil || c.ServerIdleTimeout != 0 {
		t.Error("without it: ", c.ServerIdleTimeout, ", ", err)
	}
	if _, err := buildXHTTP(t, `{"serverIdleTimeout": -1}`); err == nil || !strings.Contains(err.Error(), "serverIdleTimeout") {
		t.Error("negative: ", err)
	}
}

func TestXHTTPScMaxBufferedPosts(t *testing.T) {
	for _, s := range []string{`{"scMaxBufferedPosts": -1}`, `{"extra": {"scMaxBufferedPosts": -1}}`} {
		if _, err := buildXHTTP(t, s); err == nil || !strings.Contains(err.Error(), "scMaxBufferedPosts") {
			t.Error(s, ": ", err)
		}
	}
	for _, n := range []int64{0, 1} {
		c, err := buildXHTTP(t, `{"scMaxBufferedPosts": `+strconv.FormatInt(n, 10)+`}`)
		if err != nil || c.ScMaxBufferedPosts != n {
			t.Error(n, ": ", err)
		}
	}
}

func TestXHTTPServerPreAuth(t *testing.T) {
	for _, c := range []struct {
		json                  string
		streams, rate, burst  int32
		normStreams, normRate int32
	}{
		{`{}`, 0, 0, 0, 128, 50},
		{`{"serverPreAuthStreams": 256, "serverPreAuthRate": 100, "serverPreAuthBurst": 2000}`, 256, 100, 2000, 256, 100},
		{`{"serverPreAuthStreams": 0, "serverPreAuthRate": 0}`, -1, -1, 0, 0, 0},
		{`{"extra": {"serverPreAuthStreams": 0}}`, -1, 0, 0, 0, 50},
	} {
		x, err := buildXHTTP(t, c.json)
		if err != nil {
			t.Fatal(c.json, ": ", err)
		}
		if x.ServerPreAuthStreams != c.streams || x.ServerPreAuthRate != c.rate || x.ServerPreAuthBurst != c.burst {
			t.Error(c.json, ": ", x.ServerPreAuthStreams, " ", x.ServerPreAuthRate, " ", x.ServerPreAuthBurst)
		}
		if x.GetNormalizedServerPreAuthStreams() != c.normStreams || x.GetNormalizedServerPreAuthRate() != c.normRate {
			t.Error(c.json, ": normalized ", x.GetNormalizedServerPreAuthStreams(), " ", x.GetNormalizedServerPreAuthRate())
		}
	}
	for _, name := range []string{"serverPreAuthStreams", "serverPreAuthRate", "serverPreAuthBurst"} {
		if _, err := buildXHTTP(t, `{"`+name+`": -1}`); err == nil || !strings.Contains(err.Error(), name) {
			t.Error(name, " negative: ", err)
		}
	}
}

func TestXHTTPServerPreAuthExempt(t *testing.T) {
	c, err := buildXHTTP(t, `{"serverPreAuthExempt": ["192.0.2.7/24", "198.51.100.1", "2001:db8::/32", "::ffff:203.0.113.0/120"]}`)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.0.2.0/24", "198.51.100.1/32", "2001:db8::/32", "203.0.113.0/24"}
	if strings.Join(c.ServerPreAuthExempt, " ") != strings.Join(want, " ") {
		t.Error("serverPreAuthExempt: ", c.ServerPreAuthExempt)
	}
	if c, err := buildXHTTP(t, `{"extra": {"serverPreAuthExempt": ["192.0.2.0/24"]}}`); err != nil || len(c.ServerPreAuthExempt) != 1 {
		t.Error("in extra: ", c, err)
	}
	for _, c := range []struct {
		json        string
		rate, burst int32 // in the protobuf
		normRate    int32
		normBurst   int32
	}{
		{`{}`, 0, 0, 500, 10000},
		{`{"serverPreAuthExemptRate": 100, "serverPreAuthExemptBurst": 3000}`, 100, 3000, 100, 3000},
		{`{"serverPreAuthExemptRate": 0}`, -1, 0, 0, 10000},
		{`{"extra": {"serverPreAuthExemptBurst": 0}}`, 0, -1, 500, 0},
		{`{"serverPreAuthRate": 0, "serverPreAuthBurst": 300}`, 0, 0, 0, 3000}, // ten times the others'
		{`{"serverPreAuthRate": 0, "serverPreAuthExemptRate": 7}`, 7, 0, 7, 10000},
	} {
		x, err := buildXHTTP(t, c.json)
		if err != nil {
			t.Fatal(c.json, ": ", err)
		}
		if x.ServerPreAuthExemptRate != c.rate || x.ServerPreAuthExemptBurst != c.burst ||
			x.GetNormalizedServerPreAuthExemptRate() != c.normRate || x.GetNormalizedServerPreAuthExemptBurst() != c.normBurst {
			t.Error(c.json, ": ", x.ServerPreAuthExemptRate, " ", x.ServerPreAuthExemptBurst)
		}
	}
	for _, name := range []string{"serverPreAuthExemptRate", "serverPreAuthExemptBurst"} {
		if _, err := buildXHTTP(t, `{"`+name+`": -1}`); err == nil || !strings.Contains(err.Error(), name) {
			t.Error(name, " negative: ", err)
		}
	}
	for _, bad := range []string{`"relay.example"`, `"192.0.2.0/33"`, `""`, `"::ffff:0.0.0.0/64"`} {
		if _, err := buildXHTTP(t, `{"serverPreAuthExempt": [`+bad+`]}`); err == nil || !strings.Contains(err.Error(), "serverPreAuthExempt") {
			t.Error(bad, ": ", err)
		}
	}
}

func TestXHTTPServerPreAuthCeiling(t *testing.T) {
	for _, c := range []struct {
		json          string
		ceiling, norm int32 // in the protobuf, and normalized
	}{
		{`{}`, 0, 2048},
		{`{"serverPreAuthCeiling": 300}`, 300, 300},
		{`{"serverPreAuthCeiling": 0}`, -1, 0},
		{`{"extra": {"serverPreAuthCeiling": 300}}`, 300, 300},
		{`{"extra": {"serverPreAuthCeiling": 0}}`, -1, 0},
	} {
		x, err := buildXHTTP(t, c.json)
		if err != nil {
			t.Fatal(c.json, ": ", err)
		}
		if x.ServerPreAuthCeiling != c.ceiling || x.GetNormalizedServerPreAuthCeiling() != c.norm {
			t.Error(c.json, ": ", x.ServerPreAuthCeiling, ", normalized ", x.GetNormalizedServerPreAuthCeiling())
		}
	}
	for _, s := range []string{`{"serverPreAuthCeiling": -1}`, `{"extra": {"serverPreAuthCeiling": -1}}`} {
		if _, err := buildXHTTP(t, s); err == nil || !strings.Contains(err.Error(), "serverPreAuthCeiling") {
			t.Error(s, ": ", err)
		}
	}
}

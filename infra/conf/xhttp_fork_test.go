package conf_test

// fork: the settings of XHTTP the fork adds or checks (FORK.md, 8).

import (
	"encoding/json"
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
	for _, s := range []string{`{"serverIdleTimeout": 300}`, `{"extra": {"serverIdleTimeout": 300}}`} {
		c, err := buildXHTTP(t, s)
		if err != nil {
			t.Fatal(s, ": ", err)
		}
		if c.ServerIdleTimeout != 300 {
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

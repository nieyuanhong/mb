package main

import (
	"context"
	"encoding/base64"
	"testing"

	"github.com/nieyuanhong/mb/internal/protocol"
)

func TestParseLocalScriptDirectives(t *testing.T) {
	cases := []struct {
		name        string
		script      string
		wantTimeout int
		wantAsync   bool
	}{
		{
			name:        "plain script",
			script:      "#!/usr/bin/env bash\necho hi\n",
			wantTimeout: 0,
			wantAsync:   false,
		},
		{
			name:        "timeout and async on separate lines",
			script:      "#!/usr/bin/env bash\n# mb:timeout=900\n# mb:async=true\necho hi\n",
			wantTimeout: 900,
			wantAsync:   true,
		},
		{
			name:        "combined tokens on one line",
			script:      "#!/usr/bin/env bash\n# mb:async timeout=600\necho hi\n",
			wantTimeout: 600,
			wantAsync:   true,
		},
		{
			name:        "explicit async false",
			script:      "#!/usr/bin/env bash\n# mb:async=false timeout=300\necho hi\n",
			wantTimeout: 300,
			wantAsync:   false,
		},
		{
			name:        "ignored after line 10",
			script:      "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n# mb:timeout=900 async=true\n",
			wantTimeout: 0,
			wantAsync:   false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotTimeout, gotAsync := parseLocalScriptDirectives([]byte(tc.script))
			if gotTimeout != tc.wantTimeout || gotAsync != tc.wantAsync {
				t.Fatalf("got (%d, %v), want (%d, %v)", gotTimeout, gotAsync, tc.wantTimeout, tc.wantAsync)
			}
		})
	}
}

func TestClampLocalTimeout1800(t *testing.T) {
	if got := clampTestTimeout("local", 0); got != 120 {
		t.Fatalf("default local timeout = %d, want 120", got)
	}
	if got := clampTestTimeout("local", 900); got != 900 {
		t.Fatalf("900s local timeout = %d, want 900", got)
	}
	if got := clampTestTimeout("local", 9999); got != 1800 {
		t.Fatalf("capped local timeout = %d, want 1800", got)
	}
}

func TestRunLocalScriptRespectsDirectiveTimeout(t *testing.T) {
	script := "#!/usr/bin/env bash\n# mb:timeout=1\nsleep 5\n"
	req := protocol.TestRunRequest{
		JobID:      "dir-timeout-test",
		Filename:   "slow.sh",
		ContentB64: base64.StdEncoding.EncodeToString([]byte(script)),
		Timeout:    60,
	}
	resp := runLocalTestScript(context.Background(), t.TempDir(), req)
	if resp.Status != "timeout" || resp.ExitCode != 124 {
		t.Fatalf("expected timeout(124), got status=%q exit=%d err=%q", resp.Status, resp.ExitCode, resp.Error)
	}
}

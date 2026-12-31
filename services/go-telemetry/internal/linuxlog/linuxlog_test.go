package linuxlog

import (
	"strings"
	"testing"
)

func TestLinuxLogParsersAndSecretRedaction(t *testing.T) {
	jLine := []byte(`{"__CURSOR":"s=1;i=2","__REALTIME_TIMESTAMP":"1767168000000000","_SYSTEMD_UNIT":"sshd.service","_COMM":"sshd","_HOSTNAME":"lnx-01","PRIORITY":"4","MESSAGE":"Failed password for invalid user admin Bearer secret_tok_99"}`)
	ev, err := ParseJournaldJSONLine(jLine)
	if err != nil {
		t.Fatal(err)
	}
	if ev.EventType != "AUTH_LOGIN_FAILED" || ev.Severity != "MEDIUM" {
		t.Fatalf("unexpected journald mapping: %+v", ev)
	}
	if strings.Contains(ev.Summary, "secret_tok_99") {
		t.Fatalf("expected inline bearer token redaction, got %q", ev.Summary)
	}

	authEv, err := ParseAuthLogLine("Dec 31 12:00:01 lnx sshd[123]: Failed password for root from 203.0.113.55 port 55212 ssh2 password=leakme", "lnx")
	if err != nil {
		t.Fatal(err)
	}
	if authEv.EventType != "AUTH_LOGIN_FAILED" || authEv.Metadata["ip_address"] != "203.0.113.55" {
		t.Fatalf("unexpected auth parse: %+v", authEv)
	}
	if strings.Contains(authEv.Summary, "leakme") {
		t.Fatalf("expected password redaction in auth summary, got %q", authEv.Summary)
	}

	auditEv, err := ParseAuditdLine(`type=SYSCALL msg=audit(1767168000.123:456): arch=c000003e syscall=59 res=failed comm="curl" exe="/usr/bin/curl" uid=1000`, "lnx")
	if err != nil {
		t.Fatal(err)
	}
	if auditEv.Severity != "HIGH" || auditEv.Metadata["comm"] != "curl" {
		t.Fatalf("unexpected auditd parse: %+v", auditEv)
	}
}

package main

import (
	"bytes"
	"encoding/xml"
	"strings"
	"testing"
)

type xmlPolicyConfig struct {
	XMLName   xml.Name    `xml:"policyconfig"`
	Vendor    string      `xml:"vendor"`
	VendorURL string      `xml:"vendor_url"`
	Actions   []xmlAction `xml:"action"`
}

type xmlAction struct {
	ID          string          `xml:"id,attr"`
	Description string          `xml:"description"`
	Message     string          `xml:"message"`
	Defaults    xmlDefaults     `xml:"defaults"`
	Annotations []xmlAnnotation `xml:"annotate"`
}

type xmlDefaults struct {
	AllowAny      string `xml:"allow_any"`
	AllowInactive string `xml:"allow_inactive"`
	AllowActive   string `xml:"allow_active"`
}

type xmlAnnotation struct {
	Key   string `xml:"key,attr"`
	Value string `xml:",chardata"`
}

func TestPolkitPolicyXML(t *testing.T) {
	var out, errb bytes.Buffer
	if rc := run([]string{"polkit-policy"}, &out, &errb); rc != exitOK {
		t.Fatalf("polkit-policy rc=%d err=%q", rc, errb.String())
	}
	if errb.Len() != 0 {
		t.Errorf("unexpected stderr: %q", errb.String())
	}

	var cfg xmlPolicyConfig
	if err := xml.Unmarshal(out.Bytes(), &cfg); err != nil {
		t.Fatalf("XML not well-formed: %v\n%s", err, out.String())
	}

	if len(cfg.Actions) != 3 {
		t.Fatalf("got %d actions, want exactly 3", len(cfg.Actions))
	}

	type wantAction struct {
		id            string
		argv1         string
		allowAny      string
		allowInactive string
		allowActive   string
		message       string
	}
	want := []wantAction{
		{
			id:            "dev.0xwulf.oppacrypt.open",
			argv1:         "open",
			allowAny:      "auth_admin",
			allowInactive: "auth_admin",
			allowActive:   "auth_admin",
			message:       "Open an encrypted vault",
		},
		{
			id:            "dev.0xwulf.oppacrypt.close",
			argv1:         "close",
			allowAny:      "auth_admin",
			allowInactive: "auth_admin",
			allowActive:   "yes",
			message:       "Close an encrypted vault",
		},
		{
			id:            "dev.0xwulf.oppacrypt.create",
			argv1:         "create",
			allowAny:      "auth_admin",
			allowInactive: "auth_admin",
			allowActive:   "auth_admin",
			message:       "Create an encrypted vault",
		},
	}

	for i, w := range want {
		a := cfg.Actions[i]
		if a.ID != w.id {
			t.Errorf("action[%d].id = %q, want %q", i, a.ID, w.id)
		}
		if strings.TrimSpace(a.Message) != w.message {
			t.Errorf("action[%s].message = %q, want %q", a.ID, a.Message, w.message)
		}
		if strings.TrimSpace(a.Description) == "" {
			t.Errorf("action[%s].description is empty", a.ID)
		}
		if a.Defaults.AllowAny != w.allowAny ||
			a.Defaults.AllowInactive != w.allowInactive ||
			a.Defaults.AllowActive != w.allowActive {
			t.Errorf("action[%s].defaults = %+v, want %s/%s/%s",
				a.ID, a.Defaults, w.allowAny, w.allowInactive, w.allowActive)
		}

		ann := make(map[string]string, len(a.Annotations))
		for _, an := range a.Annotations {
			ann[an.Key] = strings.TrimSpace(an.Value)
		}
		if got := ann["org.freedesktop.policykit.exec.path"]; got != "/usr/local/bin/oppacrypt-cli" {
			t.Errorf("action[%s] exec.path = %q, want /usr/local/bin/oppacrypt-cli", a.ID, got)
		}
		if got := ann["org.freedesktop.policykit.exec.argv1"]; got != w.argv1 {
			t.Errorf("action[%s] exec.argv1 = %q, want %q", a.ID, got, w.argv1)
		}
	}

	// Extra arguments must be rejected with exitUsage.
	out.Reset()
	errb.Reset()
	if rc := run([]string{"polkit-policy", "extra"}, &out, &errb); rc != exitUsage {
		t.Errorf("polkit-policy extra args rc=%d, want %d", rc, exitUsage)
	}
}

package cap

import (
	"bufio"
	"strings"
	"testing"
)

func TestFromTextRejectsScannerFailure(t *testing.T) {
	text := "cap_chown=e " + strings.Repeat("x", bufio.MaxScanTokenSize+1)

	got, err := FromText(text)
	if got != nil || err != ErrBadText {
		t.Fatalf("FromText() = (%v, %v), want (nil, %v)", got, err, ErrBadText)
	}
}

func TestFromTextListedOnly(t *testing.T) {
	startUp.Do(multisc.cInit)
	vs := []struct{ text, want string }{
		// "=" only resets the capabilities it lists.
		{"cap_chown=ep cap_kill=ep", "cap_chown,cap_kill=ep"},
		{"cap_setuid=p cap_chown=i", "cap_chown=i cap_setuid+p"},
		{"cap_chown=p cap_chown=i", "cap_chown=i"},
		{"all=ep cap_sys_admin=", "=ep cap_sys_admin-ep"},
		{"all=eip cap_sys_admin=-e", "=eip cap_sys_admin-eip"},
		{"cap_chown=ep cap_kill=+p", "cap_chown=ep cap_kill+p"},
		{"cap_chown=ep =", "="},
		// names are not case sensitive.
		{"CAP_CHOWN=p", "cap_chown=p"},
		{"ALL=p Cap_Chown-p", "=p cap_chown-p"},
		{"all,cap_chown=p", "=p"},
		// numbers use the C conventions.
		{"21=p", "cap_sys_admin=p"},
		{"0x15=p", "cap_sys_admin=p"},
		{"025=p", "cap_sys_admin=p"},
		{"021=p", "cap_sys_rawio=p"},
	}
	for _, v := range vs {
		c, err := FromText(v.text)
		if err != nil {
			t.Errorf("FromText(%q) failed: %v", v.text, err)
		} else if got := c.String(); got != v.want {
			t.Errorf("FromText(%q): got=%q, want=%q", v.text, got, v.want)
		}
	}
	for _, text := range []string{
		"", " ", "=-p", "=+p", "=eip-e", "+p", "cap_chown", "cap_chown=+", "cap_chown=-",
		"cap_chown+", "cap_chown,=p", "+7=p", "08=p", "0x=p", "0o7=p", "1_0=p",
		"cap_chown=p\u00a0cap_kill=p", "cap_\u212aill=p",
	} {
		if c, err := FromText(text); err != ErrBadText {
			t.Errorf("FromText(%q): got=(%v, %v), want=%v", text, c, err, ErrBadText)
		}
	}
}

func TestIABFromTextNumbers(t *testing.T) {
	iab, err := IABFromText("!021,^0x15,CAP_CHOWN")
	if err != nil {
		t.Fatalf("failed to parse: %v", err)
	}
	if got, want := iab.String(), "cap_chown,!cap_sys_rawio,^cap_sys_admin"; got != want {
		t.Errorf("got=%q, want=%q", got, want)
	}
	if iab, err := IABFromText("+7"); err == nil {
		t.Errorf("\"+7\" was accepted as %q", iab)
	}
}

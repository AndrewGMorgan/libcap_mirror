package cap

import "testing"

func TestChrootDir(t *testing.T) {
	for _, v := range []struct{ dir, want string }{
		{"", "/"},
		{"/", "/"},
		{"/sub", "/sub"},
		{"sub", "/sub"},
		{"../sub", "/../sub"}, // ".." of a chroot's "/" is "/".
	} {
		if got := chrootDir(v.dir); got != v.want {
			t.Errorf("chrootDir(%q)=%q, want %q", v.dir, got, v.want)
		}
	}
}

package cap

import (
	"bufio"
	"errors"
	"strconv"
	"strings"
)

// String converts a capability Value into its canonical text
// representation.
func (v Value) String() string {
	name, ok := names[v]
	if ok {
		return name
	}
	// Un-named capabilities are referred to numerically (in decimal).
	return strconv.Itoa(int(v))
}

// lowerASCII returns name with its ASCII letters in lower case. Other
// bytes are not touched: strings.ToLower() also maps some non-ASCII
// characters to ASCII ones, which libcap does not do.
func lowerASCII(name string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}, name)
}

// parseNumber converts the digits of a numerical capability to a
// Value. Like libcap, it recognizes the C prefixes for hexadecimal
// (0x) and octal (0) numbers.
func parseNumber(name string) (Value, error) {
	if name == "" || name[0] < '0' || name[0] > '9' {
		return 0, ErrBadValue
	}
	base := 10
	if strings.HasPrefix(name, "0x") || strings.HasPrefix(name, "0X") {
		base = 16
		name = name[2:]
	} else if name[0] == '0' {
		base = 8
	}
	n, err := strconv.ParseUint(name, base, 32)
	if err != nil || n >= uint64(words*32) {
		return 0, ErrBadValue
	}
	return Value(n), nil
}

// FromName converts a named capability Value to its binary
// representation. As is the case for the libcap:cap_from_name()
// function, the case of the name is ignored, and a capability can also
// be specified by its number: in decimal, or with a C style prefix in
// hexadecimal ("0x15") or octal ("025").
func FromName(name string) (Value, error) {
	startUp.Do(multisc.cInit)
	v, ok := bits[lowerASCII(name)]
	if ok {
		if v >= Value(words*32) {
			return 0, ErrBadValue
		}
		return v, nil
	}
	return parseNumber(name)
}

const (
	eBin uint = (1 << Effective)
	pBin      = (1 << Permitted)
	iBin      = (1 << Inheritable)
)

var combos = []string{"", "e", "p", "ep", "i", "ei", "ip", "eip"}

// histo generates a histogram of flag state combinations.
// Note: c is locked by or private to the caller.
func (c *Set) histo(bins []int, patterns []uint, from, limit Value) uint {
	for v := from; v < limit; v++ {
		b := uint(v & 31)
		u, bit, err := bitOf(0, v)
		if err != nil {
			break
		}
		x := uint((c.flat[u][Effective]&bit)>>b) * eBin
		x |= uint((c.flat[u][Permitted]&bit)>>b) * pBin
		x |= uint((c.flat[u][Inheritable]&bit)>>b) * iBin
		bins[x]++
		patterns[uint(v)] = x
	}
	// Note, in the loop, we use >= to pick the smallest value for
	// m with the highest bin value. That is ties break towards
	// m=0.
	m := uint(7)
	for t := m; t > 0; {
		t--
		if bins[t] >= bins[m] {
			m = t
		}
	}
	return m
}

// String converts a full capability Set into a single short readable
// string representation (which may contain spaces). See the
// cap.FromText() function for an explanation of its return values.
//
// Note (*cap.Set).String() may evolve to generate more compact
// strings representing the a given Set over time, but it should
// maintain compatibility with the libcap:cap_to_text() function for
// any given release. Further, it will always be an inverse of
// cap.FromText().
func (c *Set) String() string {
	if err := c.good(); err != nil {
		return "<invalid>"
	}
	bins := make([]int, 8)
	patterns := make([]uint, maxValues)

	c.mu.RLock()
	defer c.mu.RUnlock()

	// Note, in order to have a *Set pointer, startUp.Do(cInit)
	// must have been called which sets maxValues.
	m := c.histo(bins, patterns, 0, Value(maxValues))

	// Background state is the most popular of the named bits.
	vs := []string{"=" + combos[m]}
	for i := uint(8); i > 0; {
		i--
		if i == m || bins[i] == 0 {
			continue
		}
		var list []string
		for j, p := range patterns {
			if p != i {
				continue
			}
			list = append(list, Value(j).String())
		}
		x := strings.Join(list, ",")
		var y, z string
		if cf := i & ^m; cf != 0 {
			op := "+"
			if len(vs) == 1 && vs[0] == "=" {
				// Special case "= foo+..." == "foo=...".
				// Prefer because it
				vs = nil
				op = "="
			}
			y = op + combos[cf]
		}
		if cf := m & ^i; cf != 0 {
			z = "-" + combos[cf]
		}
		vs = append(vs, x+y+z)
	}

	// The unnamed bits can only add to the above named ones since
	// unnamed ones are always defaulted to lowered.
	uBins := make([]int, 8)
	uPatterns := make([]uint, 32*words)
	c.histo(uBins, uPatterns, Value(maxValues), 32*Value(words))
	for i := uint(7); i > 0; i-- {
		if uBins[i] == 0 {
			continue
		}
		var list []string
		for j, p := range uPatterns {
			if p != i {
				continue
			}
			list = append(list, Value(j).String())
		}
		vs = append(vs, strings.Join(list, ",")+"+"+combos[i])
	}

	return strings.Join(vs, " ")
}

// allValues lists all of the named capabilities.
func allValues() []Value {
	vs := make([]Value, maxValues)
	for i := range vs {
		vs[i] = Value(i)
	}
	return vs
}

// isSpace matches isspace() in the C locale. The unicode package
// recognizes more characters as space than libcap does.
func isSpace(c byte) bool {
	return c == ' ' || (c >= '\t' && c <= '\r')
}

// scanSequences is a bufio.SplitFunc for space separated sequences.
func scanSequences(data []byte, atEOF bool) (int, []byte, error) {
	start := 0
	for start < len(data) && isSpace(data[start]) {
		start++
	}
	for i := start; i < len(data); i++ {
		if isSpace(data[i]) {
			return i + 1, data[start:i], nil
		}
	}
	if atEOF && len(data) > start {
		return len(data), data[start:], nil
	}
	return start, nil, nil
}

// ErrBadText is returned if the text for a capability set cannot be parsed.
var ErrBadText = errors.New("bad text")

// FromText converts the canonical text representation for a Set into
// a freshly allocated Set.
//
// The format follows the following pattern: a set of space separated
// sequences. Each sequence applies over the previous sequence to
// build up a Set. The format of a sequence is:
//
//   [comma list of cap_values][[ops][flags]]*
//
// Examples:
//
//   "all=ep"
//   "cap_chown,cap_setuid=ip cap_setuid+e"
//   "=p cap_setpcap-p+i"
//
// Here "all" refers to all named capabilities known to the hosting
// kernel, and "all" is assumed if no capabilities are listed before
// an "=".
//
// The ops values, "=", "+" and "-" imply "reset and raise", "raise"
// and "lower" respectively. They only affect the capabilities listed
// in their sequence. The "e", "i" and "p" characters correspond to the
// capabilities of the corresponding Flag: "e" (Effective); "i"
// (Inheritable); "p" (Permitted).
//
// This syntax is overspecified and there are many ways of building
// the same final Set state. A '=' resets all of the Flags of the listed
// capabilities, ignoring what earlier sequences did to them. All other
// capabilities are left as they were. On each of the following lines we
// give three or more examples of ways to specify a common Set. The last
// entry on each line is the one generated by (*cap.Set).String() from
// that Set.
//
//    "=p all+ei"  "all=pie"   "=pi all+e"   "=eip"
//
//    "cap_chown=p cap_chown=i"  "cap_chown=ip-p"   "cap_chown=i"
//
//    "cap_chown=i cap_setuid=p"  "cap_setuid=p cap_chown=i"  "cap_chown=i cap_setuid+p"
//
//    "cap_chown=-p"   "all="   "cap_setuid=pie-pie"   "="
//
// Note: FromText() is tested at release time to match the import
// ability of the libcap:cap_from_text() function. The one exception is
// that text with no sequences in it is rejected with ErrBadText.
func FromText(text string) (*Set, error) {
	c := NewSet()
	scanner := bufio.NewScanner(strings.NewReader(text))
	scanner.Split(scanSequences)
	chunks := 0
	for scanner.Scan() {
		chunks++

		// Parsing for xxx([-+=][eip]+)+
		t := scanner.Text()
		i := strings.IndexAny(t, "=+-")
		if i < 0 {
			return nil, ErrBadText
		}
		var vs []Value
		sep := t[i]
		vals := t[:i]
		if vals == "" {
			if sep != '=' {
				// Only "=" supports ""=="all".
				return nil, ErrBadText
			}
			vs = allValues()
		} else {
			for _, name := range strings.Split(vals, ",") {
				if lowerASCII(name) == "all" {
					vs = append(vs, allValues()...)
					continue
				}
				v, err := FromName(name)
				if err != nil {
					return nil, ErrBadText
				}
				vs = append(vs, v)
			}
			if j := i + 1; sep == '=' && j < len(t) {
				switch t[j] {
				case '+':
					sep = 'P'
					i++
				case '-':
					sep = 'M'
					i++
				}
			}
		}
		i++

		// There are 5 ways to set: =, =+, =-, +, -. We call
		// the 2nd and 3rd of these 'P' and 'M'.

		for {
			// read [eip]+ setting flags.
			var flags []Flag
			for ok := true; ok && i < len(t); i++ {
				switch t[i] {
				case 'e':
					flags = append(flags, Effective)
				case 'i':
					flags = append(flags, Inheritable)
				case 'p':
					flags = append(flags, Permitted)
				default:
					ok = false
				}
				if !ok {
					break
				}
			}

			if len(flags) == 0 {
				if sep != '=' {
					return nil, ErrBadText
				}
			}

			if sep == '=' || sep == 'P' || sep == 'M' {
				for _, f := range []Flag{Effective, Permitted, Inheritable} {
					if err := c.SetFlag(f, false, vs...); err != nil {
						return nil, ErrBadText
					}
				}
			}
			raise := sep != '-' && sep != 'M'
			for _, f := range flags {
				if err := c.SetFlag(f, raise, vs...); err != nil {
					return nil, ErrBadText
				}
			}

			if i == len(t) {
				break
			}

			switch t[i] {
			case '+', '-':
				if vals == "" {
					// Only "=" supports ""=="all".
					return nil, ErrBadText
				}
				sep = t[i]
				i++
			default:
				return nil, ErrBadText
			}
		}
	}
	if scanner.Err() != nil {
		return nil, ErrBadText
	}
	if chunks == 0 {
		return nil, ErrBadText
	}
	return c, nil
}

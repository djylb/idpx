package scim

// TestFilter is an opaque handle on a parsed filter for the external tests.
type TestFilter struct{ f filter }

func HintForTest(n TestFilter, indexed ...string) (string, string, bool) {
	return hint(n.f, indexed...)
}

func ParseFilterForTest(s, schema string) (TestFilter, error) {
	f, err := parseFilter(s, schema)
	return TestFilter{f}, err
}

func MatchUserForTest(n TestFilter, user *User) bool {
	return n.f.match(userView(user))
}

func FilterPresentForTest(n TestFilter) bool { return !n.f.empty() }

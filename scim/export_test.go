package scim

func HintForTest(n filter, indexed ...string) (string, string, bool) {
	return hint(n, indexed...)
}

func ParseFilterForTest(s, schema string) (filter, error) {
	return parseFilter(s, schema)
}

func MatchUserForTest(n filter, user *User) bool {
	return n.match(userView(user))
}

func FilterPresentForTest(n filter) bool { return !n.empty() }

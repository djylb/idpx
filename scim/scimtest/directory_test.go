package scimtest_test

import (
	"testing"

	"github.com/djylb/idpx/scim"
	"github.com/djylb/idpx/scim/scimtest"
)

func TestMemoryDirectory(t *testing.T) {
	t.Parallel()
	scimtest.TestDirectory(t, func(*testing.T) scim.Directory { return &scimtest.Directory{PageSize: 2} })
	scimtest.TestDirectory(t, func(*testing.T) scim.Directory { return new(scimtest.Directory) })
}
